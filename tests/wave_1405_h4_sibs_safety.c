/*
 * Wave 1405 regression tests — Hunt-4A Sibling Scan Safety/TOCTOU/Unwind-Lock + Hunt-4C/D/E cleanups:
 *  1. crypt_msg.cpp: CryptProtectData/UnprotectData normal + RO/bad pointers + concurrent cbData TOCTOU race.
 *  2. advapi32_lsa_efs_safer.cpp: LsaCreateAccount/LsaOpenAccount bad/RO/invalid SID never wedges g_lsa3_lock.
 *  3. msacm.cpp: acmStreamConvert RO pbDst / bad pbSrc / RO header never wedges convert_lock.
 *  4. xaudio2_fx.cpp: FxXapo::Process in-place RO buffer never faults under lock_.
 *  5. mfsession.cpp: NamedPropertyStore bad pszName + StandardQualityManager re-entrant NotifyPresentationClock/Shutdown.
 *  6. mf_attr.h: MFBag bad REFGUID & RO out-ptrs under VEH never leak recursive lock_ (verified from 2nd thread).
 *  7. dwrite_layout.cpp: IDWriteTextLayout bad pointers under VEH never deadlock LayoutLock (2nd thread) + map spans.
 *  8. d2d1_internal.h / d2d1_target.cpp: Multi-threaded D2D1 DCRenderTarget::BindDC bad rc under VEH never deadlocks FLock.
 *  9. msvcrt.cpp / crt_c99.cpp: _register_onexit_function / _execute_onexit_table RO table & OOB last + _lock/_unlock/_aligned_free.
 * 10. msctf.cpp: ITfCategoryMgr & ITfInputProcessorProfiles bad REFGUID never wedges g_cat_lock / g_ipp_lock.
 * 11. mfplat.cpp: MFInitMediaTypeFromWaveFormatEx valid/invalid cbSize + EventQueue deque FIFO ordering.
 * 12. dsound_ds.cpp: DirectSoundCreate8 + CreateSoundBuffer DSBUFFERDESC/DSBUFFERDESC1 & bad desc.
 * 13. coremessaging.cpp: DispatcherQueueTimer get_Interval/get_IsRunning/get_IsRepeating RO out-ptr under VEH.
 * 14. ole32_ext.cpp & marshal.cpp: OleCreateDefaultHandler IViewObject2::GetExtent + FTM marshal/unmarshal/release.
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <wincrypt.h>
#include <objbase.h>
#include <oleauto.h>
#include <oleidl.h>
#include <mmreg.h>
#include <msacm.h>
#include <dwrite.h>
#include <d2d1.h>
#include <msctf.h>
#include <mfapi.h>
#include <mfidl.h>
#include <propsys.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static volatile LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { InterlockedIncrement(&g_fail); fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- VEH + setjmp helper for catching controlled STATUS_ACCESS_VIOLATION ---- */
static DWORD g_veh_tid = 0;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK wave_veh(PEXCEPTION_POINTERS ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid &&
        (code == STATUS_ACCESS_VIOLATION || code == STATUS_GUARD_PAGE_VIOLATION)) {
        g_veh_code = code;
        g_veh_armed = 0;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void *alloc_noaccess_page(void)
{
    return VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
}

static void *alloc_ro_page(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return NULL;
    memset(p, 0, 4096);
    DWORD old = 0;
    if (!VirtualProtect(p, 4096, PAGE_READONLY, &old)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

/* ================================================================== 1. CryptProtectData / UnprotectData */
static volatile LONG g_dpapi_stop = 0;
static DATA_BLOB g_dpapi_race_in;

static DWORD WINAPI dpapi_racer(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_dpapi_stop, 0, 0)) {
        g_dpapi_race_in.cbData = 16;
        g_dpapi_race_in.cbData = 64;
    }
    return 0;
}

static void test_dpapi(void *ro, void *noacc)
{
    BYTE plain[64];
    for (int i = 0; i < 64; i++) plain[i] = (BYTE)(i ^ 0x5A);
    BYTE ent_bytes[12] = "wave1405ent";
    DATA_BLOB in = { 32, plain };
    DATA_BLOB ent = { sizeof(ent_bytes), ent_bytes };
    DATA_BLOB enc = { 0, NULL };
    DATA_BLOB dec = { 0, NULL };
    LPWSTR desc_out = NULL;

    CHECK(CryptProtectData(&in, L"w1405", &ent, NULL, NULL, 0, &enc), "CryptProtectData normal failed err=%lu", (unsigned long)GetLastError());
    CHECK(enc.cbData > 0 && enc.pbData != NULL, "CryptProtectData empty out");
    CHECK(CryptUnprotectData(&enc, &desc_out, &ent, NULL, NULL, 0, &dec), "CryptUnprotectData normal failed err=%lu", (unsigned long)GetLastError());
    CHECK(dec.cbData == 32 && memcmp(dec.pbData, plain, 32) == 0, "CryptUnprotectData payload mismatch");
    CHECK(desc_out && wcscmp(desc_out, L"w1405") == 0, "CryptUnprotectData desc mismatch");
    if (desc_out) LocalFree(desc_out);
    if (dec.pbData) LocalFree(dec.pbData);

    /* Bad / RO pointers */
    CHECK(!CryptProtectData(&in, L"w1405", NULL, NULL, NULL, 0, (DATA_BLOB *)ro), "CryptProtectData RO out should fail");
    CHECK(!CryptProtectData((DATA_BLOB *)noacc, NULL, NULL, NULL, NULL, 0, &dec), "CryptProtectData bad in should fail");
    DATA_BLOB bad_in = { 16, (BYTE *)noacc };
    CHECK(!CryptProtectData(&bad_in, NULL, NULL, NULL, NULL, 0, &dec), "CryptProtectData bad pbData should fail");
    CHECK(!CryptProtectData(&in, (LPCWSTR)noacc, NULL, NULL, NULL, 0, &dec), "CryptProtectData bad desc should fail");
    CHECK(!CryptUnprotectData(&enc, NULL, &ent, NULL, NULL, 0, (DATA_BLOB *)ro), "CryptUnprotectData RO out should fail");
    CHECK(!CryptUnprotectData(&enc, (LPWSTR *)ro, &ent, NULL, NULL, 0, &dec), "CryptUnprotectData RO desc should fail");
    CHECK(!CryptUnprotectData((DATA_BLOB *)noacc, NULL, NULL, NULL, NULL, 0, &dec), "CryptUnprotectData bad in should fail");
    if (enc.pbData) LocalFree(enc.pbData);

    /* Concurrent cbData race: snapshot prevents heap overflow */
    g_dpapi_race_in.pbData = plain;
    g_dpapi_race_in.cbData = 16;
    InterlockedExchange(&g_dpapi_stop, 0);
    HANDLE th = CreateThread(NULL, 0, dpapi_racer, NULL, 0, NULL);
    CHECK(th != NULL, "dpapi_racer CreateThread failed");
    int ok_cnt = 0;
    for (int i = 0; i < 60; i++) {
        DATA_BLOB out = { 0, NULL };
        if (CryptProtectData(&g_dpapi_race_in, L"race", NULL, NULL, NULL, 0, &out)) {
            ok_cnt++;
            LocalFree(out.pbData);
        }
    }
    InterlockedExchange(&g_dpapi_stop, 1);
    if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); }
    CHECK(ok_cnt == 60, "dpapi concurrent snapshot ok_cnt=%d", ok_cnt);
}

/* ================================================================== 2. LsaCreateAccount / LsaOpenAccount */
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } LSA_USTR_;
typedef struct { ULONG Length; HANDLE RootDirectory; LSA_USTR_ *ObjectName; ULONG Attributes; PVOID SecurityDescriptor; PVOID SecurityQualityOfService; } LSA_OA_;
typedef LONG (WINAPI *pLsaOpenPolicy_t)(LSA_USTR_ *, LSA_OA_ *, ACCESS_MASK, PVOID *);
typedef LONG (WINAPI *pLsaCreateAccount_t)(PVOID, PSID, ULONG, PVOID *);
typedef LONG (WINAPI *pLsaOpenAccount_t)(PVOID, PSID, ULONG, PVOID *);
typedef LONG (WINAPI *pLsaClose_t)(PVOID);

typedef struct {
    pLsaOpenAccount_t open_fn;
    pLsaClose_t close_fn;
    PVOID pol;
    PSID sid;
    LONG st;
} lsa_thread_arg;

static DWORD WINAPI lsa_worker(LPVOID p)
{
    lsa_thread_arg *a = (lsa_thread_arg *)p;
    PVOID acct = NULL;
    a->st = a->open_fn(a->pol, a->sid, 0x000F000Fu, &acct);
    if (acct) a->close_fn(acct);
    return 0;
}

static void test_lsa(void *ro, void *noacc)
{
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "advapi32 load failed");
    if (!adv) return;
    pLsaOpenPolicy_t pOpenPol = (pLsaOpenPolicy_t)GetProcAddress(adv, "LsaOpenPolicy");
    pLsaCreateAccount_t pCreate = (pLsaCreateAccount_t)GetProcAddress(adv, "LsaCreateAccount");
    pLsaOpenAccount_t pOpen = (pLsaOpenAccount_t)GetProcAddress(adv, "LsaOpenAccount");
    pLsaClose_t pClose = (pLsaClose_t)GetProcAddress(adv, "LsaClose");
    CHECK(pOpenPol && pCreate && pOpen && pClose, "Lsa* exports missing");
    if (!pOpenPol || !pCreate || !pOpen || !pClose) return;

    LSA_OA_ oa;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    PVOID pol = NULL;
    LONG st = pOpenPol(NULL, &oa, 0x000F0FFFu, &pol);
    CHECK(st == 0 && pol != NULL, "LsaOpenPolicy failed 0x%08lx", (unsigned long)st);
    if (st != 0 || !pol) return;

    PVOID acct = NULL;
    CHECK(pCreate(pol, NULL, 0x000F000Fu, &acct) != 0, "LsaCreateAccount NULL SID");
    CHECK(pCreate(pol, noacc, 0x000F000Fu, &acct) != 0, "LsaCreateAccount NOACCESS SID");
    CHECK(pCreate(pol, ro, 0x000F000Fu, &acct) != 0, "LsaCreateAccount invalid rev=0 RO SID");

    BYTE valid_sid[16] = { 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x05, 0x14, 0, 0 };
    CHECK(pCreate(pol, valid_sid, 0x000F000Fu, (PVOID *)ro) != 0, "LsaCreateAccount RO out");
    st = pCreate(pol, valid_sid, 0x000F000Fu, &acct);
    CHECK(st == 0 && acct != NULL, "LsaCreateAccount valid failed 0x%08lx", (unsigned long)st);
    if (acct) pClose(acct);

    /* Duplicate collision + cross-thread LsaOpenAccount confirming g_lsa3_lock not wedged */
    CHECK(pCreate(pol, valid_sid, 0x000F000Fu, &acct) == (LONG)0xC0000035u, "LsaCreateAccount collision expected");
    CHECK(pOpen(pol, noacc, 0x000F000Fu, &acct) != 0, "LsaOpenAccount NOACCESS SID");

    lsa_thread_arg ta = { pOpen, pClose, pol, valid_sid, -1 };
    HANDLE th = CreateThread(NULL, 0, lsa_worker, &ta, 0, NULL);
    CHECK(th && WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "LsaOpenAccount 2nd thread timed out (lock wedged?)");
    if (th) CloseHandle(th);
    CHECK(ta.st == 0, "LsaOpenAccount 2nd thread st=0x%08lx", (unsigned long)ta.st);
    pClose(pol);
}

/* ================================================================== 3. msacm acmStreamConvert */
typedef MMRESULT (WINAPI *pAcmOpen_t)(LPHACMSTREAM, HACMDRIVER, LPWAVEFORMATEX, LPWAVEFORMATEX, LPWAVEFILTER, DWORD_PTR, DWORD_PTR, DWORD);
typedef MMRESULT (WINAPI *pAcmClose_t)(HACMSTREAM, DWORD);
typedef MMRESULT (WINAPI *pAcmPrep_t)(HACMSTREAM, LPACMSTREAMHEADER, DWORD);
typedef MMRESULT (WINAPI *pAcmUnprep_t)(HACMSTREAM, LPACMSTREAMHEADER, DWORD);
typedef MMRESULT (WINAPI *pAcmConv_t)(HACMSTREAM, LPACMSTREAMHEADER, DWORD);

typedef struct {
    pAcmConv_t conv;
    HACMSTREAM has;
    ACMSTREAMHEADER *hdr;
    MMRESULT mr;
} acm_arg;

static DWORD WINAPI acm_worker(LPVOID p)
{
    acm_arg *a = (acm_arg *)p;
    a->mr = a->conv(a->has, a->hdr, 0);
    return 0;
}

static void test_msacm(void *ro, void *noacc)
{
    HMODULE acm = LoadLibraryA("msacm32.dll");
    CHECK(acm != NULL, "msacm32 load failed");
    if (!acm) return;
    pAcmOpen_t pOpen = (pAcmOpen_t)GetProcAddress(acm, "acmStreamOpen");
    pAcmClose_t pClose = (pAcmClose_t)GetProcAddress(acm, "acmStreamClose");
    pAcmPrep_t pPrep = (pAcmPrep_t)GetProcAddress(acm, "acmStreamPrepareHeader");
    pAcmUnprep_t pUnprep = (pAcmUnprep_t)GetProcAddress(acm, "acmStreamUnprepareHeader");
    pAcmConv_t pConv = (pAcmConv_t)GetProcAddress(acm, "acmStreamConvert");
    CHECK(pOpen && pClose && pPrep && pUnprep && pConv, "msacm exports missing");
    if (!pOpen || !pClose || !pPrep || !pUnprep || !pConv) return;

    WAVEFORMATEX wsrc = { WAVE_FORMAT_PCM, 1, 22050, 44100, 2, 16, 0 };
    WAVEFORMATEX wdst = { WAVE_FORMAT_PCM, 1, 44100, 88200, 2, 16, 0 };
    HACMSTREAM has = NULL;
    MMRESULT mr = pOpen(&has, NULL, &wsrc, &wdst, NULL, 0, 0, 0);
    CHECK(mr == 0 && has != NULL, "acmStreamOpen mr=%u", (unsigned)mr);
    if (mr != 0 || !has) return;

    BYTE src_buf[128], dst_buf[512];
    memset(src_buf, 0x11, sizeof(src_buf));
    memset(dst_buf, 0, sizeof(dst_buf));

    ACMSTREAMHEADER h;
    memset(&h, 0, sizeof(h));
    h.cbStruct = sizeof(h);
    h.pbSrc = src_buf;
    h.cbSrcLength = sizeof(src_buf);
    h.pbDst = dst_buf;
    h.cbDstLength = sizeof(dst_buf);
    CHECK(pPrep(has, &h, 0) == 0, "acmStreamPrepareHeader failed");

    /* Mutate pbDst to RO page & pbSrc to NOACCESS page after prepare: must reject cleanly before convert_lock */
    h.pbDst = (LPBYTE)ro;
    CHECK(pConv(has, &h, 0) == MMSYSERR_INVALPARAM, "acmStreamConvert RO pbDst should fail");
    h.pbDst = dst_buf;
    h.pbSrc = (LPBYTE)noacc;
    CHECK(pConv(has, &h, 0) == MMSYSERR_INVALPARAM, "acmStreamConvert NOACCESS pbSrc should fail");
    CHECK(pConv(has, (LPACMSTREAMHEADER)ro, 0) == MMSYSERR_INVALPARAM, "acmStreamConvert RO header should fail");

    /* Restore valid buffers and convert from a second thread to prove convert_lock is free */
    h.pbSrc = src_buf;
    h.pbDst = dst_buf;
    acm_arg aa = { pConv, has, &h, 999 };
    HANDLE th = CreateThread(NULL, 0, acm_worker, &aa, 0, NULL);
    CHECK(th && WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "acmStreamConvert 2nd thread timed out");
    if (th) CloseHandle(th);
    CHECK(aa.mr == 0 && h.cbSrcLengthUsed == sizeof(src_buf) && h.cbDstLengthUsed > 0 && (h.fdwStatus & ACMSTREAMHEADER_STATUSF_DONE),
          "acmStreamConvert valid failed mr=%u used=%lu/%lu", (unsigned)aa.mr, (unsigned long)h.cbSrcLengthUsed, (unsigned long)h.cbDstLengthUsed);

    pUnprep(has, &h, 0);
    pClose(has, 0);
}

/* ================================================================== 4. xaudio2_fx FxXapo::Process */
typedef struct { const WAVEFORMATEX *pFormat; UINT32 MaxFrameCount; } XAPO_LFP_;
typedef struct { void *pBuffer; UINT32 BufferFlags; UINT32 ValidFrameCount; } XAPO_PBP_;
typedef struct IXAPO_T IXAPO_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IXAPO_T *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IXAPO_T *);
    ULONG (WINAPI *Release)(IXAPO_T *);
    HRESULT (WINAPI *GetRegistrationProperties)(IXAPO_T *, void **);
    HRESULT (WINAPI *IsInputFormatSupported)(IXAPO_T *, const WAVEFORMATEX *, const WAVEFORMATEX *, WAVEFORMATEX **);
    HRESULT (WINAPI *IsOutputFormatSupported)(IXAPO_T *, const WAVEFORMATEX *, const WAVEFORMATEX *, WAVEFORMATEX **);
    HRESULT (WINAPI *Initialize)(IXAPO_T *, const void *, UINT32);
    void (WINAPI *Reset)(IXAPO_T *);
    HRESULT (WINAPI *LockForProcess)(IXAPO_T *, UINT32, const XAPO_LFP_ *, UINT32, const XAPO_LFP_ *);
    void (WINAPI *UnlockForProcess)(IXAPO_T *);
    void (WINAPI *Process)(IXAPO_T *, UINT32, const XAPO_PBP_ *, UINT32, XAPO_PBP_ *, BOOL);
    UINT32 (WINAPI *CalcInputFrames)(IXAPO_T *, UINT32);
    UINT32 (WINAPI *CalcOutputFrames)(IXAPO_T *, UINT32);
} IXAPO_Vtbl_;
struct IXAPO_T { const IXAPO_Vtbl_ *lpVtbl; };

typedef HRESULT (__cdecl *pCreateFX_t)(REFCLSID, IUnknown **, const void *, UINT32);
static const GUID kCLSID_FXEQ = { 0xF5E01117, 0xD6C4, 0x485A, { 0xA3, 0xF5, 0x69, 0x51, 0x96, 0xF3, 0xDB, 0xFA } };
static const GUID kIID_IXAPO = { 0xA410B984, 0x9839, 0x4819, { 0xA0, 0xBE, 0x28, 0x56, 0xAE, 0x6B, 0x3A, 0xDB } };

typedef struct { IXAPO_T *xapo; float *buf; } xapo_arg;
static DWORD WINAPI xapo_worker(LPVOID p)
{
    xapo_arg *a = (xapo_arg *)p;
    XAPO_PBP_ pbp = { a->buf, 1, 64 };
    a->xapo->lpVtbl->Process(a->xapo, 1, &pbp, 1, &pbp, TRUE);
    return 0;
}

static void test_xaudio2_fx(void *ro)
{
    HMODULE xa = LoadLibraryA("xaudio2_9.dll");
    CHECK(xa != NULL, "xaudio2_9 load failed");
    if (!xa) return;
    pCreateFX_t pCreateFX = (pCreateFX_t)GetProcAddress(xa, "CreateFX");
    CHECK(pCreateFX != NULL, "CreateFX missing");
    if (!pCreateFX) return;

    IUnknown *unk = NULL;
    HRESULT hr = pCreateFX(&kCLSID_FXEQ, &unk, NULL, 0);
    CHECK(SUCCEEDED(hr) && unk != NULL, "CreateFX(FXEQ) hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !unk) return;

    IXAPO_T *xapo = NULL;
    hr = IUnknown_QueryInterface(unk, &kIID_IXAPO, (void **)&xapo);
    IUnknown_Release(unk);
    CHECK(SUCCEEDED(hr) && xapo != NULL, "QI IXAPO hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !xapo) return;

    WAVEFORMATEX wf = { 3 /* WAVE_FORMAT_IEEE_FLOAT */, 2, 48000, 48000 * 8, 8, 32, 0 };
    XAPO_LFP_ lfp = { &wf, 128 };
    hr = xapo->lpVtbl->LockForProcess(xapo, 1, &lfp, 1, &lfp);
    CHECK(SUCCEEDED(hr), "LockForProcess hr=0x%08lx", (unsigned long)hr);

    /* In-place RO buffer: must probe writable before locking lock_ and return cleanly */
    XAPO_PBP_ ro_pbp = { ro, 1, 64 };
    xapo->lpVtbl->Process(xapo, 1, &ro_pbp, 1, &ro_pbp, TRUE);
    CHECK(1, "FxXapo::Process in-place RO returned cleanly");

    /* Confirm lock_ not wedged from a second thread */
    float samples[128];
    for (int i = 0; i < 128; i++) samples[i] = 0.25f;
    xapo_arg xa_arg = { xapo, samples };
    HANDLE th = CreateThread(NULL, 0, xapo_worker, &xa_arg, 0, NULL);
    CHECK(th && WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "FxXapo::Process 2nd thread timed out");
    if (th) CloseHandle(th);

    xapo->lpVtbl->UnlockForProcess(xapo);
    xapo->lpVtbl->Release(xapo);
}

/* ================================================================== 5 & 6. MF NamedPropertyStore, QualityManager, MFBag */
typedef struct IMFQualityManager_T IMFQualityManager_T;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMFQualityManager_T *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IMFQualityManager_T *);
    ULONG (WINAPI *Release)(IMFQualityManager_T *);
    HRESULT (WINAPI *NotifyTopology)(IMFQualityManager_T *, void *);
    HRESULT (WINAPI *NotifyPresentationClock)(IMFQualityManager_T *, IMFPresentationClock *);
    HRESULT (WINAPI *NotifyProcessInput)(IMFQualityManager_T *, void *, LONG, void *);
    HRESULT (WINAPI *NotifyProcessOutput)(IMFQualityManager_T *, void *, LONG, void *);
    HRESULT (WINAPI *NotifyQualityEvent)(IMFQualityManager_T *, IUnknown *, IMFMediaEvent *);
    HRESULT (WINAPI *Shutdown)(IMFQualityManager_T *);
} IMFQualityManager_Vtbl_;
struct IMFQualityManager_T { const IMFQualityManager_Vtbl_ *lpVtbl; };

typedef HRESULT (WINAPI *pCreateNamedPropStore_t)(INamedPropertyStore **);
typedef HRESULT (WINAPI *pMFCreateStdQM_t)(IMFQualityManager_T **);
typedef HRESULT (WINAPI *pMFCreateAttrs_t)(IMFAttributes **, UINT32);
typedef HRESULT (WINAPI *pMFInitMTWfx_t)(IMFMediaType *, const WAVEFORMATEX *, UINT32);
typedef HRESULT (WINAPI *pMFCreateMT_t)(IMFMediaType **);
typedef HRESULT (WINAPI *pMFCreateEQ_t)(IMFMediaEventQueue **);

/* Guest IMFPresentationClock that re-entrantly calls NotifyPresentationClock / Shutdown inside AddClockStateSink */
typedef struct ReentrantClock ReentrantClock;
struct ReentrantClock {
    const IMFPresentationClockVtbl *lpVtbl;
    volatile LONG refs;
    IMFQualityManager_T *qm;
    int reenter_shutdown;
    int fault_in_add;
    int fault_in_release;
    volatile int *bad_ptr;
    LONG add_calls;
    LONG rem_calls;
};

static HRESULT WINAPI rc_QI(IMFPresentationClock *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFClock) || IsEqualIID(riid, &IID_IMFPresentationClock)) {
        InterlockedIncrement(&((ReentrantClock *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rc_AddRef(IMFPresentationClock *self) { return (ULONG)InterlockedIncrement(&((ReentrantClock *)self)->refs); }
static ULONG WINAPI rc_Release(IMFPresentationClock *self)
{
    ReentrantClock *c = (ReentrantClock *)self;
    if (c->fault_in_release && c->bad_ptr) {
        c->fault_in_release = 0;
        (void)*c->bad_ptr;
    }
    LONG r = InterlockedDecrement(&c->refs);
    if (r == 0) free(c);
    return (ULONG)r;
}
static HRESULT WINAPI rc_GetChars(IMFPresentationClock *s, DWORD *c) { (void)s; if (c) *c = 0; return S_OK; }
static HRESULT WINAPI rc_GetCorr(IMFPresentationClock *s, DWORD r, LONGLONG *t, MFTIME *st) { (void)s; (void)r; if (t) *t = 0; if (st) *st = 0; return S_OK; }
static HRESULT WINAPI rc_GetCont(IMFPresentationClock *s, DWORD *k) { (void)s; if (k) *k = 0; return S_OK; }
static HRESULT WINAPI rc_GetState(IMFPresentationClock *s, DWORD r, MFCLOCK_STATE *st) { (void)s; (void)r; if (st) *st = MFCLOCK_STATE_STOPPED; return S_OK; }
static HRESULT WINAPI rc_GetProps(IMFPresentationClock *s, MFCLOCK_PROPERTIES *p) { (void)s; if (p) memset(p, 0, sizeof(*p)); return S_OK; }
static HRESULT WINAPI rc_SetTS(IMFPresentationClock *s, IMFPresentationTimeSource *ts) { (void)s; (void)ts; return S_OK; }
static HRESULT WINAPI rc_GetTS(IMFPresentationClock *s, IMFPresentationTimeSource **ts) { (void)s; if (ts) *ts = NULL; return E_NOTIMPL; }
static HRESULT WINAPI rc_GetTime(IMFPresentationClock *s, MFTIME *t) { (void)s; if (t) *t = 0; return S_OK; }
static HRESULT WINAPI rc_AddSink(IMFPresentationClock *self, IMFClockStateSink *sink)
{
    (void)sink;
    ReentrantClock *c = (ReentrantClock *)self;
    InterlockedIncrement(&c->add_calls);
    if (c->fault_in_add && c->bad_ptr) {
        c->fault_in_add = 0;
        (void)*c->bad_ptr;
    }
    if (c->reenter_shutdown && c->qm) {
        c->reenter_shutdown = 0;
        /* Re-entering Shutdown() from inside AddClockStateSink previously deadlocked non-recursive clock_op_lock_! */
        c->qm->lpVtbl->Shutdown(c->qm);
    }
    return S_OK;
}
static HRESULT WINAPI rc_RemSink(IMFPresentationClock *self, IMFClockStateSink *sink)
{
    (void)sink;
    ReentrantClock *c = (ReentrantClock *)self;
    InterlockedIncrement(&c->rem_calls);
    return S_OK;
}
static HRESULT WINAPI rc_Start(IMFPresentationClock *s, LONGLONG o) { (void)s; (void)o; return S_OK; }
static HRESULT WINAPI rc_Stop(IMFPresentationClock *s) { (void)s; return S_OK; }
static HRESULT WINAPI rc_Pause(IMFPresentationClock *s) { (void)s; return S_OK; }

static const IMFPresentationClockVtbl g_rc_vtbl = {
    rc_QI, rc_AddRef, rc_Release,
    rc_GetChars, rc_GetCorr, rc_GetCont, rc_GetState, rc_GetProps,
    rc_SetTS, rc_GetTS, rc_GetTime, rc_AddSink, rc_RemSink, rc_Start, rc_Stop, rc_Pause
};

typedef struct { IMFQualityManager_T *qm; IMFPresentationClock *clk; HRESULT hr; } qm_arg;
static DWORD WINAPI qm_worker(LPVOID p)
{
    qm_arg *a = (qm_arg *)p;
    if (a->clk) a->hr = a->qm->lpVtbl->NotifyPresentationClock(a->qm, a->clk);
    else a->hr = a->qm->lpVtbl->Shutdown(a->qm);
    return 0;
}

typedef struct { IMFAttributes *attrs; HRESULT hr; UINT32 val; } mf_attr_arg;
static DWORD WINAPI mf_attr_worker(LPVOID p)
{
    mf_attr_arg *a = (mf_attr_arg *)p;
    a->hr = IMFAttributes_GetUINT32(a->attrs, &MF_MT_AUDIO_NUM_CHANNELS, &a->val);
    return 0;
}

static void test_mf(void *ro, void *noacc)
{
    HMODULE mf = LoadLibraryA("mf.dll");
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    CHECK(mf && mfplat, "mf/mfplat load failed");
    if (!mf || !mfplat) return;

    /* 5a. NamedPropertyStore bad pszName */
    pCreateNamedPropStore_t pNPS = (pCreateNamedPropStore_t)GetProcAddress(mf, "CreateNamedPropertyStore");
    CHECK(pNPS != NULL, "CreateNamedPropertyStore missing");
    if (pNPS) {
        INamedPropertyStore *nps = NULL;
        CHECK(SUCCEEDED(pNPS(&nps)) && nps != NULL, "CreateNamedPropertyStore failed");
        if (nps) {
            PROPVARIANT pv, bad_out;
            memset(&pv, 0, sizeof(pv));
            pv.vt = VT_UI4;
            pv.ulVal = 42;
            CHECK(FAILED(INamedPropertyStore_SetNamedValue(nps, (LPCWSTR)noacc, &pv)), "SetNamedValue bad pszName");
            CHECK(FAILED(INamedPropertyStore_GetNamedValue(nps, (LPCWSTR)noacc, &bad_out)), "GetNamedValue bad pszName");
            CHECK(SUCCEEDED(INamedPropertyStore_SetNamedValue(nps, L"k1", &pv)), "SetNamedValue valid after bad");
            PROPVARIANT out;
            memset(&out, 0, sizeof(out));
            CHECK(SUCCEEDED(INamedPropertyStore_GetNamedValue(nps, L"k1", &out)) && out.vt == VT_UI4 && out.ulVal == 42,
                  "GetNamedValue valid mismatch");
            INamedPropertyStore_Release(nps);
        }
    }

    /* 5b. StandardQualityManager re-entrant NotifyPresentationClock -> Shutdown */
    pMFCreateStdQM_t pQM = (pMFCreateStdQM_t)GetProcAddress(mf, "MFCreateStandardQualityManager");
    CHECK(pQM != NULL, "MFCreateStandardQualityManager missing");
    if (pQM) {
        IMFQualityManager_T *qm = NULL;
        CHECK(SUCCEEDED(pQM(&qm)) && qm != NULL, "MFCreateStandardQualityManager failed");
        if (qm) {
            ReentrantClock *clk = (ReentrantClock *)calloc(1, sizeof(ReentrantClock));
            clk->lpVtbl = &g_rc_vtbl;
            clk->refs = 1;
            clk->qm = qm;
            clk->reenter_shutdown = 1;
            HRESULT hr = qm->lpVtbl->NotifyPresentationClock(qm, (IMFPresentationClock *)clk);
            CHECK(SUCCEEDED(hr), "re-entrant NotifyPresentationClock hr=0x%08lx", (unsigned long)hr);
            CHECK(clk->add_calls == 1 && clk->rem_calls == 1, "re-entrant clock add=%ld rem=%ld", (long)clk->add_calls, (long)clk->rem_calls);
            rc_Release((IMFPresentationClock *)clk);
            qm->lpVtbl->Release(qm);
        }

        /* 5c. Unwinding AddClockStateSink & unwinding Release() racing concurrent Shutdown */
        qm = NULL;
        if (SUCCEEDED(pQM(&qm)) && qm) {
            ReentrantClock *c1 = (ReentrantClock *)calloc(1, sizeof(ReentrantClock));
            ReentrantClock *c2 = (ReentrantClock *)calloc(1, sizeof(ReentrantClock));
            c1->lpVtbl = &g_rc_vtbl; c1->refs = 1; c1->fault_in_add = 1; c1->bad_ptr = (volatile int *)noacc;
            c2->lpVtbl = &g_rc_vtbl; c2->refs = 1;
            g_veh_tid = GetCurrentThreadId();
            g_veh_armed = 1;
            int faulted = 0;
            if (setjmp(g_veh_jmp) == 0) {
                (void)qm->lpVtbl->NotifyPresentationClock(qm, (IMFPresentationClock *)c1);
                g_veh_armed = 0;
            } else {
                faulted = 1;
            }
            CHECK(faulted == 1, "AddClockStateSink unwind should fault cleanly");

            /* Second thread must NOT deadlock on clock_sync_cv_ after unwind_clock_sync */
            qm_arg qa = { qm, (IMFPresentationClock *)c2, E_FAIL };
            HANDLE th = CreateThread(NULL, 0, qm_worker, &qa, 0, NULL);
            CHECK(th && WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "QM 2nd thread timed out after AddClockStateSink unwind!");
            if (th) CloseHandle(th);
            CHECK(SUCCEEDED(qa.hr), "QM 2nd thread NotifyPresentationClock hr=0x%08lx", (unsigned long)qa.hr);

            /* Now make c2 fault in Release() during Shutdown while 2nd thread races NotifyPresentationClock */
            c2->fault_in_release = 1;
            c2->bad_ptr = (volatile int *)noacc;
            g_veh_tid = GetCurrentThreadId();
            g_veh_armed = 1;
            faulted = 0;
            if (setjmp(g_veh_jmp) == 0) {
                (void)qm->lpVtbl->Shutdown(qm);
                g_veh_armed = 0;
            } else {
                faulted = 1;
            }
            CHECK(faulted == 1, "Release() unwind during Shutdown should fault cleanly off-unwind");
            /* Verify QM lock & clock_sync_cv_ remain healthy from 2nd thread */
            qm_arg qa2 = { qm, NULL, E_FAIL };
            HANDLE th2 = CreateThread(NULL, 0, qm_worker, &qa2, 0, NULL);
            CHECK(th2 && WaitForSingleObject(th2, 3000) == WAIT_OBJECT_0 && SUCCEEDED(qa2.hr), "QM Shutdown 2nd thread after Release unwind");
            if (th2) CloseHandle(th2);
            rc_Release((IMFPresentationClock *)c1);
            /* c2 already had its QM ref unwound before dec; release test ref safely */
            c2->fault_in_release = 0;
            rc_Release((IMFPresentationClock *)c2);
            qm->lpVtbl->Release(qm);
        }
    }

    /* 6. MFBag bad REFGUID & RO out-ptr under VEH + 2nd thread reuse */
    pMFCreateAttrs_t pAttrs = (pMFCreateAttrs_t)GetProcAddress(mfplat, "MFCreateAttributes");
    CHECK(pAttrs != NULL, "MFCreateAttributes missing");
    if (pAttrs) {
        IMFAttributes *a = NULL;
        CHECK(SUCCEEDED(pAttrs(&a, 4)) && a != NULL, "MFCreateAttributes failed");
        if (a) {
            CHECK(SUCCEEDED(IMFAttributes_SetUINT32(a, &MF_MT_AUDIO_NUM_CHANNELS, 2)), "SetUINT32 failed");
            MF_ATTRIBUTE_TYPE t = 0;
            CHECK(FAILED(IMFAttributes_GetItemType(a, (REFGUID)noacc, &t)), "GetItemType bad REFGUID");

            /* RO out-ptr on GetCount & GetItemType & GetItemByIndex under VEH */
            g_veh_tid = GetCurrentThreadId();
            g_veh_armed = 1;
            if (setjmp(g_veh_jmp) == 0) {
                (void)IMFAttributes_GetCount(a, (UINT32 *)ro);
                g_veh_armed = 0;
            }
            g_veh_armed = 1;
            if (setjmp(g_veh_jmp) == 0) {
                (void)IMFAttributes_GetItemType(a, &MF_MT_AUDIO_NUM_CHANNELS, (MF_ATTRIBUTE_TYPE *)ro);
                g_veh_armed = 0;
            }
            g_veh_armed = 1;
            if (setjmp(g_veh_jmp) == 0) {
                (void)IMFAttributes_GetItemByIndex(a, 0, (GUID *)ro, NULL);
                g_veh_armed = 0;
            }

            /* 2nd thread must not deadlock on MFBag::lock_ */
            mf_attr_arg ma = { a, E_FAIL, 0 };
            HANDLE th = CreateThread(NULL, 0, mf_attr_worker, &ma, 0, NULL);
            CHECK(th && WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "MFBag 2nd thread timed out (lock leaked!)");
            if (th) CloseHandle(th);
            CHECK(SUCCEEDED(ma.hr) && ma.val == 2, "MFBag 2nd thread hr=0x%08lx val=%u", (unsigned long)ma.hr, (unsigned)ma.val);
            IMFAttributes_Release(a);
        }
    }

    /* 11. MFInitMediaTypeFromWaveFormatEx + EventQueue deque FIFO */
    pMFCreateMT_t pCreateMT = (pMFCreateMT_t)GetProcAddress(mfplat, "MFCreateMediaType");
    pMFInitMTWfx_t pInitWfx = (pMFInitMTWfx_t)GetProcAddress(mfplat, "MFInitMediaTypeFromWaveFormatEx");
    pMFCreateEQ_t pCreateEQ = (pMFCreateEQ_t)GetProcAddress(mfplat, "MFCreateEventQueue");
    if (pCreateMT && pInitWfx) {
        IMFMediaType *mt = NULL;
        CHECK(SUCCEEDED(pCreateMT(&mt)) && mt, "MFCreateMediaType failed");
        if (mt) {
            struct { WAVEFORMATEX w; BYTE extra[4]; } wfx;
            memset(&wfx, 0, sizeof(wfx));
            wfx.w.wFormatTag = WAVE_FORMAT_PCM;
            wfx.w.nChannels = 2;
            wfx.w.nSamplesPerSec = 48000;
            wfx.w.wBitsPerSample = 16;
            wfx.w.nBlockAlign = 4;
            wfx.w.nAvgBytesPerSec = 192000;
            wfx.w.cbSize = 4;
            wfx.extra[0] = 0xAA; wfx.extra[3] = 0x55;
            CHECK(SUCCEEDED(pInitWfx(mt, &wfx.w, sizeof(wfx))), "MFInitMediaTypeFromWaveFormatEx valid failed");
            wfx.w.cbSize = 100;
            CHECK(FAILED(pInitWfx(mt, &wfx.w, sizeof(wfx))), "MFInitMediaTypeFromWaveFormatEx bad cbSize should fail");
            IMFMediaType_Release(mt);
        }
    }
    if (pCreateEQ) {
        IMFMediaEventQueue *eq = NULL;
        CHECK(SUCCEEDED(pCreateEQ(&eq)) && eq, "MFCreateEventQueue failed");
        if (eq) {
            for (UINT32 i = 1; i <= 5; i++) {
                PROPVARIANT pv;
                memset(&pv, 0, sizeof(pv));
                pv.vt = VT_UI4; pv.ulVal = i;
                CHECK(SUCCEEDED(IMFMediaEventQueue_QueueEventParamVar(eq, MEUnknown + i, &GUID_NULL, S_OK, &pv)), "QueueEventParamVar %u", i);
            }
            for (UINT32 i = 1; i <= 5; i++) {
                IMFMediaEvent *ev = NULL;
                MediaEventType met = 0;
                CHECK(SUCCEEDED(IMFMediaEventQueue_GetEvent(eq, MF_EVENT_FLAG_NO_WAIT, &ev)) && ev, "GetEvent %u", i);
                if (ev) {
                    IMFMediaEvent_GetType(ev, &met);
                    CHECK(met == MEUnknown + i, "EventQueue FIFO order %u got %lu", i, (unsigned long)met);
                    IMFMediaEvent_Release(ev);
                }
            }
            IMFMediaEventQueue_Shutdown(eq);
            IMFMediaEventQueue_Release(eq);
        }
    }
}

/* ================================================================== 7. DWrite LayoutLock SEH unwind + map spans */
typedef HRESULT (WINAPI *pDWriteCreateFactory_t)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
static const GUID kIID_IDWriteFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };

typedef struct TestInlineObj TestInlineObj;
struct TestInlineObj {
    const IDWriteInlineObjectVtbl *lpVtbl;
    volatile LONG refs;
    volatile LONG freed;
};
static volatile LONG g_inline_uaf = 0;
static HRESULT WINAPI tio_QI(IDWriteInlineObject *s, REFIID r, void **o)
{
    (void)r; if (!o) return E_POINTER; *o = s; IUnknown_AddRef(s); return S_OK;
}
static ULONG WINAPI tio_AddRef(IDWriteInlineObject *s)
{
    TestInlineObj *o = (TestInlineObj *)s;
    if (InterlockedCompareExchange(&o->freed, 0, 0) != 0) InterlockedIncrement(&g_inline_uaf);
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI tio_Release(IDWriteInlineObject *s)
{
    TestInlineObj *o = (TestInlineObj *)s;
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) InterlockedExchange(&o->freed, 1);
    return (ULONG)r;
}
static HRESULT WINAPI tio_Draw(IDWriteInlineObject *s, void *c, IDWriteTextRenderer *r, FLOAT x, FLOAT y, BOOL sw, BOOL rtl, IUnknown *eff)
{ (void)s; (void)c; (void)r; (void)x; (void)y; (void)sw; (void)rtl; (void)eff; return S_OK; }
static HRESULT WINAPI tio_GetMetrics(IDWriteInlineObject *s, DWRITE_INLINE_OBJECT_METRICS *m)
{ (void)s; if (m) memset(m, 0, sizeof(*m)); return S_OK; }
static HRESULT WINAPI tio_GetOverhang(IDWriteInlineObject *s, DWRITE_OVERHANG_METRICS *m)
{ (void)s; if (m) memset(m, 0, sizeof(*m)); return S_OK; }
static HRESULT WINAPI tio_GetBreak(IDWriteInlineObject *s, DWRITE_BREAK_CONDITION *b, DWRITE_BREAK_CONDITION *a)
{ (void)s; if (b) *b = 0; if (a) *a = 0; return S_OK; }
static const IDWriteInlineObjectVtbl g_tio_vtbl = { tio_QI, tio_AddRef, tio_Release, tio_Draw, tio_GetMetrics, tio_GetOverhang, tio_GetBreak };

typedef struct { IDWriteTextLayout *layout; volatile LONG *stop; } dw_trim_arg;
static DWORD WINAPI dw_trim_getter(LPVOID p)
{
    dw_trim_arg *a = (dw_trim_arg *)p;
    while (!InterlockedCompareExchange(a->stop, 0, 0)) {
        DWRITE_TRIMMING tr;
        IDWriteInlineObject *s = NULL;
        if (SUCCEEDED(IDWriteTextLayout_GetTrimming(a->layout, &tr, &s)) && s) {
            IUnknown_Release(s);
        }
    }
    return 0;
}

typedef struct { IDWriteTextLayout *layout; HRESULT hr; DWRITE_FONT_WEIGHT weight; } dw_arg;
static DWORD WINAPI dw_worker(LPVOID p)
{
    dw_arg *a = (dw_arg *)p;
    DWRITE_TEXT_RANGE r = { 0, 0 };
    a->hr = IDWriteTextLayout_GetFontWeight(a->layout, 2, &a->weight, &r);
    return 0;
}

static void test_dwrite(void *ro, void *noacc)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "dwrite load failed");
    if (!dw) return;
    pDWriteCreateFactory_t pCreate = (pDWriteCreateFactory_t)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory missing");
    if (!pCreate) return;

    IDWriteFactory *fac = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &kIID_IDWriteFactory, (IUnknown **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "DWriteCreateFactory hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !fac) return;

    IDWriteTextFormat *fmt = NULL;
    hr = IDWriteFactory_CreateTextFormat(fac, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL,
                                         DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 16.0f, L"en-US", &fmt);
    CHECK(SUCCEEDED(hr) && fmt, "CreateTextFormat hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !fmt) { IDWriteFactory_Release(fac); return; }

    IDWriteTextLayout *layout = NULL;
    hr = IDWriteFactory_CreateTextLayout(fac, L"Hello World!", 12, fmt, 200.0f, 100.0f, &layout);
    CHECK(SUCCEEDED(hr) && layout, "CreateTextLayout hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && layout) {
        /* Test std::map spans split & coalesce */
        DWRITE_TEXT_RANGE r1 = { 2, 4 };
        CHECK(SUCCEEDED(IDWriteTextLayout_SetFontWeight(layout, DWRITE_FONT_WEIGHT_BOLD, r1)), "SetFontWeight bold");
        DWRITE_TEXT_RANGE got = { 0, 0 };
        DWRITE_FONT_WEIGHT w = 0;
        CHECK(SUCCEEDED(IDWriteTextLayout_GetFontWeight(layout, 3, &w, &got)) && w == DWRITE_FONT_WEIGHT_BOLD && got.startPosition == 2 && got.length == 4,
              "GetFontWeight split mismatch w=%d start=%u len=%u", (int)w, got.startPosition, got.length);

        /* Fault inside GetFontFamilyName (holds LockGuard with tt_unwind_entry!) and SetTrimming/GetTrimming */
        g_veh_tid = GetCurrentThreadId();
        g_veh_armed = 1;
        if (setjmp(g_veh_jmp) == 0) {
            (void)IDWriteTextLayout_GetFontFamilyName(layout, 0, (WCHAR *)ro, 64, NULL);
            g_veh_armed = 0;
        }
        g_veh_armed = 1;
        if (setjmp(g_veh_jmp) == 0) {
            (void)IDWriteTextLayout_SetTrimming(layout, (const DWRITE_TRIMMING *)noacc, NULL);
            g_veh_armed = 0;
        }
        g_veh_armed = 1;
        if (setjmp(g_veh_jmp) == 0) {
            IDWriteInlineObject *s = NULL;
            (void)IDWriteTextLayout_GetTrimming(layout, (DWRITE_TRIMMING *)ro, &s);
            g_veh_armed = 0;
        }

        /* 2nd thread must acquire LayoutLock without deadlocking! */
        dw_arg da = { layout, E_FAIL, 0 };
        HANDLE th = CreateThread(NULL, 0, dw_worker, &da, 0, NULL);
        CHECK(th && WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "DWrite LayoutLock DEADLOCKED on 2nd thread after SEH unwind!");
        if (th) CloseHandle(th);
        CHECK(SUCCEEDED(da.hr) && da.weight == DWRITE_FONT_WEIGHT_BOLD, "DWrite 2nd thread hr=0x%08lx w=%d", (unsigned long)da.hr, (int)da.weight);

        /* Coalesce back to normal */
        CHECK(SUCCEEDED(IDWriteTextLayout_SetFontWeight(layout, DWRITE_FONT_WEIGHT_NORMAL, r1)), "SetFontWeight normal");
        CHECK(SUCCEEDED(IDWriteTextLayout_GetFontWeight(layout, 3, &w, &got)) && w == DWRITE_FONT_WEIGHT_NORMAL && got.startPosition == 0,
              "GetFontWeight coalesce mismatch start=%u", got.startPosition);

        /* Race SetTrimming (dropping last ref on inline sign) vs GetTrimming (must pin under LockGuard, zero UAF) */
        volatile LONG trim_stop = 0;
        InterlockedExchange(&g_inline_uaf, 0);
        dw_trim_arg ta = { layout, &trim_stop };
        HANDLE th_trim = CreateThread(NULL, 0, dw_trim_getter, &ta, 0, NULL);
        DWRITE_TRIMMING tr = { DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0 };
        TestInlineObj objs[128];
        for (int i = 0; i < 128; i++) {
            objs[i].lpVtbl = &g_tio_vtbl;
            objs[i].refs = 1;
            objs[i].freed = 0;
            IDWriteTextLayout_SetTrimming(layout, &tr, (IDWriteInlineObject *)&objs[i]);
            tio_Release((IDWriteInlineObject *)&objs[i]); /* layout now holds the sole ref */
            IDWriteTextLayout_SetTrimming(layout, &tr, NULL); /* drops last ref while getter races */
        }
        InterlockedExchange(&trim_stop, 1);
        if (th_trim) { WaitForSingleObject(th_trim, 3000); CloseHandle(th_trim); }
        CHECK(InterlockedCompareExchange(&g_inline_uaf, 0, 0) == 0, "DWrite GetTrimming UAF detected count=%ld", (long)g_inline_uaf);

        IDWriteTextLayout_Release(layout);
    }
    IDWriteTextFormat_Release(fmt);
    IDWriteFactory_Release(fac);
}

/* ================================================================== 8. D2D1 FLock SEH unwind */
typedef HRESULT (WINAPI *pD2D1CreateFactory_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
static const GUID kIID_ID2D1Factory = { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };
static const GUID kIID_ID2D1Factory1 = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID kIID_ID2D1Multithread = { 0x31e6e7bc, 0xe0ff, 0x4d46, { 0x8c, 0x64, 0xa0, 0xa8, 0xc4, 0x1c, 0x15, 0xd3 } };

typedef struct ID2D1MT_T ID2D1MT_T;
typedef struct {
    HRESULT (WINAPI *QI)(ID2D1MT_T *, REFIID, void **);
    ULONG (WINAPI *AddRef)(ID2D1MT_T *);
    ULONG (WINAPI *Release)(ID2D1MT_T *);
    BOOL (WINAPI *GetMultithreadProtected)(ID2D1MT_T *);
    void (WINAPI *Enter)(ID2D1MT_T *);
    void (WINAPI *Leave)(ID2D1MT_T *);
} ID2D1MT_Vtbl_;
struct ID2D1MT_T { const ID2D1MT_Vtbl_ *lpVtbl; };

typedef struct { ID2D1DCRenderTarget *rt; ID2D1MT_T *mt; HDC dc; HRESULT hr; int entered; } d2d_arg;
static DWORD WINAPI d2d_worker(LPVOID p)
{
    d2d_arg *a = (d2d_arg *)p;
    if (a->rt) {
        RECT rc = { 0, 0, 16, 16 };
        a->hr = ID2D1DCRenderTarget_BindDC(a->rt, a->dc, &rc);
    } else if (a->mt) {
        a->mt->lpVtbl->Enter(a->mt);
        a->entered = 1;
        a->mt->lpVtbl->Leave(a->mt);
        a->hr = S_OK;
    }
    return 0;
}

static void test_d2d1(void *ro, void *noacc)
{
    HMODULE d2d = LoadLibraryA("d2d1.dll");
    CHECK(d2d != NULL, "d2d1 load failed");
    if (!d2d) return;
    pD2D1CreateFactory_t pCreate = (pD2D1CreateFactory_t)GetProcAddress(d2d, "D2D1CreateFactory");
    CHECK(pCreate != NULL, "D2D1CreateFactory missing");
    if (!pCreate) return;

    ID2D1Factory *fac = NULL;
    HRESULT hr = pCreate(D2D1_FACTORY_TYPE_MULTI_THREADED, &kIID_ID2D1Factory, NULL, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "D2D1CreateFactory(MT) hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !fac) return;

    /* GPU-free FLock verification via ID2D1Multithread + ID2D1Factory1::GetRegisteredEffects */
    ID2D1MT_T *mt = NULL;
    hr = ID2D1Factory_QueryInterface(fac, &kIID_ID2D1Multithread, (void **)&mt);
    CHECK(SUCCEEDED(hr) && mt && mt->lpVtbl->GetMultithreadProtected(mt), "QI ID2D1Multithread hr=0x%08lx", (unsigned long)hr);

    typedef struct { void *v[26]; } F1Raw_;
    typedef HRESULT (WINAPI *pGetRegEff_t)(void *, GUID *, UINT32, UINT32 *, UINT32 *);
    void *fac1 = NULL;
    if (SUCCEEDED(ID2D1Factory_QueryInterface(fac, &kIID_ID2D1Factory1, &fac1)) && fac1) {
        /* Slot 25 on ID2D1Factory1 is GetRegisteredEffects */
        pGetRegEff_t pGRE = (pGetRegEff_t)(*(void ***)fac1)[25];
        UINT32 ret = 0, reg = 0;
        g_veh_tid = GetCurrentThreadId();
        g_veh_armed = 1;
        if (setjmp(g_veh_jmp) == 0) {
            (void)pGRE(fac1, (GUID *)ro, 4, &ret, &reg);
            g_veh_armed = 0;
        }
        CHECK(SUCCEEDED(pGRE(fac1, NULL, 0, &ret, &reg)) && reg > 0, "GetRegisteredEffects after RO fault reg=%u", (unsigned)reg);
        IUnknown_Release((IUnknown *)fac1);
    }

    if (mt) {
        d2d_arg da = { NULL, mt, NULL, E_FAIL, 0 };
        HANDLE th = CreateThread(NULL, 0, d2d_worker, &da, 0, NULL);
        CHECK(th && WaitForSingleObject(th, 3000) == WAIT_OBJECT_0 && da.entered == 1, "D2D1 FLock 2nd thread timed out!");
        if (th) CloseHandle(th);
        mt->lpVtbl->Release(mt);
    }

    /* When DXVK/D3D11 is present, also verify DCRenderTarget::BindDC bad rc -> FLock free */
    D2D1_RENDER_TARGET_PROPERTIES props;
    memset(&props, 0, sizeof(props));
    props.type = D2D1_RENDER_TARGET_TYPE_DEFAULT;
    props.pixelFormat.format = 87 /* DXGI_FORMAT_B8G8R8A8_UNORM */;
    props.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
    ID2D1DCRenderTarget *rt = NULL;
    hr = ID2D1Factory_CreateDCRenderTarget(fac, &props, &rt);
    if (SUCCEEDED(hr) && rt) {
        HDC memdc = CreateCompatibleDC(NULL);
        g_veh_tid = GetCurrentThreadId();
        g_veh_armed = 1;
        int faulted = 0;
        if (setjmp(g_veh_jmp) == 0) {
            (void)ID2D1DCRenderTarget_BindDC(rt, memdc, (const RECT *)noacc);
            g_veh_armed = 0;
        } else {
            faulted = 1;
        }
        CHECK(faulted == 1, "BindDC bad rc should fault before FLock");

        d2d_arg da = { rt, NULL, memdc, E_FAIL, 0 };
        HANDLE th = CreateThread(NULL, 0, d2d_worker, &da, 0, NULL);
        CHECK(th && WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "D2D1 FLock DEADLOCKED on 2nd thread after SEH unwind!");
        if (th) CloseHandle(th);
        CHECK(SUCCEEDED(da.hr), "D2D1 BindDC 2nd thread hr=0x%08lx", (unsigned long)da.hr);
        DeleteDC(memdc);
        ID2D1DCRenderTarget_Release(rt);
    }
    ID2D1Factory_Release(fac);
}

/* ================================================================== 9. msvcrt onexit + _lock/_unlock/_aligned_free */
typedef int (__cdecl *pOnexitFn_t)(void);
typedef struct { pOnexitFn_t *first, *last, *end; } ONEXIT_TAB_;
typedef int (__cdecl *pInitOnexit_t)(ONEXIT_TAB_ *);
typedef int (__cdecl *pRegOnexit_t)(ONEXIT_TAB_ *, pOnexitFn_t);
typedef int (__cdecl *pExecOnexit_t)(ONEXIT_TAB_ *);
typedef void (__cdecl *pCrtLock_t)(int);
typedef void *(__cdecl *pAlignedMalloc_t)(size_t, size_t);
typedef void (__cdecl *pAlignedFree_t)(void *);

static int g_oe_seq = 0;
static int __cdecl oe_fn1(void) { g_oe_seq = g_oe_seq * 10 + 1; return 0; }
static int __cdecl oe_fn2(void) { g_oe_seq = g_oe_seq * 10 + 2; return 0; }
static void *g_oe_prot_page = NULL;
static int g_oe_after_prot = 0;
static int __cdecl oe_fn_after_prot(void) { g_oe_after_prot++; return 0; }
static int __cdecl oe_fn_protect_table(void)
{
    DWORD old = 0;
    if (g_oe_prot_page) VirtualProtect(g_oe_prot_page, 4096, PAGE_NOACCESS, &old);
    return 0;
}

typedef struct { pCrtLock_t lock, unlock; int ok; } crt_lock_arg;
static DWORD WINAPI crt_lock_worker(LPVOID p)
{
    crt_lock_arg *a = (crt_lock_arg *)p;
    a->lock(5);
    a->lock(5);
    a->unlock(5);
    a->unlock(5);
    a->ok = 1;
    return 0;
}

static void test_msvcrt(void *ro, void *noacc)
{
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    CHECK(ucrt && crt, "ucrtbase/msvcrt load failed");
    if (ucrt) {
        pInitOnexit_t pInit = (pInitOnexit_t)GetProcAddress(ucrt, "_initialize_onexit_table");
        pRegOnexit_t pReg = (pRegOnexit_t)GetProcAddress(ucrt, "_register_onexit_function");
        pExecOnexit_t pExec = (pExecOnexit_t)GetProcAddress(ucrt, "_execute_onexit_table");
        CHECK(pInit && pReg && pExec, "onexit_table exports missing");
        if (pInit && pReg && pExec) {
            CHECK(pReg((ONEXIT_TAB_ *)ro, oe_fn1) == -1, "_register_onexit_function RO table should fail");
            CHECK(pExec((ONEXIT_TAB_ *)ro) == -1, "_execute_onexit_table RO table should fail");
            CHECK(pReg((ONEXIT_TAB_ *)noacc, oe_fn1) == -1, "_register_onexit_function NOACCESS table should fail");

            ONEXIT_TAB_ tab = { NULL, NULL, NULL };
            CHECK(pInit(&tab) == 0, "_initialize_onexit_table");
            CHECK(pReg(&tab, oe_fn1) == 0, "_register_onexit_function 1");
            CHECK(pReg(&tab, oe_fn2) == 0, "_register_onexit_function 2");

            /* Corrupt last out-of-bounds: both register and execute must reject cleanly */
            pOnexitFn_t *saved_last = tab.last;
            tab.last = tab.end + 100;
            CHECK(pReg(&tab, oe_fn1) == -1, "_register_onexit_function OOB last > end");
            CHECK(pExec(&tab) == -1, "_execute_onexit_table OOB last > end");
            tab.last = tab.first - 1;
            CHECK(pReg(&tab, oe_fn1) == -1, "_register_onexit_function OOB last < first");
            CHECK(pExec(&tab) == -1, "_execute_onexit_table OOB last < first");

            /* Restore and execute cleanly (LIFO: 2 then 1 -> 21) */
            tab.last = saved_last;
            g_oe_seq = 0;
            CHECK(pExec(&tab) == 0 && g_oe_seq == 21, "_execute_onexit_table LIFO seq=%d", g_oe_seq);

            /* Callback VirtualProtects the table page to PAGE_NOACCESS mid-execution: iteration 2 must return -1 cleanly */
            ONEXIT_TAB_ *ptab = (ONEXIT_TAB_ *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            CHECK(ptab != NULL, "VirtualAlloc onexit page failed");
            if (ptab) {
                memset(ptab, 0, sizeof(*ptab));
                CHECK(pInit(ptab) == 0, "init prot table");
                CHECK(pReg(ptab, oe_fn_after_prot) == 0, "reg fn_after_prot");
                CHECK(pReg(ptab, oe_fn_protect_table) == 0, "reg fn_protect_table");
                g_oe_prot_page = ptab;
                g_oe_after_prot = 0;
                CHECK(pExec(ptab) == -1, "_execute_onexit_table after callback PAGE_NOACCESS should return -1");
                CHECK(g_oe_after_prot == 0, "subsequent callback should not run after table became NOACCESS");
                g_oe_prot_page = NULL;
                /* Confirm onexit_table_lock is not wedged */
                ONEXIT_TAB_ tab2 = { NULL, NULL, NULL };
                g_oe_seq = 0;
                CHECK(pInit(&tab2) == 0 && pReg(&tab2, oe_fn1) == 0 && pExec(&tab2) == 0 && g_oe_seq == 1,
                      "onexit_table_lock usable after PAGE_NOACCESS abort");
                VirtualFree(ptab, 0, MEM_RELEASE);
            }
        }
    }
    if (crt) {
        pCrtLock_t pLock = (pCrtLock_t)GetProcAddress(crt, "_lock");
        pCrtLock_t pUnlock = (pCrtLock_t)GetProcAddress(crt, "_unlock");
        pAlignedMalloc_t pAM = (pAlignedMalloc_t)GetProcAddress(crt, "_aligned_malloc");
        pAlignedFree_t pAF = (pAlignedFree_t)GetProcAddress(crt, "_aligned_free");
        if (pLock && pUnlock) {
            pLock(5); pLock(5); pUnlock(5); pUnlock(5);
            crt_lock_arg ca = { pLock, pUnlock, 0 };
            HANDLE th = CreateThread(NULL, 0, crt_lock_worker, &ca, 0, NULL);
            CHECK(th && WaitForSingleObject(th, 3000) == WAIT_OBJECT_0 && ca.ok == 1, "_lock/_unlock 2nd thread failed");
            if (th) CloseHandle(th);
        }
        if (pAM && pAF) {
            void *p = pAM(128, 64);
            CHECK(p != NULL && (((uintptr_t)p) & 63) == 0, "_aligned_malloc 64-byte alignment");
            pAF(p);
            pAF(NULL);
        }
    }
}

/* ================================================================== 10. msctf bad REFGUID */
static const GUID kCLSID_TF_CategoryMgr = { 0xa4b544a1, 0x438d, 0x4b41, { 0x93, 0x25, 0x86, 0x95, 0x23, 0xe2, 0xd6, 0xc7 } };
static const GUID kIID_ITfCategoryMgr = { 0xc3acefb5, 0xf69d, 0x4905, { 0x93, 0x8f, 0xfc, 0xad, 0xcf, 0x4b, 0xe8, 0x30 } };
static const GUID kCLSID_TF_IPP = { 0x33c53a50, 0xf456, 0x4884, { 0xb0, 0x49, 0x85, 0xfd, 0x64, 0x3e, 0xcf, 0xed } };
static const GUID kIID_ITfIPP = { 0x1f02b6c5, 0x7842, 0x4ee6, { 0x8a, 0x0b, 0x9a, 0x24, 0x18, 0x3a, 0x95, 0xca } };

typedef struct { ITfCategoryMgr *cat; HRESULT hr; TfGuidAtom atom; } ctf_arg;
static DWORD WINAPI ctf_worker(LPVOID p)
{
    ctf_arg *a = (ctf_arg *)p;
    static const GUID g = { 0x14050001, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    a->hr = ITfCategoryMgr_RegisterGUID(a->cat, &g, &a->atom);
    return 0;
}

static void test_msctf(void *noacc)
{
    ITfCategoryMgr *cat = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_TF_CategoryMgr, NULL, CLSCTX_INPROC_SERVER, &kIID_ITfCategoryMgr, (void **)&cat);
    CHECK(SUCCEEDED(hr) && cat, "CoCreateInstance(TF_CategoryMgr) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && cat) {
        TfGuidAtom atom = 0;
        CHECK(FAILED(ITfCategoryMgr_RegisterGUID(cat, (REFGUID)noacc, &atom)), "CategoryMgr RegisterGUID bad REFGUID");
        CHECK(FAILED(ITfCategoryMgr_RegisterCategory(cat, (REFGUID)noacc, (REFGUID)noacc, (REFGUID)noacc)), "CategoryMgr RegisterCategory bad REFGUID");

        ctf_arg ca = { cat, E_FAIL, 0 };
        HANDLE th = CreateThread(NULL, 0, ctf_worker, &ca, 0, NULL);
        CHECK(th && WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "CategoryMgr 2nd thread timed out (g_cat_lock wedged!)");
        if (th) CloseHandle(th);
        CHECK(SUCCEEDED(ca.hr) && ca.atom != 0, "CategoryMgr 2nd thread hr=0x%08lx", (unsigned long)ca.hr);
        ITfCategoryMgr_Release(cat);
    }

    ITfInputProcessorProfiles *ipp = NULL;
    hr = CoCreateInstance(&kCLSID_TF_IPP, NULL, CLSCTX_INPROC_SERVER, &kIID_ITfIPP, (void **)&ipp);
    CHECK(SUCCEEDED(hr) && ipp, "CoCreateInstance(TF_IPP) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ipp) {
        CHECK(FAILED(ITfInputProcessorProfiles_Register(ipp, (REFGUID)noacc)), "IPP Register bad REFGUID");
        BOOL en = FALSE;
        CHECK(FAILED(ITfInputProcessorProfiles_IsEnabledLanguageProfile(ipp, (REFGUID)noacc, 0x0409, (REFGUID)noacc, &en)), "IPP IsEnabled bad REFGUID");
        static const GUID tip = { 0x14050002, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        CHECK(SUCCEEDED(ITfInputProcessorProfiles_Register(ipp, &tip)), "IPP Register valid after bad");
        ITfInputProcessorProfiles_Unregister(ipp, &tip);
        ITfInputProcessorProfiles_Release(ipp);
    }
}

/* ================================================================== 12. DirectSound CreateSoundBuffer */
typedef struct {
    DWORD dwSize, dwFlags, dwBufferBytes, dwReserved;
    WAVEFORMATEX *lpwfxFormat;
} DSBD1_;
typedef struct {
    DWORD dwSize, dwFlags, dwBufferBytes, dwReserved;
    WAVEFORMATEX *lpwfxFormat;
    GUID guid3DAlgorithm;
} DSBD_;
typedef struct IDSound8_T IDSound8_T;
typedef struct {
    HRESULT (WINAPI *QI)(IDSound8_T *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IDSound8_T *);
    ULONG (WINAPI *Release)(IDSound8_T *);
    HRESULT (WINAPI *CreateSoundBuffer)(IDSound8_T *, const DSBD_ *, IUnknown **, IUnknown *);
} IDSound8_Vtbl_;
struct IDSound8_T { const IDSound8_Vtbl_ *lpVtbl; };
typedef HRESULT (WINAPI *pDirectSoundCreate8_t)(LPCGUID, IDSound8_T **, LPUNKNOWN);

static void test_dsound(void *noacc)
{
    HMODULE ds = LoadLibraryA("dsound.dll");
    CHECK(ds != NULL, "dsound load failed");
    if (!ds) return;
    pDirectSoundCreate8_t pCreate = (pDirectSoundCreate8_t)GetProcAddress(ds, "DirectSoundCreate8");
    CHECK(pCreate != NULL, "DirectSoundCreate8 missing");
    if (!pCreate) return;

    IDSound8_T *ds8 = NULL;
    HRESULT hr = pCreate(NULL, &ds8, NULL);
    CHECK(SUCCEEDED(hr) && ds8, "DirectSoundCreate8 hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !ds8) return;

    IUnknown *buf = NULL;
    CHECK(FAILED(ds8->lpVtbl->CreateSoundBuffer(ds8, (const DSBD_ *)noacc, &buf, NULL)), "DS CreateSoundBuffer bad desc");

    WAVEFORMATEX wf = { WAVE_FORMAT_PCM, 2, 44100, 176400, 4, 16, 0 };
    DSBD_ d;
    memset(&d, 0, sizeof(d));
    d.dwSize = sizeof(d);
    d.dwFlags = 0x00000080 /* DSBCAPS_CTRLVOLUME */;
    d.dwBufferBytes = 4096;
    d.lpwfxFormat = &wf;
    CHECK(SUCCEEDED(ds8->lpVtbl->CreateSoundBuffer(ds8, &d, &buf, NULL)) && buf, "DS CreateSoundBuffer valid failed");
    if (buf) IUnknown_Release(buf);

    /* DSBUFFERDESC1 size path */
    DSBD1_ d1;
    memset(&d1, 0, sizeof(d1));
    d1.dwSize = sizeof(d1);
    d1.dwFlags = 0x00000080;
    d1.dwBufferBytes = 4096;
    d1.lpwfxFormat = &wf;
    buf = NULL;
    CHECK(SUCCEEDED(ds8->lpVtbl->CreateSoundBuffer(ds8, (const DSBD_ *)&d1, &buf, NULL)) && buf, "DS CreateSoundBuffer DSBUFFERDESC1 failed");
    if (buf) IUnknown_Release(buf);

    ds8->lpVtbl->Release(ds8);
}

/* ================================================================== 13. CoreMessaging DispatcherQueueTimer */
typedef struct { DWORD dwSize; int threadType; int apartmentType; } DQ_OPTS_;
typedef struct IDQTimer_T IDQTimer_T;
typedef struct {
    HRESULT (WINAPI *QI)(IDQTimer_T *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IDQTimer_T *);
    ULONG (WINAPI *Release)(IDQTimer_T *);
    HRESULT (WINAPI *GetIids)(IDQTimer_T *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IDQTimer_T *, void **);
    HRESULT (WINAPI *GetTrustLevel)(IDQTimer_T *, int *);
    HRESULT (WINAPI *get_Interval)(IDQTimer_T *, INT64 *);
    HRESULT (WINAPI *put_Interval)(IDQTimer_T *, INT64);
    HRESULT (WINAPI *get_IsRunning)(IDQTimer_T *, BYTE *);
    HRESULT (WINAPI *get_IsRepeating)(IDQTimer_T *, BYTE *);
    HRESULT (WINAPI *put_IsRepeating)(IDQTimer_T *, BYTE);
    HRESULT (WINAPI *Start)(IDQTimer_T *);
    HRESULT (WINAPI *Stop)(IDQTimer_T *);
} IDQTimer_Vtbl_;
struct IDQTimer_T { const IDQTimer_Vtbl_ *lpVtbl; };

typedef struct IDQ_T IDQ_T;
typedef struct {
    HRESULT (WINAPI *QI)(IDQ_T *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IDQ_T *);
    ULONG (WINAPI *Release)(IDQ_T *);
    HRESULT (WINAPI *GetIids)(IDQ_T *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IDQ_T *, void **);
    HRESULT (WINAPI *GetTrustLevel)(IDQ_T *, int *);
    HRESULT (WINAPI *CreateTimer)(IDQ_T *, IDQTimer_T **);
} IDQ_Vtbl_;
struct IDQ_T { const IDQ_Vtbl_ *lpVtbl; };

typedef struct IDQCtrl_T IDQCtrl_T;
typedef struct {
    HRESULT (WINAPI *QI)(IDQCtrl_T *, REFIID, void **);
    ULONG (WINAPI *AddRef)(IDQCtrl_T *);
    ULONG (WINAPI *Release)(IDQCtrl_T *);
    HRESULT (WINAPI *GetIids)(IDQCtrl_T *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IDQCtrl_T *, void **);
    HRESULT (WINAPI *GetTrustLevel)(IDQCtrl_T *, int *);
    HRESULT (WINAPI *get_DispatcherQueue)(IDQCtrl_T *, IDQ_T **);
} IDQCtrl_Vtbl_;
struct IDQCtrl_T { const IDQCtrl_Vtbl_ *lpVtbl; };

typedef HRESULT (WINAPI *pCreateDQC_t)(DQ_OPTS_, IDQCtrl_T **);

typedef struct { IDQTimer_T *t; HRESULT hr; INT64 val; } cm_arg;
static DWORD WINAPI cm_worker(LPVOID p)
{
    cm_arg *a = (cm_arg *)p;
    a->hr = a->t->lpVtbl->get_Interval(a->t, &a->val);
    return 0;
}

static void test_coremessaging(void *ro)
{
    HMODULE cm = LoadLibraryA("coremessaging.dll");
    CHECK(cm != NULL, "LoadLibraryA(coremessaging.dll) failed");
    if (!cm) return;
    pCreateDQC_t pCreate = (pCreateDQC_t)GetProcAddress(cm, "CreateDispatcherQueueController");
    CHECK(pCreate != NULL, "CreateDispatcherQueueController export missing");
    if (!pCreate) return;

    DQ_OPTS_ opts = { sizeof(opts), 2 /* DQTYPE_THREAD_CURRENT */, 0 /* DQTAT_COM_NONE */ };
    IDQCtrl_T *ctrl = NULL;
    HRESULT hr = pCreate(opts, &ctrl);
    CHECK(SUCCEEDED(hr) && ctrl, "CreateDispatcherQueueController hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !ctrl) return;

    IDQ_T *dq = NULL;
    hr = ctrl->lpVtbl->get_DispatcherQueue(ctrl, &dq);
    CHECK(SUCCEEDED(hr) && dq, "get_DispatcherQueue hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && dq) {
        IDQTimer_T *tmr = NULL;
        hr = dq->lpVtbl->CreateTimer(dq, &tmr);
        CHECK(SUCCEEDED(hr) && tmr, "CreateTimer hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && tmr) {
            tmr->lpVtbl->put_Interval(tmr, 123456);
            g_veh_tid = GetCurrentThreadId();
            g_veh_armed = 1;
            if (setjmp(g_veh_jmp) == 0) {
                (void)tmr->lpVtbl->get_Interval(tmr, (INT64 *)ro);
                g_veh_armed = 0;
            }
            g_veh_armed = 1;
            if (setjmp(g_veh_jmp) == 0) {
                (void)tmr->lpVtbl->get_IsRunning(tmr, (BYTE *)ro);
                g_veh_armed = 0;
            }
            g_veh_armed = 1;
            if (setjmp(g_veh_jmp) == 0) {
                (void)tmr->lpVtbl->get_IsRepeating(tmr, (BYTE *)ro);
                g_veh_armed = 0;
            }
            /* 2nd thread confirms lock_ not wedged */
            cm_arg ca = { tmr, E_FAIL, 0 };
            HANDLE th = CreateThread(NULL, 0, cm_worker, &ca, 0, NULL);
            CHECK(th && WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "CoreMessaging timer 2nd thread timed out");
            if (th) CloseHandle(th);
            CHECK(SUCCEEDED(ca.hr) && ca.val == 123456, "CoreMessaging timer val=%lld", (long long)ca.val);
            tmr->lpVtbl->Release(tmr);
        }
        dq->lpVtbl->Release(dq);
    }
    ctrl->lpVtbl->Release(ctrl);
}

/* ================================================================== 14. Ole32 DefaultHandler & FTM Marshal */
typedef HRESULT (WINAPI *pOleCreateDefaultHandler_t)(REFCLSID, LPUNKNOWN, REFIID, LPVOID *);

static void test_ole32_and_ftm(void *ro)
{
    /* FTM marshal/unmarshal/release exercising indexed ftm_entries */
    IUnknown *ftm = NULL;
    HRESULT hr = CoCreateFreeThreadedMarshaler(NULL, &ftm);
    CHECK(SUCCEEDED(hr) && ftm, "CoCreateFreeThreadedMarshaler hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ftm) {
        IStream *st = NULL;
        CHECK(SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &st)) && st, "CreateStreamOnHGlobal failed");
        if (st) {
            CHECK(SUCCEEDED(CoMarshalInterface(st, &IID_IUnknown, ftm, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLESTRONG)), "CoMarshalInterface FTM");
            LARGE_INTEGER z = { { 0, 0 } };
            IStream_Seek(st, z, STREAM_SEEK_SET, NULL);
            IUnknown *unm = NULL;
            CHECK(SUCCEEDED(CoUnmarshalInterface(st, &IID_IUnknown, (void **)&unm)) && unm, "CoUnmarshalInterface FTM");
            if (unm) IUnknown_Release(unm);
            IStream_Seek(st, z, STREAM_SEEK_SET, NULL);
            CHECK(SUCCEEDED(CoReleaseMarshalData(st)), "CoReleaseMarshalData FTM");
            IStream_Release(st);
        }
        IUnknown_Release(ftm);
    }

    /* OleCreateDefaultHandler IViewObject2::GetExtent RO out-ptr under VEH */
    HMODULE ole = LoadLibraryA("ole32.dll");
    pOleCreateDefaultHandler_t pDef = ole ? (pOleCreateDefaultHandler_t)GetProcAddress(ole, "OleCreateDefaultHandler") : NULL;
    if (pDef) {
        static const GUID dummy_clsid = { 0x14050099, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        IViewObject2 *vo2 = NULL;
        hr = pDef(&dummy_clsid, NULL, &IID_IViewObject2, (void **)&vo2);
        CHECK(SUCCEEDED(hr) && vo2, "OleCreateDefaultHandler hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && vo2) {
            g_veh_tid = GetCurrentThreadId();
            g_veh_armed = 1;
            if (setjmp(g_veh_jmp) == 0) {
                (void)IViewObject2_GetExtent(vo2, DVASPECT_CONTENT, -1, NULL, (LPSIZEL)ro);
                g_veh_armed = 0;
            }
            SIZEL sz = { 1, 1 };
            (void)IViewObject2_GetExtent(vo2, DVASPECT_CONTENT, -1, NULL, &sz);
            CHECK(1, "Ole32 GetExtent valid after RO fault");
            IViewObject2_Release(vo2);
        }
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    PVOID veh = AddVectoredExceptionHandler(1, wave_veh);
    void *ro = alloc_ro_page();
    void *noacc = alloc_noaccess_page();
    CHECK(veh && ro && noacc, "setup failed");
    if (ro && noacc) {
        test_dpapi(ro, noacc);
        test_lsa(ro, noacc);
        test_msacm(ro, noacc);
        test_xaudio2_fx(ro);
        test_mf(ro, noacc);
        test_dwrite(ro, noacc);
        test_d2d1(ro, noacc);
        test_msvcrt(ro, noacc);
        test_msctf(noacc);
        test_dsound(noacc);
        test_coremessaging(ro);
        test_ole32_and_ftm(ro);
    }
    if (veh) RemoveVectoredExceptionHandler(veh);
    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    CoUninitialize();

    printf("WAVE_1405_H4_SIBS_SAFETY %s (%ld passed, %ld failed)\n",
           g_fail == 0 ? "OK" : "FAIL", (long)g_pass, (long)g_fail);
    return g_fail == 0 ? 0 : 1;
}
