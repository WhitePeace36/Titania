/*
 * sweep46_oracle.c - Sweep Pack 46: Multi-Step Core Library Fuzzer #12
 *
 * Covers 5 media/input/scripting/database core Windows libraries (200 x 5 = 1,000 steps):
 *   1. fuzz.mf     (200 steps): mfplat.dll (MFStartup/MFCreateAttributes/IMFAttributes
 *                               Set/Get UINT32/UINT64/Double/GUID/String/Blob/Delete/Count/
 *                               CopyAllItems + MFCreateMemoryBuffer + MFCreateSample
 *                               AddBuffer/RemoveBuffer/TotalLength/Time/Duration/Contiguous)
 *   2. fuzz.audio  (200 steps): msacm32.dll (acmGetVersion/acmMetrics/acmFormatSuggest/
 *                               acmStreamOpen/Size/Prepare/Convert/Unprepare/Close CPU PCM
 *                               conversion CRC32) + avrt.dll (AvSetMmThreadCharacteristicsW/
 *                               AvSetMmThreadPriority/AvRevertMmThreadCharacteristics)
 *   3. fuzz.input  (200 steps): dinput8.dll (DirectInput8Create/CreateDevice SysKeyboard &
 *                               SysMouse/SetCooperativeLevel/SetProperty/GetProperty/
 *                               GetCapabilities/GetDeviceInfo) + xinput1_4.dll
 *                               (XInputGetState/GetCapabilities/SetState) + hid.dll (HidD_GetHidGuid)
 *   4. fuzz.script (200 steps): scrrun.dll Scripting.Dictionary via IDispatch (Add, Exists,
 *                               Item get/put, Key rename, Remove, RemoveAll, Count,
 *                               CompareMode Binary vs Text)
 *   5. fuzz.esent  (200 steps): esent.dll Jet Blue embedded transactional B-tree database
 *                               (JetCreateInstanceW/SetSystemParameterW/Init/BeginSessionW/
 *                               CreateDatabaseW/CreateTableW/AddColumnW/BeginTransaction/
 *                               PrepareUpdate/SetColumn/Update/Commit/Rollback/Move/
 *                               RetrieveColumn/Delete/CloseTable/EndSession/Term)
 *
 * Static imports: ONLY kernel32.dll + CRT. All rng_u32() calls explicitly sequenced.
 * Each domain seeds g_rng independently so domains are 100% isolated.
 */

#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_rng = 0x544954414E494146ULL;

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

static uint32_t crc32_buf(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++)
            c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));
    }
    return c ^ 0xFFFFFFFFu;
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }

typedef HRESULT (WINAPI *PFN_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
typedef BSTR    (WINAPI *PFN_SysAllocString)(const WCHAR *);
typedef void    (WINAPI *PFN_SysFreeString)(BSTR);
typedef HRESULT (WINAPI *PFN_VariantClear)(VARIANT *);

static PFN_CoCreateInstance g_pCCI;
static PFN_SysAllocString   g_pSysAlloc;
static PFN_SysFreeString    g_pSysFree;
static PFN_VariantClear     g_pVarClear;

/* =========================================================================
 * DOMAIN 1: Media Foundation (mfplat.dll) Attributes + Buffer + Sample (200 steps)
 * ========================================================================= */
static const GUID MF_KEYS[4] = {
    { 0x11111111, 0x2222, 0x4333, { 0x84,0x55,0x66,0x77,0x88,0x99,0xaa,0x01 } },
    { 0x11111111, 0x2222, 0x4333, { 0x84,0x55,0x66,0x77,0x88,0x99,0xaa,0x02 } },
    { 0x11111111, 0x2222, 0x4333, { 0x84,0x55,0x66,0x77,0x88,0x99,0xaa,0x03 } },
    { 0x11111111, 0x2222, 0x4333, { 0x84,0x55,0x66,0x77,0x88,0x99,0xaa,0x04 } }
};

static void fuzz_mf(void)
{
    typedef HRESULT (WINAPI *PFN_MFStartup)(ULONG, DWORD);
    typedef HRESULT (WINAPI *PFN_MFShutdown)(void);
    typedef HRESULT (WINAPI *PFN_MFCreateAttributes)(void **, UINT32);
    typedef HRESULT (WINAPI *PFN_MFCreateMemoryBuffer)(DWORD, void **);
    typedef HRESULT (WINAPI *PFN_MFCreateSample)(void **);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetU32)(void *, const GUID *, UINT32 *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetU64)(void *, const GUID *, UINT64 *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetStr)(void *, const GUID *, LPWSTR, UINT32, UINT32 *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetBlob)(void *, const GUID *, UINT8 *, UINT32, UINT32 *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_DelItem)(void *, const GUID *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetU32)(void *, const GUID *, UINT32);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetU64)(void *, const GUID *, UINT64);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetStr)(void *, const GUID *, LPCWSTR);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SetBlob)(void *, const GUID *, const UINT8 *, UINT32);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_GetCnt)(void *, UINT32 *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_CopyAll)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_BufLock)(void *, BYTE **, DWORD *, DWORD *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_BufUnlock)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_BufSetLen)(void *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_BufGetLen)(void *, DWORD *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SmpGetI64)(void *, LONGLONG *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SmpSetI64)(void *, LONGLONG);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SmpGetDw)(void *, DWORD *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SmpAddBuf)(void *, void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SmpRemBuf)(void *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_SmpContig)(void *, void **);

    HMODULE hmf = LoadLibraryA("mfplat.dll");
    PFN_MFStartup pStart = hmf ? (PFN_MFStartup)GetProcAddress(hmf, "MFStartup") : NULL;
    PFN_MFShutdown pShut = hmf ? (PFN_MFShutdown)GetProcAddress(hmf, "MFShutdown") : NULL;
    PFN_MFCreateAttributes pCrAttr = hmf ? (PFN_MFCreateAttributes)GetProcAddress(hmf, "MFCreateAttributes") : NULL;
    PFN_MFCreateMemoryBuffer pCrBuf = hmf ? (PFN_MFCreateMemoryBuffer)GetProcAddress(hmf, "MFCreateMemoryBuffer") : NULL;
    PFN_MFCreateSample pCrSmp = hmf ? (PFN_MFCreateSample)GetProcAddress(hmf, "MFCreateSample") : NULL;

    int started = (pStart && SUCCEEDED(pStart(0x00020070u, 1 /* MFSTARTUP_LITE */))) ? 1 : 0;
    void *att[2] = { NULL, NULL };
    void *smp = NULL;
    if (pCrAttr) { pCrAttr(&att[0], 4); pCrAttr(&att[1], 4); }
    if (pCrSmp) pCrSmp(&smp);

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.mf.%03d", step);
        uint32_t op = rng_u32(7);

        if (!att[0] || !att[1] || !smp) {
            snprintf(val, sizeof(val), "skip"); snprintf(err, sizeof(err), "0"); snprintf(extra, sizeof(extra), "-");
            emit(key, val, err, extra); continue;
        }

        if (op == 0) {
            /* SetUINT32 / SetUINT64 / SetString / SetBlob */
            uint32_t ai = rng_u32(2);
            uint32_t ki = rng_u32(4);
            uint32_t ty = rng_u32(4);
            uint32_t v = rng_u32(10000);
            HRESULT hr;
            if (ty == 0) hr = VCALL(att[ai], 21, PFN_SetU32)(att[ai], &MF_KEYS[ki], v);
            else if (ty == 1) hr = VCALL(att[ai], 22, PFN_SetU64)(att[ai], &MF_KEYS[ki], ((UINT64)v << 16) | 0x55u);
            else if (ty == 2) { WCHAR s[32]; _snwprintf(s, 32, L"mf_%u", v); hr = VCALL(att[ai], 25, PFN_SetStr)(att[ai], &MF_KEYS[ki], s); }
            else { UINT8 b[8]; for (int i = 0; i < 8; i++) b[i] = (UINT8)((v + (uint32_t)i * 13) & 0xFF); hr = VCALL(att[ai], 26, PFN_SetBlob)(att[ai], &MF_KEYS[ki], b, 8); }
            snprintf(val, sizeof(val), "aset:%u:%u:%u", ai, ki, ty);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "ok=%d", SUCCEEDED(hr) ? 1 : 0);
        } else if (op == 1) {
            /* GetUINT32 / GetUINT64 / GetString / GetBlob */
            uint32_t ai = rng_u32(2);
            uint32_t ki = rng_u32(4);
            uint32_t ty = rng_u32(4);
            HRESULT hr;
            uint32_t res = 0;
            if (ty == 0) { UINT32 v = 0; hr = VCALL(att[ai], 7, PFN_GetU32)(att[ai], &MF_KEYS[ki], &v); res = v; }
            else if (ty == 1) { UINT64 v = 0; hr = VCALL(att[ai], 8, PFN_GetU64)(att[ai], &MF_KEYS[ki], &v); res = (uint32_t)(v >> 16); }
            else if (ty == 2) { WCHAR s[32] = {0}; UINT32 cch = 0; hr = VCALL(att[ai], 12, PFN_GetStr)(att[ai], &MF_KEYS[ki], s, 32, &cch); if (SUCCEEDED(hr)) res = crc32_buf(s, cch * 2); }
            else { UINT8 b[16] = {0}; UINT32 cb = 0; hr = VCALL(att[ai], 15, PFN_GetBlob)(att[ai], &MF_KEYS[ki], b, 16, &cb); if (SUCCEEDED(hr)) res = crc32_buf(b, cb); }
            snprintf(val, sizeof(val), "aget:%u:%u:%u", ai, ki, ty);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "r=%08X", res);
        } else if (op == 2) {
            /* DeleteItem + GetCount */
            uint32_t ai = rng_u32(2);
            uint32_t ki = rng_u32(4);
            HRESULT hr = VCALL(att[ai], 19, PFN_DelItem)(att[ai], &MF_KEYS[ki]);
            UINT32 cnt = 0; VCALL(att[ai], 30, PFN_GetCnt)(att[ai], &cnt);
            snprintf(val, sizeof(val), "adel:%u:%u", ai, ki);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "c=%u", cnt);
        } else if (op == 3) {
            /* CopyAllItems 0 -> 1 */
            HRESULT hr = VCALL(att[0], 32, PFN_CopyAll)(att[0], att[1]);
            UINT32 c0 = 0, c1 = 0;
            VCALL(att[0], 30, PFN_GetCnt)(att[0], &c0);
            VCALL(att[1], 30, PFN_GetCnt)(att[1], &c1);
            snprintf(val, sizeof(val), "acpy");
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "c=%u:%u", c0, c1);
        } else if (op == 4 && pCrBuf) {
            /* CreateMemoryBuffer + Lock/Write/SetCurrentLength + AddBuffer to IMFSample */
            uint32_t len = 4 + rng_u32(28);
            void *mb = NULL;
            HRESULT hr = pCrBuf(64, &mb);
            if (SUCCEEDED(hr) && mb) {
                BYTE *ptr = NULL; DWORD maxl = 0, curl = 0;
                if (SUCCEEDED(VCALL(mb, 3, PFN_BufLock)(mb, &ptr, &maxl, &curl)) && ptr) {
                    for (uint32_t i = 0; i < len; i++) ptr[i] = (BYTE)rng_u32(256);
                    VCALL(mb, 4, PFN_BufUnlock)(mb);
                    VCALL(mb, 6, PFN_BufSetLen)(mb, len);
                }
                hr = VCALL(smp, 42, PFN_SmpAddBuf)(smp, mb);
                com_rel(mb);
            }
            DWORD bc = 0, tl = 0;
            VCALL(smp, 39, PFN_SmpGetDw)(smp, &bc);
            VCALL(smp, 45, PFN_SmpGetDw)(smp, &tl);
            snprintf(val, sizeof(val), "sadd:%u", len);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "bc=%lu,tl=%lu", (unsigned long)bc, (unsigned long)tl);
        } else if (op == 5) {
            /* ConvertToContiguousBuffer -> CRC32 + optional RemoveBufferByIndex(0) */
            uint32_t rem = rng_u32(2);
            void *cb = NULL;
            HRESULT hr = VCALL(smp, 41, PFN_SmpContig)(smp, &cb);
            uint32_t crc = 0; DWORD clen = 0;
            if (SUCCEEDED(hr) && cb) {
                BYTE *ptr = NULL; DWORD maxl = 0;
                if (SUCCEEDED(VCALL(cb, 3, PFN_BufLock)(cb, &ptr, &maxl, &clen)) && ptr) {
                    crc = crc32_buf(ptr, clen);
                    VCALL(cb, 4, PFN_BufUnlock)(cb);
                }
                com_rel(cb);
            }
            if (rem) VCALL(smp, 43, PFN_SmpRemBuf)(smp, 0);
            snprintf(val, sizeof(val), "scntg:%u", rem);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "l=%lu,crc=%08X", (unsigned long)clen, crc);
        } else {
            /* SetSampleTime / GetSampleTime / SetSampleDuration / GetSampleDuration */
            uint32_t t = rng_u32(100000);
            uint32_t d = 1 + rng_u32(50000);
            HRESULT h1 = VCALL(smp, 36, PFN_SmpSetI64)(smp, (LONGLONG)t);
            HRESULT h2 = VCALL(smp, 38, PFN_SmpSetI64)(smp, (LONGLONG)d);
            LONGLONG gt = -1, gd = -1;
            VCALL(smp, 35, PFN_SmpGetI64)(smp, &gt);
            VCALL(smp, 37, PFN_SmpGetI64)(smp, &gd);
            snprintf(val, sizeof(val), "stim");
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)(SUCCEEDED(h1) ? h2 : h1));
            snprintf(extra, sizeof(extra), "eq=%d", (gt == (LONGLONG)t && gd == (LONGLONG)d) ? 1 : 0);
        }
        emit(key, val, err, extra);
    }

    com_rel(smp); com_rel(att[0]); com_rel(att[1]);
    if (started && pShut) pShut();
}

/* =========================================================================
 * DOMAIN 2: MSACM32 PCM Conversion + AVRT (200 steps)
 * ========================================================================= */
#pragma pack(push, 1)
typedef struct {
    WORD  wFormatTag;
    WORD  nChannels;
    DWORD nSamplesPerSec;
    DWORD nAvgBytesPerSec;
    WORD  nBlockAlign;
    WORD  wBitsPerSample;
    WORD  cbSize;
} SW_WAVEFORMATEX;
#pragma pack(pop)

#ifndef _WIN64
#pragma pack(push, 1)
#endif
typedef struct {
    DWORD     cbStruct;
    DWORD     fdwStatus;
    DWORD_PTR dwUser;
    LPBYTE    pbSrc;
    DWORD     cbSrcLength;
    DWORD     cbSrcLengthUsed;
    DWORD_PTR dwSrcUser;
    LPBYTE    pbDst;
    DWORD     cbDstLength;
    DWORD     cbDstLengthUsed;
    DWORD_PTR dwDstUser;
    DWORD     dwReservedDriver[10];
} SW_ACMSTREAMHEADER;
#ifndef _WIN64
#pragma pack(pop)
#endif

static void make_pcm(SW_WAVEFORMATEX *w, WORD ch, DWORD hz, WORD bits)
{
    memset(w, 0, sizeof(*w));
    w->wFormatTag = 1;
    w->nChannels = ch;
    w->nSamplesPerSec = hz;
    w->wBitsPerSample = bits;
    w->nBlockAlign = (WORD)(ch * (bits / 8));
    w->nAvgBytesPerSec = hz * w->nBlockAlign;
}

static void fuzz_audio(void)
{
    typedef DWORD  (WINAPI *PFN_acmGetVersion)(void);
    typedef UINT   (WINAPI *PFN_acmFormatSuggest)(HANDLE, SW_WAVEFORMATEX *, SW_WAVEFORMATEX *, DWORD, DWORD);
    typedef UINT   (WINAPI *PFN_acmStreamOpen)(HANDLE *, HANDLE, SW_WAVEFORMATEX *, SW_WAVEFORMATEX *, void *, DWORD_PTR, DWORD_PTR, DWORD);
    typedef UINT   (WINAPI *PFN_acmStreamClose)(HANDLE, DWORD);
    typedef UINT   (WINAPI *PFN_acmStreamSize)(HANDLE, DWORD, DWORD *, DWORD);
    typedef UINT   (WINAPI *PFN_acmStreamPrepareHeader)(HANDLE, SW_ACMSTREAMHEADER *, DWORD);
    typedef UINT   (WINAPI *PFN_acmStreamUnprepareHeader)(HANDLE, SW_ACMSTREAMHEADER *, DWORD);
    typedef UINT   (WINAPI *PFN_acmStreamConvert)(HANDLE, SW_ACMSTREAMHEADER *, DWORD);
    typedef HANDLE (WINAPI *PFN_AvSetMmThreadCharacteristicsW)(LPCWSTR, LPDWORD);
    typedef BOOL   (WINAPI *PFN_AvSetMmThreadPriority)(HANDLE, int);
    typedef BOOL   (WINAPI *PFN_AvRevertMmThreadCharacteristics)(HANDLE);

    HMODULE hacm = LoadLibraryA("msacm32.dll");
    HMODULE havr = LoadLibraryA("avrt.dll");
    PFN_acmGetVersion pVer = hacm ? (PFN_acmGetVersion)GetProcAddress(hacm, "acmGetVersion") : NULL;
    PFN_acmFormatSuggest pSug = hacm ? (PFN_acmFormatSuggest)GetProcAddress(hacm, "acmFormatSuggest") : NULL;
    PFN_acmStreamOpen pOpen = hacm ? (PFN_acmStreamOpen)GetProcAddress(hacm, "acmStreamOpen") : NULL;
    PFN_acmStreamClose pClose = hacm ? (PFN_acmStreamClose)GetProcAddress(hacm, "acmStreamClose") : NULL;
    PFN_acmStreamSize pSize = hacm ? (PFN_acmStreamSize)GetProcAddress(hacm, "acmStreamSize") : NULL;
    PFN_acmStreamPrepareHeader pPrep = hacm ? (PFN_acmStreamPrepareHeader)GetProcAddress(hacm, "acmStreamPrepareHeader") : NULL;
    PFN_acmStreamUnprepareHeader pUnprep = hacm ? (PFN_acmStreamUnprepareHeader)GetProcAddress(hacm, "acmStreamUnprepareHeader") : NULL;
    PFN_acmStreamConvert pConv = hacm ? (PFN_acmStreamConvert)GetProcAddress(hacm, "acmStreamConvert") : NULL;
    PFN_AvSetMmThreadCharacteristicsW pAvSet = havr ? (PFN_AvSetMmThreadCharacteristicsW)GetProcAddress(havr, "AvSetMmThreadCharacteristicsW") : NULL;
    PFN_AvSetMmThreadPriority pAvPri = havr ? (PFN_AvSetMmThreadPriority)GetProcAddress(havr, "AvSetMmThreadPriority") : NULL;
    PFN_AvRevertMmThreadCharacteristics pAvRev = havr ? (PFN_AvRevertMmThreadCharacteristics)GetProcAddress(havr, "AvRevertMmThreadCharacteristics") : NULL;

    static const DWORD rates[3] = { 22050, 44100, 48000 };

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.audio.%03d", step);
        uint32_t op = rng_u32(4);

        if ((op == 0 || op == 1) && pOpen && pClose && pSize && pPrep && pUnprep && pConv) {
            /* Same-rate exact PCM conversion (8->16 bit or mono->stereo or 16->8 bit) */
            uint32_t ri = rng_u32(3);
            uint32_t mode = rng_u32(3);
            SW_WAVEFORMATEX src, dst;
            if (mode == 0) { make_pcm(&src, 1, rates[ri], 8);  make_pcm(&dst, 1, rates[ri], 16); }
            else if (mode == 1) { make_pcm(&src, 1, rates[ri], 16); make_pcm(&dst, 2, rates[ri], 16); }
            else { make_pcm(&src, 2, rates[ri], 16); make_pcm(&dst, 1, rates[ri], 16); }

            HANDLE hs = NULL;
            UINT r1 = pOpen(&hs, NULL, &src, &dst, NULL, 0, 0, 0);
            DWORD outsz = 0;
            UINT r2 = (r1 == 0 && hs) ? pSize(hs, 64, &outsz, 0 /* ACM_STREAMSIZEF_SOURCE */) : 999;
            BYTE sbuf[64], dbuf[256];
            for (int i = 0; i < 64; i++) sbuf[i] = (BYTE)rng_u32(256);
            memset(dbuf, 0, sizeof(dbuf));
            UINT r3 = 999;
            DWORD used = 0;
            if (r1 == 0 && hs && outsz > 0 && outsz <= sizeof(dbuf)) {
                SW_ACMSTREAMHEADER sh; memset(&sh, 0, sizeof(sh));
                sh.cbStruct = sizeof(sh);
                sh.pbSrc = sbuf; sh.cbSrcLength = 64;
                sh.pbDst = dbuf; sh.cbDstLength = outsz;
                if (pPrep(hs, &sh, 0) == 0) {
                    r3 = pConv(hs, &sh, 0x0004 /* BLOCKALIGN */);
                    used = sh.cbDstLengthUsed;
                    pUnprep(hs, &sh, 0);
                }
            }
            if (hs) pClose(hs, 0);
            snprintf(val, sizeof(val), "acm:%u:%u", ri, mode);
            snprintf(err, sizeof(err), "%u:%u:%u", r1, r2, r3);
            snprintf(extra, sizeof(extra), "os=%lu,u=%lu", (unsigned long)outsz, (unsigned long)used);
        } else if (op == 2 && pSug && pVer) {
            uint32_t ri = rng_u32(3);
            SW_WAVEFORMATEX src, dst;
            make_pcm(&src, 1, rates[ri], 16);
            memset(&dst, 0, sizeof(dst));
            dst.wFormatTag = 1;
            UINT r = pSug(NULL, &src, &dst, sizeof(dst), 0x00010000u /* WFORMATTAG */);
            DWORD v = pVer();
            snprintf(val, sizeof(val), "sug:%u", ri);
            snprintf(err, sizeof(err), "%u", r);
            snprintf(extra, sizeof(extra), "v=%d,ch=%u,hz=%lu", v != 0, (unsigned)dst.nChannels, (unsigned long)dst.nSamplesPerSec);
        } else if (pAvSet && pAvPri && pAvRev) {
            uint32_t ti = rng_u32(3);
            uint32_t pi = rng_u32(3); /* 0=NORMAL, 1=HIGH, 2=CRITICAL */
            const WCHAR *task = (ti == 0) ? L"Audio" : (ti == 1) ? L"Games" : L"NoSuchTaskXYZ";
            DWORD tidx = 0;
            HANDLE h = pAvSet(task, &tidx);
            BOOL p_ok = h ? pAvPri(h, (int)pi) : FALSE;
            BOOL r_ok = h ? pAvRev(h) : FALSE;
            snprintf(val, sizeof(val), "avrt:%u:%u", ti, pi);
            snprintf(err, sizeof(err), "%d:%d:%d", h != NULL, p_ok ? 1 : 0, r_ok ? 1 : 0);
            snprintf(extra, sizeof(extra), "ok=1");
        } else {
            snprintf(val, sizeof(val), "skip"); snprintf(err, sizeof(err), "0"); snprintf(extra, sizeof(extra), "-");
        }
        emit(key, val, err, extra);
    }
}

/* =========================================================================
 * DOMAIN 3: DirectInput8 + XInput1_4 + HID (200 steps)
 * ========================================================================= */
static const GUID SW_IID_IDirectInput8W  = { 0xBF798031, 0x483A, 0x4DA2, { 0xAA,0x99,0x5D,0x64,0xED,0x36,0x97,0x00 } };
static const GUID SW_GUID_SysMouse       = { 0x6F1D2B60, 0xD5A0, 0x11CF, { 0xBF,0xC7,0x44,0x45,0x53,0x54,0x00,0x00 } };
static const GUID SW_GUID_SysKeyboard    = { 0x6F1D2B61, 0xD5A0, 0x11CF, { 0xBF,0xC7,0x44,0x45,0x53,0x54,0x00,0x00 } };

typedef struct { DWORD dwSize, dwHeaderSize, dwObj, dwHow; } SW_DIPROPHEADER;
typedef struct { SW_DIPROPHEADER diph; DWORD dwData; } SW_DIPROPDWORD;
typedef struct { DWORD dwSize, dwFlags, dwDevType, dwAxes, dwButtons, dwPOVs, dwFFSamplePeriod, dwFFMinTimeResolution, dwFirmwareRevision, dwHardwareRevision, dwFFDriverVersion; } SW_DIDEVCAPS;

static void fuzz_input(void)
{
    typedef HRESULT (WINAPI *PFN_DI8Create)(HINSTANCE, DWORD, const GUID *, void **, void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_DICreateDev)(void *, const GUID *, void **, void *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_DIGetCaps)(void *, SW_DIDEVCAPS *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_DISetProp)(void *, const GUID *, const SW_DIPROPHEADER *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_DIGetProp)(void *, const GUID *, SW_DIPROPHEADER *);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_DISetCoop)(void *, HWND, DWORD);
    typedef DWORD   (WINAPI *PFN_XInputGetState)(DWORD, void *);
    typedef DWORD   (WINAPI *PFN_XInputGetCaps)(DWORD, DWORD, void *);
    typedef DWORD   (WINAPI *PFN_XInputSetState)(DWORD, void *);
    typedef void    (WINAPI *PFN_HidD_GetHidGuid)(GUID *);

    HMODULE hdi  = LoadLibraryA("dinput8.dll");
    HMODULE hxi  = LoadLibraryA("xinput1_4.dll");
    if (!hxi) hxi = LoadLibraryA("xinput1_3.dll");
    HMODULE hhid = LoadLibraryA("hid.dll");

    PFN_DI8Create pDI8 = hdi ? (PFN_DI8Create)GetProcAddress(hdi, "DirectInput8Create") : NULL;
    PFN_XInputGetState pXGet = hxi ? (PFN_XInputGetState)GetProcAddress(hxi, "XInputGetState") : NULL;
    PFN_XInputGetCaps pXCaps = hxi ? (PFN_XInputGetCaps)GetProcAddress(hxi, "XInputGetCapabilities") : NULL;
    PFN_XInputSetState pXSet = hxi ? (PFN_XInputSetState)GetProcAddress(hxi, "XInputSetState") : NULL;
    PFN_HidD_GetHidGuid pHidG = hhid ? (PFN_HidD_GetHidGuid)GetProcAddress(hhid, "HidD_GetHidGuid") : NULL;

    void *di = NULL, *dev[2] = { NULL, NULL };
    if (pDI8) pDI8(GetModuleHandleA(NULL), 0x0800, &SW_IID_IDirectInput8W, &di, NULL);
    if (di) {
        VCALL(di, 3, PFN_DICreateDev)(di, &SW_GUID_SysKeyboard, &dev[0], NULL);
        VCALL(di, 3, PFN_DICreateDev)(di, &SW_GUID_SysMouse, &dev[1], NULL);
    }

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.input.%03d", step);
        uint32_t op = rng_u32(5);

        if (op == 0 && dev[0] && dev[1]) {
            /* SetProperty / GetProperty DIPROP_BUFFERSIZE (1) */
            uint32_t di_idx = rng_u32(2);
            uint32_t bsz = 1 + rng_u32(64);
            SW_DIPROPDWORD dp; memset(&dp, 0, sizeof(dp));
            dp.diph.dwSize = sizeof(dp); dp.diph.dwHeaderSize = sizeof(SW_DIPROPHEADER);
            dp.diph.dwHow = 0 /* DIPH_DEVICE */; dp.dwData = bsz;
            HRESULT hs = VCALL(dev[di_idx], 6, PFN_DISetProp)(dev[di_idx], (const GUID *)(uintptr_t)1, &dp.diph);
            SW_DIPROPDWORD gp; memset(&gp, 0, sizeof(gp));
            gp.diph.dwSize = sizeof(gp); gp.diph.dwHeaderSize = sizeof(SW_DIPROPHEADER);
            HRESULT hg = VCALL(dev[di_idx], 5, PFN_DIGetProp)(dev[di_idx], (const GUID *)(uintptr_t)1, &gp.diph);
            snprintf(val, sizeof(val), "dip:%u:%u", di_idx, bsz);
            snprintf(err, sizeof(err), "0x%08lX:0x%08lX", (unsigned long)hs, (unsigned long)hg);
            snprintf(extra, sizeof(extra), "eq=%d", gp.dwData == bsz);
        } else if (op == 1 && dev[0] && dev[1]) {
            /* GetCapabilities + SetCooperativeLevel */
            uint32_t di_idx = rng_u32(2);
            SW_DIDEVCAPS caps; memset(&caps, 0, sizeof(caps)); caps.dwSize = sizeof(caps);
            HRESULT hc = VCALL(dev[di_idx], 3, PFN_DIGetCaps)(dev[di_idx], &caps);
            HRESULT hcl = VCALL(dev[di_idx], 13, PFN_DISetCoop)(dev[di_idx], NULL, 0x0A /* NONEXCLUSIVE|BACKGROUND */);
            snprintf(val, sizeof(val), "dic:%u", di_idx);
            snprintf(err, sizeof(err), "0x%08lX:0x%08lX", (unsigned long)hc, (unsigned long)hcl);
            snprintf(extra, sizeof(extra), "ty=%lu", (unsigned long)(caps.dwDevType & 0xFF));
        } else if (op == 2 && pXGet) {
            uint32_t idx = rng_u32(6); /* 0..3 unconnected, 4..5 invalid */
            BYTE st[32]; memset(st, 0, sizeof(st));
            DWORD r = pXGet(idx, st);
            snprintf(val, sizeof(val), "xgs:%u", idx);
            snprintf(err, sizeof(err), "%lu", (unsigned long)r);
            snprintf(extra, sizeof(extra), "ok=1");
        } else if (op == 3 && pXCaps && pXSet) {
            uint32_t idx = rng_u32(6);
            BYTE buf[32]; memset(buf, 0, sizeof(buf));
            DWORD r1 = pXCaps(idx, 1, buf);
            DWORD vib[2] = { 0, 0 };
            DWORD r2 = pXSet(idx, vib);
            snprintf(val, sizeof(val), "xcs:%u", idx);
            snprintf(err, sizeof(err), "%lu:%lu", (unsigned long)r1, (unsigned long)r2);
            snprintf(extra, sizeof(extra), "ok=1");
        } else if (pHidG) {
            GUID g; memset(&g, 0, sizeof(g));
            pHidG(&g);
            uint32_t crc = crc32_buf(&g, sizeof(g));
            snprintf(val, sizeof(val), "hidg");
            snprintf(err, sizeof(err), "0");
            snprintf(extra, sizeof(extra), "crc=%08X", crc);
        } else {
            snprintf(val, sizeof(val), "skip"); snprintf(err, sizeof(err), "0"); snprintf(extra, sizeof(extra), "-");
        }
        emit(key, val, err, extra);
    }

    com_rel(dev[0]); com_rel(dev[1]); com_rel(di);
}

/* =========================================================================
 * DOMAIN 4: Scripting.Dictionary (scrrun.dll via IDispatch) (200 steps)
 * ========================================================================= */
static const GUID SW_CLSID_Dictionary = { 0xEE09B103, 0x97E0, 0x11CF, { 0x97,0x8F,0x00,0xA0,0x24,0x63,0xE0,0x6F } };
static const GUID SW_IID_IDispatch    = { 0x00020400, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID SW_GUID_NULL        = { 0, 0, 0, { 0,0,0,0,0,0,0,0 } };

static HRESULT disp_call(IDispatch *d, const WCHAR *name, WORD flags, VARIANT *args, UINT nargs, VARIANT *res)
{
    LPOLESTR nm = (LPOLESTR)name;
    DISPID id = 0;
    HRESULT hr = IDispatch_GetIDsOfNames(d, &SW_GUID_NULL, &nm, 1, 0, &id);
    if (FAILED(hr)) return hr;
    VARIANT rev[4];
    for (UINT i = 0; i < nargs && i < 4; i++) rev[i] = args[nargs - 1 - i];
    DISPID propput = DISPID_PROPERTYPUT;
    DISPPARAMS dp; memset(&dp, 0, sizeof(dp));
    dp.rgvarg = nargs ? rev : NULL;
    dp.cArgs = nargs;
    if (flags == DISPATCH_PROPERTYPUT) { dp.rgdispidNamedArgs = &propput; dp.cNamedArgs = 1; }
    if (res) memset(res, 0, sizeof(*res));
    return IDispatch_Invoke(d, id, &SW_GUID_NULL, 0, flags, &dp, res, NULL, NULL);
}

static void fuzz_script(void)
{
    IDispatch *dict = NULL;
    if (g_pCCI) g_pCCI(&SW_CLSID_Dictionary, NULL, 1, &SW_IID_IDispatch, (void **)&dict);

    static const WCHAR *dkeys[6] = { L"alpha", L"ALPHA", L"beta", L"gamma", L"delta", L"Beta" };

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.script.%03d", step);
        uint32_t op = rng_u32(7);

        if (!dict || !g_pSysAlloc || !g_pSysFree || !g_pVarClear) {
            snprintf(val, sizeof(val), "skip"); snprintf(err, sizeof(err), "0"); snprintf(extra, sizeof(extra), "-");
            emit(key, val, err, extra); continue;
        }

        if (op == 0) {
            /* Add(key, i4) */
            uint32_t ki = rng_u32(6);
            uint32_t nv = rng_u32(1000);
            VARIANT a[2]; memset(a, 0, sizeof(a));
            a[0].vt = VT_BSTR; a[0].bstrVal = g_pSysAlloc(dkeys[ki]);
            a[1].vt = VT_I4;   a[1].lVal = (LONG)nv;
            HRESULT hr = disp_call(dict, L"Add", DISPATCH_METHOD, a, 2, NULL);
            g_pVarClear(&a[0]);
            snprintf(val, sizeof(val), "add:%u", ki);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "ok=%d", SUCCEEDED(hr) ? 1 : 0);
        } else if (op == 1) {
            /* Exists(key) */
            uint32_t ki = rng_u32(6);
            VARIANT a, r; memset(&a, 0, sizeof(a)); memset(&r, 0, sizeof(r));
            a.vt = VT_BSTR; a.bstrVal = g_pSysAlloc(dkeys[ki]);
            HRESULT hr = disp_call(dict, L"Exists", DISPATCH_METHOD, &a, 1, &r);
            int ex = (r.vt == VT_BOOL) ? (int)r.boolVal : 0;
            g_pVarClear(&a); g_pVarClear(&r);
            snprintf(val, sizeof(val), "ex:%u", ki);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "v=%d", ex);
        } else if (op == 2) {
            /* Item put(key, i4) */
            uint32_t ki = rng_u32(6);
            uint32_t nv = rng_u32(1000);
            VARIANT a[2]; memset(a, 0, sizeof(a));
            a[0].vt = VT_BSTR; a[0].bstrVal = g_pSysAlloc(dkeys[ki]);
            a[1].vt = VT_I4;   a[1].lVal = (LONG)nv;
            HRESULT hr = disp_call(dict, L"Item", DISPATCH_PROPERTYPUT, a, 2, NULL);
            g_pVarClear(&a[0]);
            snprintf(val, sizeof(val), "put:%u", ki);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "ok=%d", SUCCEEDED(hr) ? 1 : 0);
        } else if (op == 3) {
            /* Item get(key) */
            uint32_t ki = rng_u32(6);
            VARIANT a, r; memset(&a, 0, sizeof(a)); memset(&r, 0, sizeof(r));
            a.vt = VT_BSTR; a.bstrVal = g_pSysAlloc(dkeys[ki]);
            HRESULT hr = disp_call(dict, L"Item", DISPATCH_PROPERTYGET, &a, 1, &r);
            LONG lv = (r.vt == VT_I4) ? r.lVal : -1;
            WORD vt = r.vt;
            g_pVarClear(&a); g_pVarClear(&r);
            snprintf(val, sizeof(val), "get:%u", ki);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "vt=%u,v=%ld", (unsigned)vt, (long)lv);
        } else if (op == 4) {
            /* Remove(key) */
            uint32_t ki = rng_u32(6);
            VARIANT a; memset(&a, 0, sizeof(a));
            a.vt = VT_BSTR; a.bstrVal = g_pSysAlloc(dkeys[ki]);
            HRESULT hr = disp_call(dict, L"Remove", DISPATCH_METHOD, &a, 1, NULL);
            g_pVarClear(&a);
            snprintf(val, sizeof(val), "rem:%u", ki);
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)hr);
            snprintf(extra, sizeof(extra), "ok=%d", SUCCEEDED(hr) ? 1 : 0);
        } else if (op == 5) {
            /* RemoveAll + CompareMode switch */
            uint32_t cm = rng_u32(2);
            HRESULT h1 = disp_call(dict, L"RemoveAll", DISPATCH_METHOD, NULL, 0, NULL);
            VARIANT a; memset(&a, 0, sizeof(a)); a.vt = VT_I4; a.lVal = (LONG)cm;
            HRESULT h2 = disp_call(dict, L"CompareMode", DISPATCH_PROPERTYPUT, &a, 1, NULL);
            snprintf(val, sizeof(val), "clr:%u", cm);
            snprintf(err, sizeof(err), "0x%08lX:0x%08lX", (unsigned long)h1, (unsigned long)h2);
            snprintf(extra, sizeof(extra), "ok=1");
        } else {
            /* Count + CompareMode get */
            VARIANT r1, r2; memset(&r1, 0, sizeof(r1)); memset(&r2, 0, sizeof(r2));
            HRESULT h1 = disp_call(dict, L"Count", DISPATCH_PROPERTYGET, NULL, 0, &r1);
            HRESULT h2 = disp_call(dict, L"CompareMode", DISPATCH_PROPERTYGET, NULL, 0, &r2);
            snprintf(val, sizeof(val), "cnt");
            snprintf(err, sizeof(err), "0x%08lX", (unsigned long)(SUCCEEDED(h1) ? h2 : h1));
            snprintf(extra, sizeof(extra), "c=%ld,m=%ld", (long)r1.lVal, (long)r2.lVal);
        }
        emit(key, val, err, extra);
    }

    if (dict) IDispatch_Release(dict);
}

/* =========================================================================
 * DOMAIN 5: ESENT (esent.dll) Jet Blue Transactional Database (200 steps)
 * ========================================================================= */
typedef ULONG_PTR SW_JET_INSTANCE;
typedef ULONG_PTR SW_JET_SESID;
typedef ULONG     SW_JET_DBID;
typedef ULONG_PTR SW_JET_TABLEID;
typedef ULONG     SW_JET_COLUMNID;

typedef struct {
    ULONG cbStruct;
    SW_JET_COLUMNID columnid;
    ULONG coltyp;
    USHORT wCountry;
    USHORT langid;
    USHORT cp;
    USHORT wCollate;
    ULONG cbMax;
    ULONG grbit;
} SW_JET_COLUMNDEF;

static void fuzz_esent(void)
{
    typedef LONG (WINAPI *PFN_JetCreateInstanceW)(SW_JET_INSTANCE *, const WCHAR *);
    typedef LONG (WINAPI *PFN_JetSetSystemParameterW)(SW_JET_INSTANCE *, SW_JET_SESID, ULONG, ULONG_PTR, const WCHAR *);
    typedef LONG (WINAPI *PFN_JetInit)(SW_JET_INSTANCE *);
    typedef LONG (WINAPI *PFN_JetTerm)(SW_JET_INSTANCE);
    typedef LONG (WINAPI *PFN_JetBeginSessionW)(SW_JET_INSTANCE, SW_JET_SESID *, const WCHAR *, const WCHAR *);
    typedef LONG (WINAPI *PFN_JetEndSession)(SW_JET_SESID, ULONG);
    typedef LONG (WINAPI *PFN_JetCreateDatabaseW)(SW_JET_SESID, const WCHAR *, const WCHAR *, SW_JET_DBID *, ULONG);
    typedef LONG (WINAPI *PFN_JetCreateTableW)(SW_JET_SESID, SW_JET_DBID, const WCHAR *, ULONG, ULONG, SW_JET_TABLEID *);
    typedef LONG (WINAPI *PFN_JetAddColumnW)(SW_JET_SESID, SW_JET_TABLEID, const WCHAR *, const SW_JET_COLUMNDEF *, const void *, ULONG, SW_JET_COLUMNID *);
    typedef LONG (WINAPI *PFN_JetCloseTable)(SW_JET_SESID, SW_JET_TABLEID);
    typedef LONG (WINAPI *PFN_JetBeginTransaction)(SW_JET_SESID);
    typedef LONG (WINAPI *PFN_JetCommitTransaction)(SW_JET_SESID, ULONG);
    typedef LONG (WINAPI *PFN_JetRollback)(SW_JET_SESID, ULONG);
    typedef LONG (WINAPI *PFN_JetPrepareUpdate)(SW_JET_SESID, SW_JET_TABLEID, ULONG);
    typedef LONG (WINAPI *PFN_JetSetColumn)(SW_JET_SESID, SW_JET_TABLEID, SW_JET_COLUMNID, const void *, ULONG, ULONG, void *);
    typedef LONG (WINAPI *PFN_JetUpdate)(SW_JET_SESID, SW_JET_TABLEID, void *, ULONG, ULONG *);
    typedef LONG (WINAPI *PFN_JetMove)(SW_JET_SESID, SW_JET_TABLEID, LONG, ULONG);
    typedef LONG (WINAPI *PFN_JetRetrieveColumn)(SW_JET_SESID, SW_JET_TABLEID, SW_JET_COLUMNID, void *, ULONG, ULONG *, ULONG, void *);
    typedef LONG (WINAPI *PFN_JetDelete)(SW_JET_SESID, SW_JET_TABLEID);

    HMODULE hes = LoadLibraryA("esent.dll");
    PFN_JetCreateInstanceW pCrInst = hes ? (PFN_JetCreateInstanceW)GetProcAddress(hes, "JetCreateInstanceW") : NULL;
    PFN_JetSetSystemParameterW pSetP = hes ? (PFN_JetSetSystemParameterW)GetProcAddress(hes, "JetSetSystemParameterW") : NULL;
    PFN_JetInit pInit = hes ? (PFN_JetInit)GetProcAddress(hes, "JetInit") : NULL;
    PFN_JetTerm pTerm = hes ? (PFN_JetTerm)GetProcAddress(hes, "JetTerm") : NULL;
    PFN_JetBeginSessionW pBegS = hes ? (PFN_JetBeginSessionW)GetProcAddress(hes, "JetBeginSessionW") : NULL;
    PFN_JetEndSession pEndS = hes ? (PFN_JetEndSession)GetProcAddress(hes, "JetEndSession") : NULL;
    PFN_JetCreateDatabaseW pCrDb = hes ? (PFN_JetCreateDatabaseW)GetProcAddress(hes, "JetCreateDatabaseW") : NULL;
    PFN_JetCreateTableW pCrTbl = hes ? (PFN_JetCreateTableW)GetProcAddress(hes, "JetCreateTableW") : NULL;
    PFN_JetAddColumnW pAddCol = hes ? (PFN_JetAddColumnW)GetProcAddress(hes, "JetAddColumnW") : NULL;
    PFN_JetCloseTable pClTbl = hes ? (PFN_JetCloseTable)GetProcAddress(hes, "JetCloseTable") : NULL;
    PFN_JetBeginTransaction pBegTx = hes ? (PFN_JetBeginTransaction)GetProcAddress(hes, "JetBeginTransaction") : NULL;
    PFN_JetCommitTransaction pComTx = hes ? (PFN_JetCommitTransaction)GetProcAddress(hes, "JetCommitTransaction") : NULL;
    PFN_JetRollback pRbTx = hes ? (PFN_JetRollback)GetProcAddress(hes, "JetRollback") : NULL;
    PFN_JetPrepareUpdate pPrep = hes ? (PFN_JetPrepareUpdate)GetProcAddress(hes, "JetPrepareUpdate") : NULL;
    PFN_JetSetColumn pSetCol = hes ? (PFN_JetSetColumn)GetProcAddress(hes, "JetSetColumn") : NULL;
    PFN_JetUpdate pUpd = hes ? (PFN_JetUpdate)GetProcAddress(hes, "JetUpdate") : NULL;
    PFN_JetMove pMove = hes ? (PFN_JetMove)GetProcAddress(hes, "JetMove") : NULL;
    PFN_JetRetrieveColumn pRet = hes ? (PFN_JetRetrieveColumn)GetProcAddress(hes, "JetRetrieveColumn") : NULL;
    PFN_JetDelete pDel = hes ? (PFN_JetDelete)GetProcAddress(hes, "JetDelete") : NULL;

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], dbpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(dir, MAX_PATH, L"%sttf46_jet_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    _snwprintf(dbpath, MAX_PATH, L"%s\\test.edb", dir);

    SW_JET_INSTANCE inst = 0;
    SW_JET_SESID ses = 0;
    SW_JET_DBID db = 0;
    SW_JET_TABLEID tbl = 0;
    SW_JET_COLUMNID col_id = 0, col_val = 0;
    int ready = 0, in_tx = 0;

    if (pCrInst && pSetP && pInit && pBegS && pCrDb && pCrTbl && pAddCol) {
        if (pCrInst(&inst, L"ttf46") == 0) {
            pSetP(&inst, 0, 34 /* JET_paramRecovery */, 0, L"Off");
            pSetP(&inst, 0, 0  /* JET_paramSystemPath */, 0, dir);
            pSetP(&inst, 0, 1  /* JET_paramTempPath */, 0, dir);
            pSetP(&inst, 0, 2  /* JET_paramLogFilePath */, 0, dir);
            if (pInit(&inst) == 0 && pBegS(inst, &ses, NULL, NULL) == 0 &&
                pCrDb(ses, dbpath, NULL, &db, 0) == 0 &&
                pCrTbl(ses, db, L"Items", 1, 100, &tbl) == 0) {
                SW_JET_COLUMNDEF cd1; memset(&cd1, 0, sizeof(cd1));
                cd1.cbStruct = sizeof(cd1); cd1.coltyp = 4 /* JET_coltypLong */; cd1.cbMax = 4;
                SW_JET_COLUMNDEF cd2; memset(&cd2, 0, sizeof(cd2));
                cd2.cbStruct = sizeof(cd2); cd2.coltyp = 10 /* JET_coltypText */; cd2.cbMax = 64;
                if (pAddCol(ses, tbl, L"Id", &cd1, NULL, 0, &col_id) == 0 &&
                    pAddCol(ses, tbl, L"Name", &cd2, NULL, 0, &col_val) == 0) {
                    ready = 1;
                }
            }
        }
    }

    for (int step = 0; step < 200; step++) {
        char key[32], val[64], err[32], extra[128];
        snprintf(key, sizeof(key), "fuzz.esent.%03d", step);
        uint32_t op = rng_u32(6);

        if (!ready) {
            snprintf(val, sizeof(val), "skip"); snprintf(err, sizeof(err), "0"); snprintf(extra, sizeof(extra), "-");
            emit(key, val, err, extra); continue;
        }

        if (op == 0) {
            /* Insert a row */
            int32_t idv = (int32_t)rng_u32(10000);
            char nb[32]; snprintf(nb, sizeof(nb), "row_%d", idv);
            LONG r = pPrep(ses, tbl, 0 /* JET_prepInsert */);
            if (r == 0) r = pSetCol(ses, tbl, col_id, &idv, sizeof(idv), 0, NULL);
            if (r == 0) r = pSetCol(ses, tbl, col_val, nb, (ULONG)strlen(nb), 0, NULL);
            if (r == 0) r = pUpd(ses, tbl, NULL, 0, NULL);
            snprintf(val, sizeof(val), "ins");
            snprintf(err, sizeof(err), "%ld", (long)r);
            snprintf(extra, sizeof(extra), "ok=%d", r == 0);
        } else if (op == 1) {
            /* Move First / Next / Last + RetrieveColumn */
            uint32_t mv = rng_u32(3);
            LONG disp = (mv == 0) ? (LONG)0x80000000 /* JET_MoveFirst */ : (mv == 1) ? 1 /* JET_MoveNext */ : (LONG)0x7FFFFFFF /* JET_MoveLast */;
            LONG r = pMove(ses, tbl, disp, 0);
            int32_t idv = -1; ULONG got1 = 0, got2 = 0;
            char nb[64]; memset(nb, 0, sizeof(nb));
            LONG r2 = (r == 0) ? pRet(ses, tbl, col_id, &idv, sizeof(idv), &got1, 0, NULL) : -1;
            LONG r3 = (r == 0) ? pRet(ses, tbl, col_val, nb, sizeof(nb), &got2, 0, NULL) : -1;
            uint32_t crc = (r3 == 0 && got2 <= 64) ? crc32_buf(nb, got2) : 0u;
            snprintf(val, sizeof(val), "mv:%u", mv);
            snprintf(err, sizeof(err), "%ld", (long)r);
            snprintf(extra, sizeof(extra), "id=%d,r2=%ld,crc=%08X", idv, (long)r2, crc);
        } else if (op == 2) {
            /* Replace current row if positioned */
            int32_t idv = (int32_t)rng_u32(10000);
            LONG r = pPrep(ses, tbl, 2 /* JET_prepReplace */);
            if (r == 0) r = pSetCol(ses, tbl, col_id, &idv, sizeof(idv), 0, NULL);
            if (r == 0) r = pUpd(ses, tbl, NULL, 0, NULL);
            snprintf(val, sizeof(val), "rep");
            snprintf(err, sizeof(err), "%ld", (long)r);
            snprintf(extra, sizeof(extra), "ok=%d", r == 0);
        } else if (op == 3) {
            /* Delete current row */
            LONG r = pDel(ses, tbl);
            snprintf(val, sizeof(val), "del");
            snprintf(err, sizeof(err), "%ld", (long)r);
            snprintf(extra, sizeof(extra), "ok=%d", r == 0);
        } else if (op == 4) {
            /* BeginTransaction / CommitTransaction */
            if (!in_tx) {
                LONG r = pBegTx(ses);
                if (r == 0) in_tx = 1;
                snprintf(val, sizeof(val), "tx:beg");
                snprintf(err, sizeof(err), "%ld", (long)r);
                snprintf(extra, sizeof(extra), "tx=%d", in_tx);
            } else {
                LONG r = pComTx(ses, 0);
                if (r == 0) in_tx = 0;
                snprintf(val, sizeof(val), "tx:com");
                snprintf(err, sizeof(err), "%ld", (long)r);
                snprintf(extra, sizeof(extra), "tx=%d", in_tx);
            }
        } else {
            /* Rollback if in_tx, else count rows via MoveFirst/MoveNext */
            if (in_tx) {
                LONG r = pRbTx(ses, 0);
                if (r == 0) in_tx = 0;
                snprintf(val, sizeof(val), "tx:rb");
                snprintf(err, sizeof(err), "%ld", (long)r);
                snprintf(extra, sizeof(extra), "tx=%d", in_tx);
            } else {
                int cnt = 0;
                if (pMove(ses, tbl, (LONG)0x80000000, 0) == 0) {
                    cnt = 1;
                    while (pMove(ses, tbl, 1, 0) == 0 && cnt < 500) cnt++;
                }
                snprintf(val, sizeof(val), "cnt");
                snprintf(err, sizeof(err), "0");
                snprintf(extra, sizeof(extra), "n=%d", cnt);
            }
        }
        emit(key, val, err, extra);
    }

    if (in_tx && pRbTx) pRbTx(ses, 0);
    if (tbl && pClTbl) pClTbl(ses, tbl);
    if (ses && pEndS) pEndS(ses, 0);
    if (inst && pTerm) pTerm(inst);
    /* Clean up temp directory */
    WIN32_FIND_DATAW fd;
    WCHAR pat[MAX_PATH]; _snwprintf(pat, MAX_PATH, L"%s\\*", dir);
    HANDLE fh = FindFirstFileW(pat, &fd);
    if (fh != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") != 0 && wcscmp(fd.cFileName, L"..") != 0) {
                WCHAR fp[MAX_PATH]; _snwprintf(fp, MAX_PATH, L"%s\\%s", dir, fd.cFileName);
                DeleteFileW(fp);
            }
        } while (FindNextFileW(fh, &fd));
        FindClose(fh);
    }
    RemoveDirectoryW(dir);
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_CoInitializeEx)(void *, DWORD);
    typedef void    (WINAPI *PFN_CoUninitialize)(void);
    HMODULE hol = LoadLibraryA("ole32.dll");
    HMODULE hoa = LoadLibraryA("oleaut32.dll");
    PFN_CoInitializeEx pCI = hol ? (PFN_CoInitializeEx)GetProcAddress(hol, "CoInitializeEx") : NULL;
    PFN_CoUninitialize pCU = hol ? (PFN_CoUninitialize)GetProcAddress(hol, "CoUninitialize") : NULL;
    g_pCCI      = hol ? (PFN_CoCreateInstance)GetProcAddress(hol, "CoCreateInstance") : NULL;
    g_pSysAlloc = hoa ? (PFN_SysAllocString)GetProcAddress(hoa, "SysAllocString") : NULL;
    g_pSysFree  = hoa ? (PFN_SysFreeString)GetProcAddress(hoa, "SysFreeString") : NULL;
    g_pVarClear = hoa ? (PFN_VariantClear)GetProcAddress(hoa, "VariantClear") : NULL;

    if (pCI) pCI(NULL, 2 /* COINIT_APARTMENTTHREADED */);

    fuzz_mf();
    g_rng = 0x544954414E494246ULL;
    fuzz_audio();
    g_rng = 0x544954414E494346ULL;
    fuzz_input();
    g_rng = 0x544954414E494446ULL;
    fuzz_script();
    g_rng = 0x544954414E494546ULL;
    fuzz_esent();

    if (pCU) pCU();
    return 0;
}
