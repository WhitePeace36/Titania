/*
 * Focused dual-arch regression test for Bug Hunt 88 P3 COM31 (H84-AV-12 Part 31 + H87-PRF-06):
 * Fault-safe COM/export out-pointer clears & publishes, multi-out non-clobber, zero refcount &
 * CoTaskMem leaks, SysvScopedLock sweep, and x64 XMM6-15 preservation across:
 *   1. src/dshow_source.cpp (CLSID_AsyncReader, CLSID_TtFFmpegSplitter, SplitSeeking)
 *   2. src/qedit.cpp        (CLSID_SampleGrabber, ISampleGrabber, IMemInputPin)
 *   3. src/xaudio2.cpp      (XAudio2 format parse, decode/filter/callback/XAPO fault safety)
 *   4. src/d2d1.cpp         (D2D1CreateFactory/Device/Context, GetDesktopDpi, StateBlock,
 *                            GdiMetafile, D2D1SinCos, CoonsPatch, math exports)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <mmreg.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <wchar.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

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
    __asm__ __volatile__(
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
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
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
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() do { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); } while (0)
#else
#define XMM_GUARD_BEGIN() do {
#define XMM_GUARD_END(tag) } while (0)
#endif

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

static ULONG peek_refcount(IUnknown *u)
{
    u->lpVtbl->AddRef(u);
    return u->lpVtbl->Release(u);
}

#define VTBL_CALL(obj, idx, fn_t, ...) (((fn_t)(*(void ***)(obj))[(idx)])((obj), ##__VA_ARGS__))
#define VTBL_CALL0(obj, idx, fn_t)     (((fn_t)(*(void ***)(obj))[(idx)])((obj)))

typedef HRESULT (WINAPI *qi_fn)(void *, const GUID *, void **);
typedef ULONG   (WINAPI *addref_fn)(void *);
typedef ULONG   (WINAPI *release_fn)(void *);

static const GUID kIID_Fake = { 0xdeadbeef, 0x1234, 0x5678, { 0x90, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67 } };

/* ================================================================ DirectShow GUIDs & structs */

static const GUID kCLSID_AsyncReader      = { 0xe436ebb5, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kCLSID_SampleGrabber    = { 0xc1f400a0, 0x3f08, 0x11d3, { 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37 } };
static const GUID kCLSID_TtFFmpegSplitter = { 0x7d1d4b62, 0x3c6e, 0x4f0a, { 0x9b, 0x51, 0x0e, 0x2f, 0x6a, 0x77, 0x42, 0x01 } };

static const GUID kIID_IPin               = { 0x56a86891, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IEnumPins          = { 0x56a86892, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IBaseFilter        = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IMemInputPin       = { 0x56a8689d, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IFileSourceFilter  = { 0x56a868a6, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IAsyncReader       = { 0x56a868aa, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kIID_IMediaSeeking      = { 0x36b73880, 0xc2c8, 0x11cf, { 0x8b, 0x46, 0x00, 0x80, 0x5f, 0x6c, 0xef, 0x60 } };
static const GUID kIID_ISampleGrabber     = { 0x6b652fff, 0x11fe, 0x4fce, { 0x92, 0xad, 0x02, 0x66, 0xb5, 0xd7, 0xc7, 0x8f } };

static const GUID kTIME_FORMAT_MEDIA_TIME = { 0x7b785574, 0x8c82, 0x11cf, { 0xbc, 0x0c, 0x00, 0xaa, 0x00, 0xac, 0x74, 0xf6 } };
static const GUID kMEDIATYPE_Stream       = { 0xe436eb83, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID kMEDIATYPE_Audio        = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMEDIASUBTYPE_PCM       = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kFORMAT_WaveFormatEx    = { 0x05589f81, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };

typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} AM_MEDIA_TYPE_T;

typedef struct {
    LONG cBuffers, cbBuffer, cbAlign, cbPrefix;
} ALLOC_PROPS_T;

static bool write_tiny_wav(WCHAR *path_out, size_t cap)
{
    WCHAR dir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, dir);
    if (!n || n >= MAX_PATH - 40) return false;
    swprintf(path_out, cap, L"%lscom31_tiny_%lu.wav", dir, (unsigned long)GetCurrentProcessId());
    HANDLE h = CreateFileW(path_out, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    /* Minimal valid 16-bit mono 8000 Hz PCM WAV with 160 samples (20 ms) */
    const uint32_t data_bytes = 320;
    const uint32_t riff_size = 36 + data_bytes;
    uint8_t hdr[44] = {
        'R','I','F','F',
        (uint8_t)(riff_size & 0xff), (uint8_t)((riff_size >> 8) & 0xff), (uint8_t)((riff_size >> 16) & 0xff), (uint8_t)((riff_size >> 24) & 0xff),
        'W','A','V','E',
        'f','m','t',' ', 16,0,0,0,
        1,0, 1,0,
        0x40,0x1f,0,0, /* 8000 Hz */
        0x80,0x3e,0,0, /* 16000 B/s */
        2,0, 16,0,
        'd','a','t','a',
        (uint8_t)(data_bytes & 0xff), (uint8_t)((data_bytes >> 8) & 0xff), (uint8_t)((data_bytes >> 16) & 0xff), (uint8_t)((data_bytes >> 24) & 0xff),
    };
    uint8_t pcm[320];
    memset(pcm, 0, sizeof(pcm));
    DWORD wr = 0;
    BOOL ok = WriteFile(h, hdr, sizeof(hdr), &wr, NULL) && wr == sizeof(hdr) &&
              WriteFile(h, pcm, sizeof(pcm), &wr, NULL) && wr == sizeof(pcm);
    CloseHandle(h);
    return ok != FALSE;
}

/* ================================================================ 1. dshow_source.cpp */

static void test_dshow_source(void)
{
    HRESULT hr;
    /* Factory bad out-ptr / bad riid */
    hr = CoCreateInstance(&kCLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, NULL);
    CHECK(hr == E_POINTER || hr == E_INVALIDARG, "AsyncReader CoCreate(NULL) hr=0x%08lx", (unsigned long)hr);
    hr = CoCreateInstance(&kCLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, (void **)g_ro_page);
    CHECK(hr == E_POINTER || hr == E_INVALIDARG, "AsyncReader CoCreate(RO) hr=0x%08lx", (unsigned long)hr);
    hr = CoCreateInstance(&kCLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, (void **)g_na_page);
    CHECK(hr == E_POINTER || hr == E_INVALIDARG, "AsyncReader CoCreate(NA) hr=0x%08lx", (unsigned long)hr);

    IUnknown *flt = NULL;
    hr = CoCreateInstance(&kCLSID_AsyncReader, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, (void **)&flt);
    CHECK(hr == S_OK && flt != NULL, "CoCreate AsyncReader hr=0x%08lx", (unsigned long)hr);
    if (!flt) return;

    /* QI fault safety + refcount zero-leak */
    ULONG r0 = peek_refcount(flt);
    CHECK(VTBL_CALL(flt, 0, qi_fn, &kIID_IFileSourceFilter, (void **)g_ro_page) == E_POINTER, "AsyncReader QI(RO) -> E_POINTER");
    CHECK(VTBL_CALL(flt, 0, qi_fn, &kIID_IFileSourceFilter, (void **)g_na_page) == E_POINTER, "AsyncReader QI(NA) -> E_POINTER");
    CHECK(peek_refcount(flt) == r0, "AsyncReader QI bad out refcount leak: %lu vs %lu", (unsigned long)peek_refcount(flt), (unsigned long)r0);

    void *sentinel = (void *)(uintptr_t)0xdeadbeefULL;
    CHECK(VTBL_CALL(flt, 0, qi_fn, &kIID_Fake, &sentinel) == E_NOINTERFACE && sentinel == NULL, "AsyncReader QI(fake) clears out");

    IUnknown *fs = NULL;
    hr = VTBL_CALL(flt, 0, qi_fn, &kIID_IFileSourceFilter, (void **)&fs);
    CHECK(hr == S_OK && fs != NULL, "QI IFileSourceFilter hr=0x%08lx", (unsigned long)hr);

    typedef HRESULT (WINAPI *load_fn)(void *, const WCHAR *, const AM_MEDIA_TYPE_T *);
    typedef HRESULT (WINAPI *getcur_fn)(void *, WCHAR **, AM_MEDIA_TYPE_T *);

    /* Load with bad file pointer & bad media type -> E_POINTER (no crash, not E_OUTOFMEMORY) */
    CHECK(VTBL_CALL(fs, 3, load_fn, NULL, NULL) == E_POINTER, "Load(NULL) -> E_POINTER");
    CHECK(VTBL_CALL(fs, 3, load_fn, (const WCHAR *)g_na_page, NULL) == E_POINTER, "Load(NA file) -> E_POINTER");

    WCHAR wav_path[MAX_PATH] = { 0 };
    CHECK(write_tiny_wav(wav_path, MAX_PATH), "write tiny wav");

    CHECK(VTBL_CALL(fs, 3, load_fn, wav_path, (const AM_MEDIA_TYPE_T *)g_na_page) == E_POINTER, "Load(NA mt) -> E_POINTER");
    AM_MEDIA_TYPE_T bad_mt;
    memset(&bad_mt, 0, sizeof(bad_mt));
    bad_mt.majortype = kMEDIATYPE_Stream;
    bad_mt.cbFormat = 16;
    bad_mt.pbFormat = (BYTE *)g_na_page;
    CHECK(VTBL_CALL(fs, 3, load_fn, wav_path, &bad_mt) == E_POINTER, "Load(NA pbFormat) -> E_POINTER");

    /* Happy-path Load */
    hr = VTBL_CALL(fs, 3, load_fn, wav_path, NULL);
    CHECK(hr == S_OK, "Load(valid wav) hr=0x%08lx", (unsigned long)hr);

    /* Second Load with pUnk in AM_MEDIA_TYPE must fail E_UNEXPECTED and release pUnk off-lock (no leak/deadlock) */
    {
        AM_MEDIA_TYPE_T mt2;
        memset(&mt2, 0, sizeof(mt2));
        mt2.majortype = kMEDIATYPE_Stream;
        mt2.pUnk = flt;
        ULONG rf_before = peek_refcount(flt);
        CHECK(VTBL_CALL(fs, 3, load_fn, wav_path, &mt2) == E_UNEXPECTED && peek_refcount(flt) == rf_before,
              "Second Load(with pUnk) -> E_UNEXPECTED off-lock without ref leak");
    }

    /* GetCurFile multi-out non-clobber & bad ptrs */
    WCHAR *cur_sentinel = (WCHAR *)(uintptr_t)0xfeedfaceULL;
    CHECK(VTBL_CALL(fs, 4, getcur_fn, NULL, NULL) == E_POINTER, "GetCurFile(NULL) -> E_POINTER");
    CHECK(VTBL_CALL(fs, 4, getcur_fn, (WCHAR **)g_ro_page, NULL) == E_POINTER, "GetCurFile(RO file) -> E_POINTER");
    CHECK(VTBL_CALL(fs, 4, getcur_fn, &cur_sentinel, (AM_MEDIA_TYPE_T *)g_ro_page) == E_POINTER && cur_sentinel == (WCHAR *)(uintptr_t)0xfeedfaceULL,
          "GetCurFile(valid file, RO mt) must not clobber file");
    WCHAR *cur_file = NULL;
    AM_MEDIA_TYPE_T cur_mt;
    memset(&cur_mt, 0, sizeof(cur_mt));
    CHECK(VTBL_CALL(fs, 4, getcur_fn, &cur_file, &cur_mt) == S_OK && cur_file != NULL && wcscmp(cur_file, wav_path) == 0,
          "GetCurFile happy-path");
    CoTaskMemFree(cur_file);
    if (cur_mt.pbFormat) CoTaskMemFree(cur_mt.pbFormat);

    /* EnumPins + AsyncEnumPins fault safety */
    typedef HRESULT (WINAPI *enumpins_fn)(void *, void **);
    CHECK(VTBL_CALL(flt, 10, enumpins_fn, NULL) == E_POINTER, "EnumPins(NULL)");
    CHECK(VTBL_CALL(flt, 10, enumpins_fn, (void **)g_ro_page) == E_POINTER, "EnumPins(RO)");
    CHECK(VTBL_CALL(flt, 10, enumpins_fn, (void **)g_na_page) == E_POINTER, "EnumPins(NA)");

    IUnknown *ep = NULL;
    CHECK(VTBL_CALL(flt, 10, enumpins_fn, (void **)&ep) == S_OK && ep != NULL, "EnumPins valid");
    if (ep) {
        ULONG er0 = peek_refcount(ep);
        XMM_GUARD_BEGIN();
        CHECK(VTBL_CALL(ep, 0, qi_fn, &kIID_IEnumPins, (void **)g_ro_page) == E_POINTER, "AsyncEnumPins QI(RO)");
        CHECK(VTBL_CALL(ep, 0, qi_fn, (const GUID *)g_na_page, &sentinel) == E_INVALIDARG && sentinel == NULL, "AsyncEnumPins QI(NA iid)");
        XMM_GUARD_END("AsyncEnumPins::QueryInterface");
        CHECK(peek_refcount(ep) == er0, "AsyncEnumPins QI ref leak");

        typedef HRESULT (WINAPI *next_fn)(void *, ULONG, void **, ULONG *);
        typedef HRESULT (WINAPI *clone_fn)(void *, void **);
        ULONG got_sent = 0x12345678u;
        void *pin_sent = (void *)(uintptr_t)0xabcdef01ULL;
        CHECK(VTBL_CALL(ep, 3, next_fn, 1, (void **)g_ro_page, &got_sent) == E_POINTER && got_sent == 0x12345678u,
              "AsyncEnumPins Next(RO out, valid got) non-clobber");
        CHECK(VTBL_CALL(ep, 3, next_fn, 1, &pin_sent, (ULONG *)g_ro_page) == E_POINTER && pin_sent == (void *)(uintptr_t)0xabcdef01ULL,
              "AsyncEnumPins Next(valid out, RO got) non-clobber");
        CHECK(VTBL_CALL(ep, 3, next_fn, 1, &pin_sent, (ULONG *)g_na_page) == E_POINTER && pin_sent == (void *)(uintptr_t)0xabcdef01ULL,
              "AsyncEnumPins Next(valid out, NA got) non-clobber");
        CHECK(VTBL_CALL(ep, 6, clone_fn, (void **)g_ro_page) == E_POINTER, "AsyncEnumPins Clone(RO)");

        /* Position must NOT have advanced during failed Next calls! */
        IUnknown *out_pin = NULL;
        ULONG got = 0;
        hr = VTBL_CALL(ep, 3, next_fn, 1, (void **)&out_pin, &got);
        CHECK(hr == S_OK && got == 1 && out_pin != NULL, "AsyncEnumPins Next happy-path after failed calls hr=0x%08lx got=%lu",
              (unsigned long)hr, (unsigned long)got);

        if (out_pin) {
            /* AsyncPin::query_extra & QueryAccept(NA) */
            ULONG pr0 = peek_refcount(out_pin);
            CHECK(VTBL_CALL(out_pin, 0, qi_fn, &kIID_IAsyncReader, (void **)g_ro_page) == E_POINTER, "AsyncPin QI(IAsyncReader, RO)");
            CHECK(peek_refcount(out_pin) == pr0, "AsyncPin QI ref leak");

            typedef HRESULT (WINAPI *qacc_fn)(void *, const AM_MEDIA_TYPE_T *);
            CHECK(VTBL_CALL(out_pin, 11, qacc_fn, (const AM_MEDIA_TYPE_T *)g_na_page) == E_POINTER, "AsyncPin QueryAccept(NA)");

            IUnknown *ar = NULL;
            CHECK(VTBL_CALL(out_pin, 0, qi_fn, &kIID_IAsyncReader, (void **)&ar) == S_OK && ar != NULL, "QI IAsyncReader");
            if (ar) {
                typedef HRESULT (WINAPI *reqalloc_fn)(void *, void *, ALLOC_PROPS_T *, void **);
                typedef HRESULT (WINAPI *wait_fn)(void *, DWORD, void **, DWORD_PTR *);
                typedef HRESULT (WINAPI *syncread_fn)(void *, LONGLONG, LONG, BYTE *);
                typedef HRESULT (WINAPI *len_fn)(void *, LONGLONG *, LONGLONG *);
                typedef HRESULT (WINAPI *flush_fn)(void *);

                ALLOC_PROPS_T ap = { 1, 4096, 1, 0 };
                CHECK(VTBL_CALL(ar, 3, reqalloc_fn, NULL, &ap, (void **)g_ro_page) == E_POINTER, "RequestAllocator(RO actual)");
                CHECK(VTBL_CALL(ar, 3, reqalloc_fn, NULL, (ALLOC_PROPS_T *)g_na_page, &sentinel) == E_POINTER, "RequestAllocator(NA props)");

                void *ws_sent = (void *)(uintptr_t)0x11223344ULL;
                DWORD_PTR wu_sent = 0x55667788u;
                CHECK(VTBL_CALL(ar, 5, wait_fn, 0, &ws_sent, (DWORD_PTR *)g_ro_page) == E_POINTER && ws_sent == (void *)(uintptr_t)0x11223344ULL,
                      "WaitForNext(valid s, RO user) non-clobber");
                CHECK(VTBL_CALL(ar, 5, wait_fn, 0, (void **)g_ro_page, &wu_sent) == E_POINTER && wu_sent == 0x55667788u,
                      "WaitForNext(RO s, valid user) non-clobber");

                CHECK(VTBL_CALL(ar, 7, syncread_fn, 0, 4, NULL) == E_POINTER, "SyncRead(NULL)");
                CHECK(VTBL_CALL(ar, 7, syncread_fn, 0, 4, (BYTE *)g_ro_page) == E_POINTER, "SyncRead(RO)");
                CHECK(VTBL_CALL(ar, 7, syncread_fn, 0, 4, (BYTE *)g_na_page) == E_POINTER, "SyncRead(NA)");
                BYTE riff[4] = { 0 };
                CHECK(VTBL_CALL(ar, 7, syncread_fn, 0, 4, riff) == S_OK && memcmp(riff, "RIFF", 4) == 0, "SyncRead happy-path");

                LONGLONG tot_sent = 0x1111222233334444LL, av_sent = 0x5555666677778888LL;
                CHECK(VTBL_CALL(ar, 8, len_fn, &tot_sent, (LONGLONG *)g_ro_page) == E_POINTER && tot_sent == 0x1111222233334444LL,
                      "Length(valid total, RO avail) non-clobber");
                CHECK(VTBL_CALL(ar, 8, len_fn, (LONGLONG *)g_ro_page, &av_sent) == E_POINTER && av_sent == 0x5555666677778888LL,
                      "Length(RO total, valid avail) non-clobber");
                LONGLONG tot = 0, av = 0;
                CHECK(VTBL_CALL(ar, 8, len_fn, &tot, &av) == S_OK && tot == 364 && av == 364, "Length happy-path (%lld)", (long long)tot);

                XMM_GUARD_BEGIN();
                CHECK(VTBL_CALL0(ar, 9, flush_fn) == S_OK, "BeginFlush");
                CHECK(VTBL_CALL0(ar, 10, flush_fn) == S_OK, "EndFlush");
                XMM_GUARD_END("AsyncReader::BeginFlush/EndFlush");

                /* Connect AsyncReader output -> TtFFmpegSplitter input to test SplitIn, SplitOut & SplitSeeking! */
                IUnknown *spl = NULL;
                hr = CoCreateInstance(&kCLSID_TtFFmpegSplitter, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, (void **)&spl);
                if (hr == S_OK && spl) {
                    CHECK(CoCreateInstance(&kCLSID_TtFFmpegSplitter, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, (void **)g_ro_page) != S_OK,
                          "Splitter CoCreate(RO)");
                    IUnknown *sep = NULL;
                    if (VTBL_CALL(spl, 10, enumpins_fn, (void **)&sep) == S_OK && sep) {
                        IUnknown *in_pin = NULL;
                        ULONG sgot = 0;
                        if (VTBL_CALL(sep, 3, next_fn, 1, (void **)&in_pin, &sgot) == S_OK && in_pin) {
                            /* SplitIn::check_type(NA) via QueryAccept */
                            CHECK(VTBL_CALL(in_pin, 11, qacc_fn, (const AM_MEDIA_TYPE_T *)g_na_page) == E_POINTER, "SplitIn QueryAccept(NA)");

                            typedef HRESULT (WINAPI *conn_fn)(void *, void *, const AM_MEDIA_TYPE_T *);
                            hr = VTBL_CALL(out_pin, 3, conn_fn, in_pin, NULL);
#ifdef __x86_64__
                            CHECK(hr == S_OK, "Connect AsyncReader -> TtFFmpegSplitter hr=0x%08lx", (unsigned long)hr);
#else
                            CHECK(hr == S_OK || hr == (HRESULT)0x80040207 /* no 32-bit FFmpeg */,
                                  "Connect AsyncReader -> TtFFmpegSplitter hr=0x%08lx", (unsigned long)hr);
#endif
                            if (hr == S_OK) {
                                /* Find Audio SplitOut pin */
                                IUnknown *sep2 = NULL;
                                if (VTBL_CALL(spl, 10, enumpins_fn, (void **)&sep2) == S_OK && sep2) {
                                    IUnknown *pins[4] = { 0 };
                                    ULONG np = 0;
                                    VTBL_CALL(sep2, 3, next_fn, 4, (void **)pins, &np);
                                    IUnknown *sout = (np >= 2) ? pins[1] : NULL;
                                    if (sout) {
                                        /* SplitOut::check_type with NA AM_MEDIA_TYPE and NA pbFormat */
                                        CHECK(VTBL_CALL(sout, 11, qacc_fn, (const AM_MEDIA_TYPE_T *)g_na_page) == E_POINTER, "SplitOut QueryAccept(NA)");
                                        AM_MEDIA_TYPE_T bad_aud;
                                        memset(&bad_aud, 0, sizeof(bad_aud));
                                        bad_aud.majortype = kMEDIATYPE_Audio;
                                        bad_aud.subtype = kMEDIASUBTYPE_PCM;
                                        bad_aud.formattype = kFORMAT_WaveFormatEx;
                                        bad_aud.cbFormat = 18;
                                        bad_aud.pbFormat = (BYTE *)g_na_page;
                                        CHECK(VTBL_CALL(sout, 11, qacc_fn, &bad_aud) == S_FALSE, "SplitOut QueryAccept(NA pbFormat)");

                                        /* SplitOut::query_extra(IID_IMediaSeeking, RO) zero-leak */
                                        ULONG sr0 = peek_refcount(sout);
                                        CHECK(VTBL_CALL(sout, 0, qi_fn, &kIID_IMediaSeeking, (void **)g_ro_page) == E_POINTER, "SplitOut QI(Seeking, RO)");
                                        CHECK(peek_refcount(sout) == sr0, "SplitOut QI ref leak");

                                        IUnknown *seek = NULL;
                                        CHECK(VTBL_CALL(sout, 0, qi_fn, &kIID_IMediaSeeking, (void **)&seek) == S_OK && seek != NULL, "SplitOut QI Seeking");
                                        if (seek) {
                                            typedef HRESULT (WINAPI *caps_fn)(void *, DWORD *);
                                            typedef HRESULT (WINAPI *fmt_in_fn)(void *, const GUID *);
                                            typedef HRESULT (WINAPI *fmt_out_fn)(void *, GUID *);
                                            typedef HRESULT (WINAPI *ll_out_fn)(void *, LONGLONG *);
                                            typedef HRESULT (WINAPI *conv_fn)(void *, LONGLONG *, const GUID *, LONGLONG, const GUID *);
                                            typedef HRESULT (WINAPI *pos2_fn)(void *, LONGLONG *, LONGLONG *);
                                            typedef HRESULT (WINAPI *rate_fn)(void *, double *);

                                            XMM_GUARD_BEGIN();
                                            CHECK(VTBL_CALL(seek, 3, caps_fn, (DWORD *)g_ro_page) == E_POINTER, "SplitSeeking GetCapabilities(RO)");
                                            CHECK(VTBL_CALL(seek, 4, caps_fn, (DWORD *)g_ro_page) == E_POINTER, "SplitSeeking CheckCapabilities(RO)");
                                            CHECK(VTBL_CALL(seek, 4, caps_fn, (DWORD *)g_na_page) == E_POINTER, "SplitSeeking CheckCapabilities(NA)");
                                            CHECK(VTBL_CALL(seek, 5, fmt_in_fn, (const GUID *)g_na_page) == E_POINTER, "SplitSeeking IsFormatSupported(NA)");
                                            CHECK(VTBL_CALL(seek, 6, fmt_out_fn, (GUID *)g_ro_page) == E_POINTER, "SplitSeeking QueryPreferredFormat(RO)");
                                            CHECK(VTBL_CALL(seek, 7, fmt_out_fn, (GUID *)g_ro_page) == E_POINTER, "SplitSeeking GetTimeFormat(RO)");
                                            CHECK(VTBL_CALL(seek, 8, fmt_in_fn, (const GUID *)g_na_page) == E_POINTER, "SplitSeeking IsUsingTimeFormat(NA)");
                                            CHECK(VTBL_CALL(seek, 9, fmt_in_fn, (const GUID *)g_na_page) == E_POINTER, "SplitSeeking SetTimeFormat(NA)");
                                            CHECK(VTBL_CALL(seek, 10, ll_out_fn, (LONGLONG *)g_ro_page) == E_POINTER, "SplitSeeking GetDuration(RO)");
                                            CHECK(VTBL_CALL(seek, 11, ll_out_fn, (LONGLONG *)g_ro_page) == E_POINTER, "SplitSeeking GetStopPosition(RO)");
                                            CHECK(VTBL_CALL(seek, 12, ll_out_fn, (LONGLONG *)g_ro_page) == E_POINTER, "SplitSeeking GetCurrentPosition(RO)");
                                            CHECK(VTBL_CALL(seek, 13, conv_fn, (LONGLONG *)g_ro_page, &kTIME_FORMAT_MEDIA_TIME, 123, &kTIME_FORMAT_MEDIA_TIME) == E_POINTER,
                                                  "SplitSeeking ConvertTimeFormat(RO)");
                                            CHECK(VTBL_CALL(seek, 19, ll_out_fn, (LONGLONG *)g_ro_page) == E_POINTER, "SplitSeeking GetPreroll(RO)");
                                            CHECK(VTBL_CALL(seek, 18, rate_fn, (double *)g_ro_page) == E_POINTER, "SplitSeeking GetRate(RO)");

                                            /* Multi-out non-clobber on GetPositions & GetAvailable */
                                            LONGLONG p1 = 0x7777111122223333LL, p2 = 0x6666444455556666LL;
                                            CHECK(VTBL_CALL(seek, 15, pos2_fn, &p1, (LONGLONG *)g_ro_page) == E_POINTER && p1 == 0x7777111122223333LL,
                                                  "SplitSeeking GetPositions(valid, RO) non-clobber");
                                            CHECK(VTBL_CALL(seek, 15, pos2_fn, (LONGLONG *)g_ro_page, &p2) == E_POINTER && p2 == 0x6666444455556666LL,
                                                  "SplitSeeking GetPositions(RO, valid) non-clobber");
                                            CHECK(VTBL_CALL(seek, 16, pos2_fn, &p1, (LONGLONG *)g_ro_page) == E_POINTER && p1 == 0x7777111122223333LL,
                                                  "SplitSeeking GetAvailable(valid, RO) non-clobber");
                                            CHECK(VTBL_CALL(seek, 16, pos2_fn, (LONGLONG *)g_ro_page, &p2) == E_POINTER && p2 == 0x6666444455556666LL,
                                                  "SplitSeeking GetAvailable(RO, valid) non-clobber");

                                            /* Happy-path SplitSeeking */
                                            DWORD caps = 0;
                                            LONGLONG dur = -1, cur = -1, stp = -1, ea = -1, la = -1, pre = -1;
                                            double rt = 0.0;
                                            CHECK(VTBL_CALL(seek, 3, caps_fn, &caps) == S_OK && caps == 0x3F, "SplitSeeking GetCapabilities happy");
                                            CHECK(VTBL_CALL(seek, 10, ll_out_fn, &dur) == S_OK && dur > 0, "SplitSeeking GetDuration happy (%lld)", (long long)dur);
                                            CHECK(VTBL_CALL(seek, 15, pos2_fn, &cur, &stp) == S_OK && cur == 0 && stp == dur, "SplitSeeking GetPositions happy");
                                            CHECK(VTBL_CALL(seek, 16, pos2_fn, &ea, &la) == S_OK && ea == 0 && la == dur, "SplitSeeking GetAvailable happy");
                                            CHECK(VTBL_CALL(seek, 19, ll_out_fn, &pre) == S_OK && pre == 0, "SplitSeeking GetPreroll happy");
                                            CHECK(VTBL_CALL(seek, 18, rate_fn, &rt) == S_OK && rt == 1.0, "SplitSeeking GetRate happy");
                                            XMM_GUARD_END("SplitSeeking");
                                            VTBL_CALL0(seek, 2, release_fn);
                                        }
                                    }
                                    for (ULONG i = 0; i < np; i++) if (pins[i]) VTBL_CALL0(pins[i], 2, release_fn);
                                    VTBL_CALL0(sep2, 2, release_fn);
                                }
                            }
                            VTBL_CALL0(in_pin, 2, release_fn);
                        }
                        VTBL_CALL0(sep, 2, release_fn);
                    }
                    VTBL_CALL0(spl, 2, release_fn);
                }
                VTBL_CALL0(ar, 2, release_fn);
            }
            VTBL_CALL0(out_pin, 2, release_fn);
        }
        VTBL_CALL0(ep, 2, release_fn);
    }

    VTBL_CALL0(fs, 2, release_fn);
    VTBL_CALL0(flt, 2, release_fn);
    DeleteFileW(wav_path);
}

/* ================================================================ 2. qedit.cpp */

typedef struct MockSample MockSample;
struct MockSample {
    void **lpVtbl;
    LONG refs;
    BYTE data[16];
    LONG len;
};
static HRESULT WINAPI ms_qi(MockSample *s, const GUID *iid, void **out) { (void)s; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ms_addref(MockSample *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ms_rel(MockSample *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI ms_getptr(MockSample *s, BYTE **p) { *p = s->data; return S_OK; }
static LONG WINAPI ms_getsize(MockSample *s) { return (LONG)sizeof(s->data); }
static HRESULT WINAPI ms_gettime(MockSample *s, LONGLONG *a, LONGLONG *b) { (void)s; *a = 0; *b = 10000; return S_OK; }
static HRESULT WINAPI ms_stub0(MockSample *s) { (void)s; return S_OK; }
static LONG WINAPI ms_getlen(MockSample *s) { return s->len; }
static void *g_ms_vtbl[19] = {
    (void *)ms_qi, (void *)ms_addref, (void *)ms_rel,
    (void *)ms_getptr, (void *)ms_getsize, (void *)ms_gettime,
    (void *)ms_stub0, (void *)ms_stub0, (void *)ms_stub0,
    (void *)ms_stub0, (void *)ms_stub0, (void *)ms_getlen,
    (void *)ms_stub0, (void *)ms_stub0, (void *)ms_stub0,
    (void *)ms_stub0, (void *)ms_stub0, (void *)ms_stub0, (void *)ms_stub0
};

typedef struct MockGrabCB MockGrabCB;
struct MockGrabCB {
    void **lpVtbl;
    LONG refs;
    LONG calls;
};
static HRESULT WINAPI cb_qi(MockGrabCB *c, const GUID *iid, void **out) { (void)c; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI cb_addref(MockGrabCB *c) { return (ULONG)InterlockedIncrement(&c->refs); }
static ULONG WINAPI cb_rel(MockGrabCB *c) { return (ULONG)InterlockedDecrement(&c->refs); }
static HRESULT WINAPI cb_sample(MockGrabCB *c, double t, void *s) { (void)t; (void)s; InterlockedIncrement(&c->calls); return S_OK; }
static HRESULT WINAPI cb_buf(MockGrabCB *c, double t, BYTE *b, LONG n) { (void)t; (void)b; (void)n; InterlockedIncrement(&c->calls); return S_OK; }
static void *g_cb_vtbl[5] = { (void *)cb_qi, (void *)cb_addref, (void *)cb_rel, (void *)cb_sample, (void *)cb_buf };

static void test_qedit(void)
{
    HRESULT hr;
    CHECK(CoCreateInstance(&kCLSID_SampleGrabber, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, (void **)g_ro_page) != S_OK,
          "SampleGrabber CoCreate(RO)");
    CHECK(CoCreateInstance(&kCLSID_SampleGrabber, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, (void **)g_na_page) != S_OK,
          "SampleGrabber CoCreate(NA)");

    IUnknown *flt = NULL;
    hr = CoCreateInstance(&kCLSID_SampleGrabber, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, (void **)&flt);
    CHECK(hr == S_OK && flt != NULL, "CoCreate SampleGrabber hr=0x%08lx", (unsigned long)hr);
    if (!flt) return;

    ULONG r0 = peek_refcount(flt);
    CHECK(VTBL_CALL(flt, 0, qi_fn, &kIID_ISampleGrabber, (void **)g_ro_page) == E_POINTER, "Grabber QI(RO)");
    CHECK(VTBL_CALL(flt, 0, qi_fn, &kIID_ISampleGrabber, (void **)g_na_page) == E_POINTER, "Grabber QI(NA)");
    CHECK(peek_refcount(flt) == r0, "Grabber QI ref leak");

    IUnknown *sg = NULL;
    CHECK(VTBL_CALL(flt, 0, qi_fn, &kIID_ISampleGrabber, (void **)&sg) == S_OK && sg != NULL, "QI ISampleGrabber");

    typedef HRESULT (WINAPI *setbuf_fn)(void *, BOOL);
    typedef HRESULT (WINAPI *getbuf_fn)(void *, LONG *, LONG *);
    typedef HRESULT (WINAPI *getsmp_fn)(void *, void **);
    typedef HRESULT (WINAPI *setcb_fn)(void *, void *, LONG);

    /* GetCurrentSample bad ptrs + happy E_NOTIMPL clearing out */
    XMM_GUARD_BEGIN();
    CHECK(VTBL_CALL(sg, 8, getsmp_fn, NULL) == E_POINTER, "GetCurrentSample(NULL)");
    CHECK(VTBL_CALL(sg, 8, getsmp_fn, (void **)g_ro_page) == E_POINTER, "GetCurrentSample(RO)");
    CHECK(VTBL_CALL(sg, 8, getsmp_fn, (void **)g_na_page) == E_POINTER, "GetCurrentSample(NA)");
    void *sp_sent = (void *)(uintptr_t)0xdeadbeefULL;
    CHECK(VTBL_CALL(sg, 8, getsmp_fn, &sp_sent) == E_NOTIMPL && sp_sent == NULL, "GetCurrentSample(valid) -> E_NOTIMPL + clear");
    XMM_GUARD_END("SampleGrabber::GetCurrentSample");

    /* Get Input/Output pins -> EnumMediaTypes, QueryAccept, IMemInputPin::ReceiveMultiple */
    typedef HRESULT (WINAPI *enumpins_fn)(void *, void **);
    typedef HRESULT (WINAPI *next_fn)(void *, ULONG, void **, ULONG *);
    typedef HRESULT (WINAPI *qacc_fn)(void *, const AM_MEDIA_TYPE_T *);
    typedef HRESULT (WINAPI *enummt_fn)(void *, void **);
    typedef HRESULT (WINAPI *recvmult_fn)(void *, void **, LONG, LONG *);

    IUnknown *ep = NULL;
    CHECK(VTBL_CALL(flt, 10, enumpins_fn, (void **)&ep) == S_OK && ep != NULL, "Grabber EnumPins");
    if (ep) {
        IUnknown *pins[2] = { NULL, NULL };
        ULONG np = 0;
        CHECK(VTBL_CALL(ep, 3, next_fn, 2, (void **)pins, &np) == S_OK && np == 2, "Grabber 2 pins");
        if (pins[0] && pins[1]) {
            CHECK(VTBL_CALL(pins[0], 11, qacc_fn, (const AM_MEDIA_TYPE_T *)g_na_page) == E_POINTER, "GrabIn QueryAccept(NA)");
            CHECK(VTBL_CALL(pins[1], 11, qacc_fn, (const AM_MEDIA_TYPE_T *)g_na_page) == E_POINTER, "GrabOut QueryAccept(NA)");
            CHECK(VTBL_CALL(pins[0], 12, enummt_fn, (void **)g_ro_page) == E_POINTER, "GrabIn EnumMediaTypes(RO)");
            CHECK(VTBL_CALL(pins[1], 12, enummt_fn, (void **)g_ro_page) == E_POINTER, "GrabOut EnumMediaTypes(RO)");

            ULONG p0r = peek_refcount(pins[0]);
            CHECK(VTBL_CALL(pins[0], 0, qi_fn, &kIID_IMemInputPin, (void **)g_ro_page) == E_POINTER, "GrabIn QI(IMemInputPin, RO)");
            CHECK(peek_refcount(pins[0]) == p0r, "GrabIn QI ref leak");

            IUnknown *mip = NULL;
            CHECK(VTBL_CALL(pins[0], 0, qi_fn, &kIID_IMemInputPin, (void **)&mip) == S_OK && mip != NULL, "QI IMemInputPin");
            if (mip) {
                CHECK(VTBL_CALL(sg, 6, setbuf_fn, TRUE) == S_OK, "SetBufferSamples(TRUE)");
                MockGrabCB cb = { g_cb_vtbl, 1, 0 };
                CHECK(VTBL_CALL(sg, 9, setcb_fn, &cb, 1) == S_OK && cb.refs == 2, "SetCallback(BufferCB)");

                MockSample smp = { g_ms_vtbl, 1, "COM31_GRAB_DATA", 15 };
                void *arr[1] = { &smp };
                LONG done_sent = 777;

                /* ReceiveMultiple bad done -> E_POINTER, callback NOT invoked */
                CHECK(VTBL_CALL(mip, 7, recvmult_fn, arr, 1, NULL) == E_POINTER, "ReceiveMultiple(NULL done)");
                CHECK(VTBL_CALL(mip, 7, recvmult_fn, arr, 1, (LONG *)g_ro_page) == E_POINTER, "ReceiveMultiple(RO done)");
                CHECK(VTBL_CALL(mip, 7, recvmult_fn, arr, 1, (LONG *)g_na_page) == E_POINTER, "ReceiveMultiple(NA done)");
                CHECK(cb.calls == 0, "ReceiveMultiple(bad done) must not invoke Receive (calls=%ld)", (long)cb.calls);

                /* ReceiveMultiple bad sample array -> E_POINTER, *done NOT clobbered */
                CHECK(VTBL_CALL(mip, 7, recvmult_fn, (void **)g_na_page, 1, &done_sent) == E_POINTER && done_sent == 777,
                      "ReceiveMultiple(NA arr, valid done) non-clobber");

                /* Happy-path ReceiveMultiple + BufferCB + GetCurrentBuffer */
                LONG done = -1;
                CHECK(VTBL_CALL(mip, 7, recvmult_fn, arr, 1, &done) == S_OK && done == 1 && cb.calls == 1,
                      "ReceiveMultiple happy-path (done=%ld calls=%ld)", (long)done, (long)cb.calls);
                LONG bsz = 0;
                BYTE outb[32] = { 0 };
                CHECK(VTBL_CALL(sg, 7, getbuf_fn, &bsz, NULL) == S_OK && bsz == 15, "GetCurrentBuffer size=%ld", (long)bsz);
                CHECK(VTBL_CALL(sg, 7, getbuf_fn, &bsz, (LONG *)outb) == S_OK && memcmp(outb, "COM31_GRAB_DATA", 15) == 0,
                      "GetCurrentBuffer round-trip");

                CHECK(VTBL_CALL(sg, 9, setcb_fn, NULL, 1) == S_OK && cb.refs == 1, "SetCallback(NULL) releases cb");
                VTBL_CALL0(mip, 2, release_fn);
            }
        }
        if (pins[0]) VTBL_CALL0(pins[0], 2, release_fn);
        if (pins[1]) VTBL_CALL0(pins[1], 2, release_fn);
        VTBL_CALL0(ep, 2, release_fn);
    }

    VTBL_CALL0(sg, 2, release_fn);
    VTBL_CALL0(flt, 2, release_fn);
}

/* ================================================================ 3. xaudio2.cpp */

#pragma pack(push, 1)
typedef struct {
    UINT32 Flags, AudioBytes;
    const BYTE *pAudioData;
    UINT32 PlayBegin, PlayLength, LoopBegin, LoopLength, LoopCount;
    void *pContext;
} XA2_BUFFER_T;
typedef struct {
    int Type;
    float Frequency, OneOverQ;
} XA2_FILTER_T;
typedef struct {
    void *pCurrentBufferContext;
    UINT32 BuffersQueued;
    UINT64 SamplesPlayed;
} XA2_VSTATE_T;
#pragma pack(pop)

typedef struct MockEngCB {
    void **lpVtbl;
    LONG start_cnt;
    LONG end_cnt;
} MockEngCB;
static void WINAPI eng_cb_start(MockEngCB *c) { InterlockedIncrement(&c->start_cnt); }
static void WINAPI eng_cb_end(MockEngCB *c) { InterlockedIncrement(&c->end_cnt); }
static void WINAPI eng_cb_err(MockEngCB *c, HRESULT hr) { (void)c; (void)hr; }
static void *g_eng_cb_vtbl[3] = { (void *)eng_cb_start, (void *)eng_cb_end, (void *)eng_cb_err };

static void test_xaudio2(void)
{
    HMODULE hm = LoadLibraryA("xaudio2_9.dll");
    CHECK(hm != NULL, "LoadLibrary(xaudio2_9.dll)");
    if (!hm) return;

    typedef HRESULT (WINAPI *xa2_create_fn)(void **, UINT32, UINT32);
    xa2_create_fn pCreate = (xa2_create_fn)GetProcAddress(hm, "XAudio2Create");
    CHECK(pCreate != NULL, "GetProcAddress(XAudio2Create)");
    if (!pCreate) return;

    IUnknown *xa = NULL;
    HRESULT hr = pCreate((void **)&xa, 0, 1);
    CHECK(hr == S_OK && xa != NULL, "XAudio2Create hr=0x%08lx", (unsigned long)hr);
    if (!xa) return;

    typedef HRESULT (WINAPI *reg_cb_fn)(void *, void *);
    typedef void    (WINAPI *unreg_cb_fn)(void *, void *);
    typedef HRESULT (WINAPI *mk_src_fn)(void *, void **, const WAVEFORMATEX *, UINT32, float, void *, const void *, const void *);
    typedef HRESULT (WINAPI *mk_mst_fn)(void *, void **, UINT32, UINT32, UINT32, LPCWSTR, const void *, int);
    typedef HRESULT (WINAPI *start_eng_fn)(void *);
    typedef void    (WINAPI *stop_eng_fn)(void *);
    typedef HRESULT (WINAPI *set_filt_fn)(void *, const XA2_FILTER_T *, UINT32);
    typedef void    (WINAPI *destroy_v_fn)(void *);
    typedef HRESULT (WINAPI *v_start_fn)(void *, UINT32, UINT32);
    typedef HRESULT (WINAPI *v_submit_fn)(void *, const XA2_BUFFER_T *, const void *);

    void *master = NULL;
    hr = VTBL_CALL(xa, 7, mk_mst_fn, &master, 2, 48000, 0, NULL, NULL, 6);
    CHECK(hr == S_OK && master != NULL, "CreateMasteringVoice hr=0x%08lx", (unsigned long)hr);
    if (master) {
        /* parse_src_format fault safety on NULL & NA WAVEFORMATEX */
        void *sv = NULL;
        CHECK(FAILED(VTBL_CALL(xa, 5, mk_src_fn, &sv, NULL, 0, 2.0f, NULL, NULL, NULL)) && sv == NULL,
              "CreateSourceVoice(NULL wf)");
        CHECK(FAILED(VTBL_CALL(xa, 5, mk_src_fn, &sv, (const WAVEFORMATEX *)g_na_page, 0, 2.0f, NULL, NULL, NULL)) && sv == NULL,
              "CreateSourceVoice(NA wf)");

        /* Valid PCM voice + filter + interior-NA buffer survival on audio thread */
        WAVEFORMATEX wf;
        memset(&wf, 0, sizeof(wf));
        wf.wFormatTag = WAVE_FORMAT_PCM;
        wf.nChannels = 2;
        wf.nSamplesPerSec = 48000;
        wf.wBitsPerSample = 16;
        wf.nBlockAlign = 4;
        wf.nAvgBytesPerSec = 48000 * 4;

        hr = VTBL_CALL(xa, 5, mk_src_fn, &sv, &wf, 0x0008 /* USEFILTER */, 2.0f, NULL, NULL, NULL);
        CHECK(hr == S_OK && sv != NULL, "CreateSourceVoice(valid) hr=0x%08lx", (unsigned long)hr);
        if (sv) {
            XA2_FILTER_T filt = { 0, 0.5f, 1.0f };
            XMM_GUARD_BEGIN();
            CHECK(VTBL_CALL(sv, 8, set_filt_fn, &filt, 0) == S_OK, "SetFilterParameters valid");
            CHECK(FAILED(VTBL_CALL(sv, 8, set_filt_fn, (const XA2_FILTER_T *)g_na_page, 0)), "SetFilterParameters(NA)");
            XMM_GUARD_END("XAudio2::SetFilterParameters");

            /* 3-page PCM buffer with middle page PAGE_NOACCESS (endpoints readable, interior unmapped) */
            BYTE *pcm3 = (BYTE *)VirtualAlloc(NULL, 3 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (pcm3) {
                DWORD oldp = 0;
                VirtualProtect(pcm3 + 4096, 4096, PAGE_NOACCESS, &oldp);
                void *sparse_vtbl[3] = { (void *)eng_cb_start, (void *)eng_cb_end, (void *)eng_cb_err };
                MockEngCB ecb = { g_eng_cb_vtbl, 0, 0 };
                MockEngCB ecb_sparse = { sparse_vtbl, 0, 0 };
                CHECK(VTBL_CALL(xa, 3, reg_cb_fn, &ecb) == S_OK, "RegisterForCallbacks(ecb)");
                CHECK(VTBL_CALL(xa, 3, reg_cb_fn, &ecb_sparse) == S_OK, "RegisterForCallbacks(ecb_sparse)");
                /* Null slot 2 after registration to verify Engine::process_pass probes only slot 0/1 with check_iunk=false */
                sparse_vtbl[2] = NULL;
                XA2_BUFFER_T buf;
                memset(&buf, 0, sizeof(buf));
                buf.AudioBytes = 3 * 4096;
                buf.pAudioData = pcm3;
                buf.Flags = 0x0040; /* END_OF_STREAM */
                hr = VTBL_CALL(sv, 21, v_submit_fn, &buf, NULL);
                CHECK(hr == S_OK, "SubmitSourceBuffer(interior-NA) hr=0x%08lx", (unsigned long)hr);
                VTBL_CALL(sv, 19, v_start_fn, 0, 0);
                VTBL_CALL0(xa, 8, start_eng_fn);
                Sleep(40);
                VTBL_CALL0(xa, 9, stop_eng_fn);
                VTBL_CALL(xa, 4, unreg_cb_fn, &ecb_sparse);
                VTBL_CALL(xa, 4, unreg_cb_fn, &ecb);
                VirtualFree(pcm3, 0, MEM_RELEASE);
                CHECK(ecb_sparse.start_cnt > 0 && ecb_sparse.end_cnt > 0,
                      "Sparse IXAudio2EngineCallback (slot 2 NULL) fired (%ld/%ld)",
                      (long)ecb_sparse.start_cnt, (long)ecb_sparse.end_cnt);
            }
            VTBL_CALL0(sv, 18, destroy_v_fn);
        }
        VTBL_CALL0(master, 18, destroy_v_fn);
    }

    VTBL_CALL0(xa, 2, release_fn);
    FreeLibrary(hm);
}

/* ================================================================ 4. d2d1.cpp */

static const GUID kIID_ID2D1Factory      = { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };
static const GUID kIID_ID2D1Factory1     = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID kIID_ID2D1Multithread  = { 0x31e6e7bc, 0xe0ff, 0x4d46, { 0x8c, 0x64, 0xa0, 0xa8, 0xc4, 0x1c, 0x15, 0xd3 } };
static const GUID kIID_ISeqStream        = { 0x0c733a30, 0x2a1c, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };

typedef struct { float x, y; } D2D_PT_T;
typedef struct { float m11, m12, m21, m22, dx, dy; } D2D_MAT_T;
typedef struct { float r, g, b, a; } D2D_COL_T;
typedef struct { float left, top, right, bottom; } D2D_RECT_T;

/* Minimal valid EMF stream for CreateGdiMetafile */
typedef struct MockEmfStream {
    void **lpVtbl;
    LONG refs;
    BYTE buf[108];
    ULONG pos;
} MockEmfStream;
static HRESULT WINAPI emf_qi(MockEmfStream *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_ISeqStream)) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI emf_addref(MockEmfStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI emf_rel(MockEmfStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI emf_read(MockEmfStream *s, void *pv, ULONG cb, ULONG *got)
{
    ULONG rem = s->pos < sizeof(s->buf) ? (ULONG)(sizeof(s->buf) - s->pos) : 0;
    ULONG take = cb < rem ? cb : rem;
    if (take) memcpy(pv, s->buf + s->pos, take);
    s->pos += take;
    if (got) *got = take;
    return take ? S_OK : S_FALSE;
}
static HRESULT WINAPI emf_write(MockEmfStream *s, const void *pv, ULONG cb, ULONG *put)
{
    (void)s; (void)pv; (void)cb; if (put) *put = 0; return E_NOTIMPL;
}
static void *g_emf_vtbl[5] = { (void *)emf_qi, (void *)emf_addref, (void *)emf_rel, (void *)emf_read, (void *)emf_write };

static void init_minimal_emf(MockEmfStream *s)
{
    memset(s, 0, sizeof(*s));
    s->lpVtbl = g_emf_vtbl;
    s->refs = 1;
    uint32_t *w = (uint32_t *)s->buf;
    /* EMR_HEADER (88 bytes) */
    w[0] = 1;          /* EMR_HEADER */
    w[1] = 88;         /* nSize */
    w[4] = 100; w[5] = 200; /* rclBounds right/bottom */
    w[8] = 2540; w[9] = 5080; /* rclFrame right/bottom (100x200 at 96 dpi) */
    w[10] = 0x464d4520u; /* " EMF" */
    w[18] = 96; w[19] = 96; /* szlDevice */
    w[20] = 25; w[21] = 25; /* szlMillimeters */
    /* EMR_EOF (20 bytes) */
    w[22] = 14;        /* EMR_EOF */
    w[23] = 20;        /* nSize */
    w[26] = 20;        /* nSizeLast */
}

static void test_d2d1(void)
{
    HMODULE hm = LoadLibraryA("d2d1.dll");
    CHECK(hm != NULL, "LoadLibrary(d2d1.dll)");
    if (!hm) return;

    typedef HRESULT (WINAPI *mk_fac_fn)(UINT32, const GUID *, const void *, void **);
    typedef HRESULT (WINAPI *mk_dev_fn)(void *, const void *, void **);
    typedef HRESULT (WINAPI *mk_ctx_fn)(void *, const void *, void **);
    typedef void    (WINAPI *sincos_fn)(float, float *, float *);
    typedef void    (WINAPI *rot_fn)(float, D2D_PT_T, D2D_MAT_T *);
    typedef void    (WINAPI *skew_fn)(float, float, D2D_PT_T, D2D_MAT_T *);
    typedef BOOL    (WINAPI *inv_fn)(D2D_MAT_T *);
    typedef float   (WINAPI *maxs_fn)(const D2D_MAT_T *);
    typedef void    (WINAPI *coons_fn)(const D2D_PT_T *, const D2D_PT_T *, const D2D_PT_T *, const D2D_PT_T *,
                                       const D2D_PT_T *, const D2D_PT_T *, const D2D_PT_T *, const D2D_PT_T *,
                                       const D2D_PT_T *, const D2D_PT_T *, const D2D_PT_T *, const D2D_PT_T *,
                                       D2D_PT_T *, D2D_PT_T *, D2D_PT_T *, D2D_PT_T *);

    mk_fac_fn pCreateFactory = (mk_fac_fn)GetProcAddress(hm, "D2D1CreateFactory");
    mk_dev_fn pCreateDevice  = (mk_dev_fn)GetProcAddress(hm, "D2D1CreateDevice");
    mk_ctx_fn pCreateCtx     = (mk_ctx_fn)GetProcAddress(hm, "D2D1CreateDeviceContext");
    sincos_fn pSinCos        = (sincos_fn)GetProcAddress(hm, "D2D1SinCos");
    rot_fn    pRot           = (rot_fn)GetProcAddress(hm, "D2D1MakeRotateMatrix");
    skew_fn   pSkew          = (skew_fn)GetProcAddress(hm, "D2D1MakeSkewMatrix");
    inv_fn    pInv           = (inv_fn)GetProcAddress(hm, "D2D1InvertMatrix");
    maxs_fn   pMaxS          = (maxs_fn)GetProcAddress(hm, "D2D1ComputeMaximumScaleFactor");
    coons_fn  pCoons         = (coons_fn)GetProcAddress(hm, "D2D1GetGradientMeshInteriorPointsFromCoonsPatch");

    CHECK(pCreateFactory && pCreateDevice && pCreateCtx && pSinCos && pRot && pSkew && pInv && pMaxS && pCoons,
          "d2d1 exports present");

    /* D2D1CreateFactory / Device / DeviceContext bad out-ptrs -> E_INVALIDARG */
    CHECK(pCreateFactory(0, &kIID_ID2D1Factory1, NULL, NULL) == E_INVALIDARG, "D2D1CreateFactory(NULL out)");
    CHECK(pCreateFactory(0, &kIID_ID2D1Factory1, NULL, (void **)g_ro_page) == E_INVALIDARG, "D2D1CreateFactory(RO out)");
    CHECK(pCreateFactory(0, &kIID_ID2D1Factory1, NULL, (void **)g_na_page) == E_INVALIDARG, "D2D1CreateFactory(NA out)");
    void *fac_sent = (void *)(uintptr_t)0xdeadbeefULL;
    CHECK(pCreateFactory(0, (const GUID *)g_na_page, NULL, &fac_sent) == E_INVALIDARG && fac_sent == NULL,
          "D2D1CreateFactory(NA iid) clears out");
    CHECK(pCreateDevice(NULL, NULL, (void **)g_ro_page) == E_INVALIDARG, "D2D1CreateDevice(RO out)");
    CHECK(pCreateCtx(NULL, NULL, (void **)g_ro_page) == E_INVALIDARG, "D2D1CreateDeviceContext(RO out)");

    /* D2D1SinCos multi-out non-clobber + XMM6-15 preservation */
    float s_sent = 123.5f, c_sent = 456.5f;
    XMM_GUARD_BEGIN();
    pSinCos(0.5f, &s_sent, (float *)g_ro_page);
    CHECK(s_sent == 123.5f, "D2D1SinCos(valid s, RO c) non-clobber (got %f)", s_sent);
    pSinCos(0.5f, (float *)g_ro_page, &c_sent);
    CHECK(c_sent == 456.5f, "D2D1SinCos(RO s, valid c) non-clobber (got %f)", c_sent);
    float sv = 0.0f, cv = 0.0f;
    pSinCos(0.0f, &sv, &cv);
    CHECK(fabsf(sv) < 1e-5f && fabsf(cv - 1.0f) < 1e-5f, "D2D1SinCos(0) happy-path (%f, %f)", sv, cv);
    /* Math exports bad ptrs */
    D2D_PT_T orig = { 0.0f, 0.0f };
    pRot(90.0f, orig, (D2D_MAT_T *)g_ro_page);
    pSkew(10.0f, 20.0f, orig, (D2D_MAT_T *)g_ro_page);
    CHECK(pInv((D2D_MAT_T *)g_ro_page) == FALSE, "D2D1InvertMatrix(RO) -> FALSE");
    CHECK(pMaxS((const D2D_MAT_T *)g_na_page) == 0.0f, "D2D1ComputeMaximumScaleFactor(NA) -> 0");
    XMM_GUARD_END("d2d1 math exports");

    /* D2D1GetGradientMeshInteriorPointsFromCoonsPatch multi-out non-clobber + happy-path */
    D2D_PT_T pts[12];
    for (int i = 0; i < 12; i++) { pts[i].x = (float)i; pts[i].y = (float)(i * 2); }
    D2D_PT_T t11 = { 77.0f, 88.0f }, t12 = { 11.0f, 22.0f }, t21 = { 33.0f, 44.0f }, t22 = { 55.0f, 66.0f };
    pCoons(&pts[0], &pts[1], &pts[2], &pts[3], &pts[4], &pts[5], &pts[6], &pts[7], &pts[8], &pts[9], &pts[10], &pts[11],
           &t11, &t12, &t21, (D2D_PT_T *)g_ro_page);
    CHECK(t11.x == 77.0f && t11.y == 88.0f && t12.x == 11.0f && t21.x == 33.0f,
          "CoonsPatch(valid t11..t21, RO t22) non-clobber");
    pCoons(&pts[0], &pts[1], &pts[2], &pts[3], &pts[4], &pts[5], &pts[6], &pts[7], &pts[8], &pts[9], &pts[10], &pts[11],
           &t11, &t12, &t21, &t22);
    CHECK(t11.x != 77.0f && t22.x != 55.0f, "CoonsPatch happy-path");

    /* Factory1 COM methods */
    IUnknown *fac = NULL;
    HRESULT hr = pCreateFactory(1 /* MULTI_THREADED */, &kIID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory1 hr=0x%08lx", (unsigned long)hr);
    if (!fac) { FreeLibrary(hm); return; }

    ULONG fr0 = peek_refcount(fac);
    XMM_GUARD_BEGIN();
    CHECK(VTBL_CALL(fac, 0, qi_fn, &kIID_ID2D1Factory, (void **)g_ro_page) == E_POINTER, "Factory QI(RO)");
    CHECK(VTBL_CALL(fac, 0, qi_fn, &kIID_ID2D1Multithread, (void **)g_ro_page) == E_POINTER, "Factory QI(Multithread, RO)");
    CHECK(VTBL_CALL(fac, 0, qi_fn, (const GUID *)g_na_page, &fac_sent) == E_POINTER && fac_sent == NULL, "Factory QI(NA iid)");
    XMM_GUARD_END("Factory::QueryInterface");
    CHECK(peek_refcount(fac) == fr0, "Factory QI ref leak (%lu vs %lu)", (unsigned long)peek_refcount(fac), (unsigned long)fr0);

    /* GetDesktopDpi multi-out non-clobber + XMM6-15 preservation */
    typedef void (WINAPI *dpi_fn)(void *, float *, float *);
    float dx_sent = 321.0f, dy_sent = 654.0f;
    XMM_GUARD_BEGIN();
    VTBL_CALL(fac, 4, dpi_fn, &dx_sent, (float *)g_ro_page);
    CHECK(dx_sent == 321.0f, "GetDesktopDpi(valid x, RO y) non-clobber (got %f)", dx_sent);
    VTBL_CALL(fac, 4, dpi_fn, (float *)g_ro_page, &dy_sent);
    CHECK(dy_sent == 654.0f, "GetDesktopDpi(RO x, valid y) non-clobber (got %f)", dy_sent);
    float dx = 0.0f, dy = 0.0f;
    VTBL_CALL(fac, 4, dpi_fn, &dx, &dy);
    CHECK(dx >= 72.0f && dy >= 72.0f, "GetDesktopDpi happy-path (%f, %f)", dx, dy);
    XMM_GUARD_END("Factory::GetDesktopDpi");

    /* CreateDrawingStateBlock / CreateDrawingStateBlock1 fault safety + happy-path */
    typedef HRESULT (WINAPI *mk_sb_fn)(void *, const void *, void *, void **);
    CHECK(VTBL_CALL(fac, 12, mk_sb_fn, NULL, NULL, (void **)g_ro_page) == E_POINTER, "CreateDrawingStateBlock(RO)");
    CHECK(VTBL_CALL(fac, 12, mk_sb_fn, (const void *)g_na_page, NULL, &fac_sent) == E_INVALIDARG && fac_sent == NULL,
          "CreateDrawingStateBlock(NA desc)");
    CHECK(VTBL_CALL(fac, 20, mk_sb_fn, NULL, NULL, (void **)g_ro_page) == E_POINTER, "CreateDrawingStateBlock1(RO)");
    IUnknown *sb = NULL;
    CHECK(VTBL_CALL(fac, 20, mk_sb_fn, NULL, NULL, (void **)&sb) == S_OK && sb != NULL, "CreateDrawingStateBlock1 happy");
    if (sb) VTBL_CALL0(sb, 2, release_fn);

    /* CreateGdiMetafile + GdiMetafile::GetBounds/GetDpi fault safety + happy-path */
    typedef HRESULT (WINAPI *mk_mf_fn)(void *, void *, void **);
    typedef HRESULT (WINAPI *mf_bounds_fn)(void *, D2D_RECT_T *);
    typedef HRESULT (WINAPI *mf_dpi_fn)(void *, float *, float *);
    MockEmfStream estm;
    init_minimal_emf(&estm);
    CHECK(VTBL_CALL(fac, 21, mk_mf_fn, &estm, (void **)g_ro_page) == E_POINTER, "CreateGdiMetafile(RO out)");
    CHECK(VTBL_CALL(fac, 21, mk_mf_fn, (void *)g_na_page, &fac_sent) == E_INVALIDARG && fac_sent == NULL, "CreateGdiMetafile(NA stream)");
    IUnknown *mf = NULL;
    CHECK(VTBL_CALL(fac, 21, mk_mf_fn, &estm, (void **)&mf) == S_OK && mf != NULL && estm.refs == 1,
          "CreateGdiMetafile happy (stream refs=%ld)", (long)estm.refs);
    if (mf) {
        CHECK(VTBL_CALL(mf, 5, mf_bounds_fn, (D2D_RECT_T *)g_ro_page) == E_POINTER, "GdiMetafile GetBounds(RO)");
        float mfx = 111.0f, mfy = 222.0f;
        CHECK(VTBL_CALL(mf, 6, mf_dpi_fn, &mfx, (float *)g_ro_page) == E_INVALIDARG && mfx == 111.0f,
              "GdiMetafile GetDpi(valid, RO) non-clobber");
        CHECK(VTBL_CALL(mf, 6, mf_dpi_fn, (float *)g_ro_page, &mfy) == E_INVALIDARG && mfy == 222.0f,
              "GdiMetafile GetDpi(RO, valid) non-clobber");
        D2D_RECT_T rc = { 0 };
        CHECK(VTBL_CALL(mf, 5, mf_bounds_fn, &rc) == S_OK && rc.right > 0.0f, "GdiMetafile GetBounds happy");
        CHECK(VTBL_CALL(mf, 6, mf_dpi_fn, &mfx, &mfy) == S_OK && mfx > 0.0f && mfy > 0.0f, "GdiMetafile GetDpi happy");
        VTBL_CALL0(mf, 2, release_fn);
    }

    VTBL_CALL0(fac, 2, release_fn);
    FreeLibrary(hm);
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (!g_ro_page || !g_na_page) { fprintf(stderr, "VirtualAlloc failed\n"); return 1; }
    memset(g_ro_page, 0xA5, 4096);
    DWORD oldp = 0;
    VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_dshow_source();
    test_qedit();
    test_xaudio2();
    test_d2d1();

    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H88_P3_COM31_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H88_P3_COM31_1440 OK (%d checks)\n", g_checks);
    return 0;
}
