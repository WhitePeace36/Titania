/*
 * Focused dual-arch regression test for Bug Hunt 87 P3 COM23 (H84-AV-12 Part 23 + H87-PRF-06):
 * Fault-safe COM/export out-pointer & caller-buffer handling, multi-out non-clobber,
 * zero refcount/allocation/socket leaks on fault, SysvScopedLock sweep, and x64 XMM6-15
 * preservation across src/dmusic.cpp, src/dplay.cpp, and src/mf_ext.cpp.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

static void check_qi_fault_safe(const char *tag, IUnknown *u, const IID *iid)
{
    ULONG base = peek_refcount(u);
    void *rw = (void *)(uintptr_t)0xDEADBEEFu;
    HRESULT hr;

    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, NULL);
    XMM_GUARD_END(tag);
    CHECK(hr == E_POINTER, "%s QI(NULL) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(NULL) ref leak", tag);

    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, (void **)g_ro_page);
    XMM_GUARD_END(tag);
    CHECK(hr == E_POINTER, "%s QI(RO) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(RO) ref leak", tag);

    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, (void **)g_na_page);
    XMM_GUARD_END(tag);
    CHECK(hr == E_POINTER, "%s QI(NA) hr=0x%08lx", tag, (unsigned long)hr);
    CHECK(peek_refcount(u) == base, "%s QI(NA) ref leak", tag);

    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, (const IID *)g_na_page, &rw);
    XMM_GUARD_END(tag);
    CHECK(FAILED(hr) && rw == NULL, "%s QI(bad iid) hr=0x%08lx rw=%p", tag, (unsigned long)hr, rw);
    CHECK(peek_refcount(u) == base, "%s QI(bad iid) ref leak", tag);

    static const GUID kNoSuchIid = { 0x12345678, 0x9abc, 0xdef0, { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };
    rw = (void *)(uintptr_t)0xCAFEBABEu;
    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, &kNoSuchIid, &rw);
    XMM_GUARD_END(tag);
    CHECK(hr == E_NOINTERFACE && rw == NULL, "%s QI(noiface) hr=0x%08lx rw=%p", tag, (unsigned long)hr, rw);
    CHECK(peek_refcount(u) == base, "%s QI(noiface) ref leak", tag);

    rw = (void *)(uintptr_t)0xCAFEBABEu;
    XMM_GUARD_BEGIN();
    hr = u->lpVtbl->QueryInterface(u, iid, &rw);
    XMM_GUARD_END(tag);
    CHECK(hr == S_OK && rw != NULL, "%s QI(valid) hr=0x%08lx rw=%p", tag, (unsigned long)hr, rw);
    if (SUCCEEDED(hr) && rw) {
        CHECK(peek_refcount(u) == base + 1, "%s QI(valid) ref=%lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)(base + 1));
        ((IUnknown *)rw)->lpVtbl->Release((IUnknown *)rw);
    }
    CHECK(peek_refcount(u) == base, "%s QI post-release ref=%lu != %lu", tag, (unsigned long)peek_refcount(u), (unsigned long)base);
}

/* ================================================================== 1. dmusic */

static const GUID kCLSID_DirectMusic           = { 0x636b9f10, 0x0c7d, 0x11d1, { 0x95,0xb2,0x00,0x20,0xaf,0xdc,0x74,0x21 } };
static const GUID kCLSID_DirectMusicCollection = { 0x480ff4b0, 0x28b2, 0x11d1, { 0xbe,0xf7,0x00,0xc0,0x4f,0xbf,0x8f,0xef } };
static const GUID kCLSID_DirectMusicSynth      = { 0x58c2b4d0, 0x46e7, 0x11d1, { 0x89,0xac,0x00,0xa0,0xc9,0x05,0x41,0x29 } };
static const GUID kCLSID_DirectMusicSynthSink  = { 0xaec17ce3, 0xa514, 0x11d1, { 0xaf,0xa6,0x00,0xaa,0x00,0x24,0xd8,0xb6 } };
static const GUID kCLSID_DirectMusicLoader     = { 0xd2ac2892, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID kCLSID_DirectMusicContainer  = { 0x9301e380, 0x1f22, 0x11d3, { 0x82,0x26,0xd2,0xfa,0x76,0x25,0x5d,0x47 } };

static const GUID kIID_IDirectMusic8           = { 0x2d3629f7, 0x813d, 0x4939, { 0x85,0x08,0xf0,0x5c,0x6b,0x75,0xfd,0x97 } };
static const GUID kIID_IDirectMusicCollection  = { 0xd2ac287c, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID kIID_IDirectMusicSynth8      = { 0x53cab625, 0x2711, 0x4c9f, { 0x9d,0xe7,0x1b,0x7f,0x92,0x5f,0x6f,0xc8 } };
static const GUID kIID_IDirectMusicSynthSink   = { 0x09823663, 0x5c85, 0x11d2, { 0xaf,0xa6,0x00,0xaa,0x00,0x24,0xd8,0xb6 } };
static const GUID kIID_IDirectMusicLoader8     = { 0x19e7c08c, 0x0a44, 0x4e6a, { 0xa1,0x16,0x59,0x5a,0x7c,0xd5,0xde,0x8c } };
static const GUID kIID_IDirectMusicContainer   = { 0x9301e386, 0x1f22, 0x11d3, { 0x82,0x26,0xd2,0xfa,0x76,0x25,0x5d,0x47 } };
static const GUID kIID_IDirectMusicPortDownload= { 0xd2ac287a, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };

typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    GUID  guidBufferFormat;
    DWORD cbBuffer;
} DMUS_BUFFERDESC_T;

typedef struct {
    DWORD dwSize;
    DWORD dwValidParams;
    DWORD dwVoices;
    DWORD dwChannelGroups;
    DWORD dwAudioChannels;
    DWORD dwSampleRate;
    DWORD dwEffectFlags;
    BOOL  fShare;
    DWORD dwFeatures;
} DMUS_PORTPARAMS8_T;

typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    GUID  guidPort;
    DWORD dwClass;
    DWORD dwType;
    DWORD dwMemorySize;
    DWORD dwMaxChannelGroups;
    DWORD dwMaxVoices;
    DWORD dwMaxAudioChannels;
    DWORD dwEffectFlags;
    WCHAR wszDescription[128];
} DMUS_PORTCAPS_T;

typedef struct {
    DWORD dwSize;
    DWORD ctType;
    GUID  guidClock;
    WCHAR wszDescription[128];
} DMUS_CLOCKINFO8_T;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const IID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *EnumPort)(void *, DWORD, DMUS_PORTCAPS_T *);
    HRESULT (WINAPI *CreateMusicBuffer)(void *, DMUS_BUFFERDESC_T *, void **, void *);
    HRESULT (WINAPI *CreatePort)(void *, const GUID *, DMUS_PORTPARAMS8_T *, void **, void *);
    HRESULT (WINAPI *EnumMasterClock)(void *, DWORD, DMUS_CLOCKINFO8_T *);
    HRESULT (WINAPI *GetMasterClock)(void *, GUID *, void **);
    HRESULT (WINAPI *SetMasterClock)(void *, const GUID *);
    HRESULT (WINAPI *Activate)(void *, BOOL);
    HRESULT (WINAPI *GetDefaultPort)(void *, GUID *);
} IDM8Vtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const IID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Flush)(void *);
    HRESULT (WINAPI *TotalTime)(void *, int64_t *);
    HRESULT (WINAPI *PackStructured)(void *, int64_t, DWORD, DWORD);
    HRESULT (WINAPI *PackUnstructured)(void *, int64_t, DWORD, DWORD, BYTE *);
    HRESULT (WINAPI *ResetReadPtr)(void *);
    HRESULT (WINAPI *GetNextEvent)(void *, int64_t *, DWORD *, DWORD *, BYTE **);
    HRESULT (WINAPI *GetRawBufferPtr)(void *, BYTE **);
    HRESULT (WINAPI *GetStartTime)(void *, int64_t *);
    HRESULT (WINAPI *GetUsedBytes)(void *, DWORD *);
    HRESULT (WINAPI *GetMaxBytes)(void *, DWORD *);
    HRESULT (WINAPI *GetBufferFormat)(void *, GUID *);
} IDMBufVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const IID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetInstrument)(void *, DWORD, void **);
    HRESULT (WINAPI *EnumInstrument)(void *, DWORD, DWORD *, WCHAR *, DWORD);
} IDMCollVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const IID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetBuffer)(void *, DWORD, void **);
    HRESULT (WINAPI *AllocateBuffer)(void *, DWORD, void **);
    HRESULT (WINAPI *GetDLId)(void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetAppend)(void *, DWORD *);
    HRESULT (WINAPI *Download)(void *, void *);
    HRESULT (WINAPI *Unload)(void *, void *);
} IDMPortDlVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const IID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetBuffer)(void *, void **, DWORD *);
} IDMDlVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const IID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Init)(void *, void *);
    HRESULT (WINAPI *SetMasterClock)(void *, void *);
    HRESULT (WINAPI *GetLatencyClock)(void *, void **);
    HRESULT (WINAPI *Activate)(void *, BOOL);
    HRESULT (WINAPI *SampleToRefTime)(void *, int64_t, int64_t *);
    HRESULT (WINAPI *RefTimeToSample)(void *, int64_t, int64_t *);
} IDMSynthSinkVtbl;

static void test_dmusic(void)
{
    void *dm_raw = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DirectMusic, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusic8, &dm_raw);
    CHECK(hr == S_OK && dm_raw != NULL, "CoCreate DirectMusic hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !dm_raw) return;

    check_qi_fault_safe("DirectMusic8", (IUnknown *)dm_raw, &kIID_IDirectMusic8);
    IDM8Vtbl *dm = *(IDM8Vtbl **)dm_raw;

    /* Bad out-ptrs on EnumPort / EnumMasterClock / GetDefaultPort / GetMasterClock */
    XMM_GUARD_BEGIN();
    hr = dm->EnumPort(dm_raw, 0, (DMUS_PORTCAPS_T *)g_ro_page);
    XMM_GUARD_END("dm.EnumPort(RO)");
    CHECK(FAILED(hr), "dm.EnumPort(RO) hr=0x%08lx", (unsigned long)hr);

    XMM_GUARD_BEGIN();
    hr = dm->EnumPort(dm_raw, 0, (DMUS_PORTCAPS_T *)g_na_page);
    XMM_GUARD_END("dm.EnumPort(NA)");
    CHECK(FAILED(hr), "dm.EnumPort(NA) hr=0x%08lx", (unsigned long)hr);

    XMM_GUARD_BEGIN();
    hr = dm->GetDefaultPort(dm_raw, (GUID *)g_ro_page);
    XMM_GUARD_END("dm.GetDefaultPort(RO)");
    CHECK(FAILED(hr), "dm.GetDefaultPort(RO) hr=0x%08lx", (unsigned long)hr);

    GUID def_port = {0};
    XMM_GUARD_BEGIN();
    hr = dm->GetDefaultPort(dm_raw, &def_port);
    XMM_GUARD_END("dm.GetDefaultPort(ok)");
    CHECK(hr == S_OK, "dm.GetDefaultPort(ok) hr=0x%08lx", (unsigned long)hr);

    /* GetMasterClock: bad second out-ptr must not leak or crash */
    GUID clk_guid = { 0xdeadbeef, 0, 0, {0} };
    XMM_GUARD_BEGIN();
    hr = dm->GetMasterClock(dm_raw, &clk_guid, (void **)g_ro_page);
    XMM_GUARD_END("dm.GetMasterClock(bad ppClock)");
    CHECK(FAILED(hr), "dm.GetMasterClock(bad ppClock) hr=0x%08lx", (unsigned long)hr);

    void *clk_raw = NULL;
    XMM_GUARD_BEGIN();
    hr = dm->GetMasterClock(dm_raw, &clk_guid, &clk_raw);
    XMM_GUARD_END("dm.GetMasterClock(ok)");
    CHECK(hr == S_OK && clk_raw != NULL, "dm.GetMasterClock(ok) hr=0x%08lx", (unsigned long)hr);
    if (clk_raw) {
        check_qi_fault_safe("DmMasterClock", (IUnknown *)clk_raw, &IID_IUnknown);
        ((IUnknown *)clk_raw)->lpVtbl->Release((IUnknown *)clk_raw);
    }

    /* CreateMusicBuffer: bad out-ptr must not leak; valid happy path + GetNextEvent multi-out check */
    DMUS_BUFFERDESC_T bd;
    memset(&bd, 0, sizeof(bd));
    bd.dwSize = sizeof(bd);
    bd.cbBuffer = 256;
    XMM_GUARD_BEGIN();
    hr = dm->CreateMusicBuffer(dm_raw, &bd, (void **)g_ro_page, NULL);
    XMM_GUARD_END("dm.CreateMusicBuffer(RO)");
    CHECK(FAILED(hr), "dm.CreateMusicBuffer(RO) hr=0x%08lx", (unsigned long)hr);

    void *buf_raw = NULL;
    XMM_GUARD_BEGIN();
    hr = dm->CreateMusicBuffer(dm_raw, &bd, &buf_raw, NULL);
    XMM_GUARD_END("dm.CreateMusicBuffer(ok)");
    CHECK(hr == S_OK && buf_raw != NULL, "dm.CreateMusicBuffer(ok) hr=0x%08lx", (unsigned long)hr);
    if (buf_raw) {
        IDMBufVtbl *buf = *(IDMBufVtbl **)buf_raw;
        hr = buf->PackStructured(buf_raw, 1000, 0, 0x00403C90);
        CHECK(hr == S_OK, "buf.PackStructured hr=0x%08lx", (unsigned long)hr);
        buf->ResetReadPtr(buf_raw);

        int64_t rt = 0x1122334455667788LL;
        DWORD cg = 0x55555555u, len = 0x66666666u;
        BYTE *pdata = NULL;
        /* Bad 4th out-ptr: must fail cleanly */
        XMM_GUARD_BEGIN();
        hr = buf->GetNextEvent(buf_raw, &rt, &cg, &len, (BYTE **)g_ro_page);
        XMM_GUARD_END("buf.GetNextEvent(bad ppData)");
        CHECK(FAILED(hr), "buf.GetNextEvent(bad ppData) hr=0x%08lx", (unsigned long)hr);

        /* Valid GetNextEvent */
        buf->ResetReadPtr(buf_raw);
        XMM_GUARD_BEGIN();
        hr = buf->GetNextEvent(buf_raw, &rt, &cg, &len, &pdata);
        XMM_GUARD_END("buf.GetNextEvent(ok)");
        CHECK(hr == S_OK && rt == 1000 && len == 3 && pdata != NULL,
              "buf.GetNextEvent(ok) hr=0x%08lx rt=%lld len=%lu", (unsigned long)hr, (long long)rt, (unsigned long)len);
        buf->Release(buf_raw);
    }

    /* CreatePort + IDirectMusicPortDownload + AllocateBuffer + GetBuffer + UnloadInstrument */
    typedef HRESULT (WINAPI *pfn_SetDS_t)(void *, void *, HWND);
    pfn_SetDS_t pSetDS = ((pfn_SetDS_t *)(*(void **)dm_raw))[11];
    hr = pSetDS(dm_raw, NULL, NULL);
    CHECK(SUCCEEDED(hr), "dm.SetDirectSound(NULL,NULL) hr=0x%08lx", (unsigned long)hr);
    DMUS_PORTPARAMS8_T pp;
    memset(&pp, 0, sizeof(pp));
    pp.dwSize = sizeof(pp);
    XMM_GUARD_BEGIN();
    hr = dm->CreatePort(dm_raw, &def_port, &pp, (void **)g_ro_page, NULL);
    XMM_GUARD_END("dm.CreatePort(RO)");
    CHECK(FAILED(hr), "dm.CreatePort(RO) hr=0x%08lx", (unsigned long)hr);

    void *port_raw = NULL;
    XMM_GUARD_BEGIN();
    hr = dm->CreatePort(dm_raw, &def_port, &pp, &port_raw, NULL);
    XMM_GUARD_END("dm.CreatePort(ok)");
    CHECK(SUCCEEDED(hr) && port_raw != NULL, "dm.CreatePort(ok) hr=0x%08lx", (unsigned long)hr);
    if (port_raw) {
        void *pdl_raw = NULL;
        hr = ((IUnknown *)port_raw)->lpVtbl->QueryInterface((IUnknown *)port_raw, &kIID_IDirectMusicPortDownload, &pdl_raw);
        CHECK(hr == S_OK && pdl_raw != NULL, "port QI(PortDownload) hr=0x%08lx", (unsigned long)hr);
        if (pdl_raw) {
            IDMPortDlVtbl *pdl = *(IDMPortDlVtbl **)pdl_raw;
            XMM_GUARD_BEGIN();
            hr = pdl->AllocateBuffer(pdl_raw, 64, (void **)g_ro_page);
            XMM_GUARD_END("pdl.AllocateBuffer(RO)");
            CHECK(FAILED(hr), "pdl.AllocateBuffer(RO) hr=0x%08lx", (unsigned long)hr);

            XMM_GUARD_BEGIN();
            hr = pdl->GetDLId(pdl_raw, (DWORD *)g_ro_page, 1);
            XMM_GUARD_END("pdl.GetDLId(RO)");
            CHECK(FAILED(hr), "pdl.GetDLId(RO) hr=0x%08lx", (unsigned long)hr);

            void *dl_raw = NULL;
            hr = pdl->AllocateBuffer(pdl_raw, 64, &dl_raw);
            CHECK(hr == S_OK && dl_raw != NULL, "pdl.AllocateBuffer(ok) hr=0x%08lx", (unsigned long)hr);
            if (dl_raw) {
                IDMDlVtbl *dl = *(IDMDlVtbl **)dl_raw;
                void *mem = (void *)(uintptr_t)0xCAFEu;
                DWORD sz = 0x1234u;
                XMM_GUARD_BEGIN();
                hr = dl->GetBuffer(dl_raw, &mem, (DWORD *)g_ro_page);
                XMM_GUARD_END("dl.GetBuffer(bad pdwSize)");
                CHECK(FAILED(hr), "dl.GetBuffer(bad pdwSize) hr=0x%08lx", (unsigned long)hr);

                XMM_GUARD_BEGIN();
                hr = dl->GetBuffer(dl_raw, &mem, &sz);
                XMM_GUARD_END("dl.GetBuffer(ok)");
                CHECK(hr == S_OK && mem != NULL && sz == 64, "dl.GetBuffer(ok) hr=0x%08lx sz=%lu", (unsigned long)hr, (unsigned long)sz);
                dl->Release(dl_raw);
            }
            pdl->Release(pdl_raw);
        }
        ((IUnknown *)port_raw)->lpVtbl->Release((IUnknown *)port_raw);
    }

    /* Collection EnumInstrument multi-out non-clobber check */
    void *coll_raw = NULL;
    hr = CoCreateInstance(&kCLSID_DirectMusicCollection, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicCollection, &coll_raw);
    CHECK(hr == S_OK && coll_raw != NULL, "CoCreate DirectMusicCollection hr=0x%08lx", (unsigned long)hr);
    if (coll_raw) {
        check_qi_fault_safe("DirectMusicCollection", (IUnknown *)coll_raw, &kIID_IDirectMusicCollection);
        IDMCollVtbl *coll = *(IDMCollVtbl **)coll_raw;
        DWORD sentinel = 0xA5A55A5Au;
        XMM_GUARD_BEGIN();
        hr = coll->EnumInstrument(coll_raw, 0, &sentinel, (WCHAR *)g_ro_page, 16);
        XMM_GUARD_END("coll.EnumInstrument(bad pwszName)");
        CHECK(FAILED(hr) && sentinel == 0xA5A55A5Au,
              "coll.EnumInstrument(bad pwszName) hr=0x%08lx sentinel=0x%08lx", (unsigned long)hr, (unsigned long)sentinel);
        coll->Release(coll_raw);
    }

    /* SynthSink: GetLatencyClock / SampleToRefTime / RefTimeToSample */
    void *sink_raw = NULL;
    hr = CoCreateInstance(&kCLSID_DirectMusicSynthSink, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicSynthSink, &sink_raw);
    CHECK(hr == S_OK && sink_raw != NULL, "CoCreate DirectMusicSynthSink hr=0x%08lx", (unsigned long)hr);
    if (sink_raw) {
        check_qi_fault_safe("DirectMusicSynthSink", (IUnknown *)sink_raw, &kIID_IDirectMusicSynthSink);
        IDMSynthSinkVtbl *sink = *(IDMSynthSinkVtbl **)sink_raw;
        XMM_GUARD_BEGIN();
        hr = sink->SampleToRefTime(sink_raw, 100, (int64_t *)g_ro_page);
        XMM_GUARD_END("sink.SampleToRefTime(RO)");
        CHECK(FAILED(hr), "sink.SampleToRefTime(RO) hr=0x%08lx", (unsigned long)hr);
        XMM_GUARD_BEGIN();
        hr = sink->RefTimeToSample(sink_raw, 100, (int64_t *)g_na_page);
        XMM_GUARD_END("sink.RefTimeToSample(NA)");
        CHECK(FAILED(hr), "sink.RefTimeToSample(NA) hr=0x%08lx", (unsigned long)hr);
        sink->Release(sink_raw);
    }

    /* Loader & Container QI checks */
    void *ldr_raw = NULL;
    hr = CoCreateInstance(&kCLSID_DirectMusicLoader, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicLoader8, &ldr_raw);
    CHECK(hr == S_OK && ldr_raw != NULL, "CoCreate DirectMusicLoader hr=0x%08lx", (unsigned long)hr);
    if (ldr_raw) {
        check_qi_fault_safe("DirectMusicLoader", (IUnknown *)ldr_raw, &kIID_IDirectMusicLoader8);
        ((IUnknown *)ldr_raw)->lpVtbl->Release((IUnknown *)ldr_raw);
    }

    dm->Release(dm_raw);
}

/* ================================================================== 2. dplay */

static const GUID kCLSID_DP8Address = { 0x934a9523, 0xa3ca, 0x4bc5, { 0xad,0xa0,0xd6,0xd9,0x5d,0x97,0x94,0x21 } };
static const GUID kCLSID_DP8Peer    = { 0x286f484d, 0x375e, 0x4458, { 0xa2,0x72,0xb1,0x38,0xe2,0xf8,0x0a,0x6a } };
static const GUID kCLSID_DPNATUpnp  = { 0xb9c2e9c4, 0x68c1, 0x4d42, { 0xa7,0xa1,0xe7,0x6a,0x26,0x98,0x2a,0xd6 } };
static const GUID kCLSID_DPVClient  = { 0xb9f3eb85, 0xb781, 0x4ac1, { 0x8d,0x90,0x93,0xa0,0x5e,0xe3,0x7d,0x7d } };
static const GUID kIID_DP8Address   = { 0x83783300, 0x4063, 0x4c8a, { 0x9d,0xb3,0x82,0x83,0x0a,0x7f,0xeb,0x31 } };
static const GUID kIID_DP8AddressIP = { 0xe5a0e990, 0x2bad, 0x430b, { 0x87,0xda,0xa1,0x42,0xcf,0x75,0xde,0x58 } };
static const GUID kIID_DP8Peer      = { 0x5102dacf, 0x241b, 0x11d3, { 0xae,0xa7,0x00,0x60,0x97,0xb0,0x14,0x11 } };
static const GUID kIID_DPNATHelp    = { 0x154940b6, 0x2278, 0x4a2f, { 0x91,0x01,0x9b,0xa9,0xf4,0x31,0xf6,0x03 } };
static const GUID kIID_DPVClient    = { 0x1dfdc8ea, 0xbcf7, 0x41d6, { 0xb2,0x95,0xab,0x64,0xb3,0xb2,0x33,0x06 } };
static const GUID kIID_DirectPlay4  = { 0x0ab1c530, 0x4745, 0x11d1, { 0xa7,0xa1,0x00,0x00,0xf8,0x03,0xab,0xfc } };
static const GUID kIID_DPLobby3     = { 0x2db72490, 0x652c, 0x11d1, { 0xa7,0xa8,0x00,0x00,0xf8,0x03,0xab,0xfc } };
static const GUID kCLSID_DP8TCPIP   = { 0xebfe7ba0, 0x628d, 0x11d2, { 0xae,0x0f,0x00,0x60,0x97,0xb0,0x14,0x11 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const IID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *BuildFromURLW)(void *, WCHAR *);
    HRESULT (WINAPI *BuildFromURLA)(void *, CHAR *);
    HRESULT (WINAPI *Duplicate)(void *, void **);
    HRESULT (WINAPI *SetEqual)(void *, void *);
    HRESULT (WINAPI *IsEqual)(void *, void *);
    HRESULT (WINAPI *Clear)(void *);
    HRESULT (WINAPI *GetURLW)(void *, WCHAR *, DWORD *);
    HRESULT (WINAPI *GetURLA)(void *, CHAR *, DWORD *);
    HRESULT (WINAPI *GetSP)(void *, GUID *);
    HRESULT (WINAPI *GetUserData)(void *, void *, DWORD *);
    HRESULT (WINAPI *SetSP)(void *, const GUID *);
    HRESULT (WINAPI *SetUserData)(void *, const void *, DWORD);
    HRESULT (WINAPI *GetNumComponents)(void *, DWORD *);
    HRESULT (WINAPI *GetComponentByName)(void *, const WCHAR *, void *, DWORD *, DWORD *);
} IDP8AddrVtbl;

typedef HRESULT (WINAPI *pfn_DirectPlay8Create_t)(const GUID *, void **, IUnknown *);
typedef HRESULT (WINAPI *pfn_DirectPlayCreate_t)(const GUID *, void **, IUnknown *);
typedef HRESULT (WINAPI *pfn_DirectPlayLobbyCreateW_t)(const GUID *, void **, IUnknown *, void *, DWORD);
typedef HRESULT (WINAPI *pfn_DirectPlayNATHelpCreate_t)(const GUID *, void **);
typedef HRESULT (WINAPI *pfn_DirectPlayVoiceCreate_t)(const GUID *, void **, IUnknown *);

static void test_dplay(void)
{
    HMODULE h_dpnet = LoadLibraryA("dpnet.dll");
    HMODULE h_dplayx = LoadLibraryA("dplayx.dll");
    HMODULE h_dpnh = LoadLibraryA("dpnhupnp.dll");
    HMODULE h_dpv = LoadLibraryA("dpvoice.dll");
    CHECK(h_dpnet != NULL && h_dplayx != NULL && h_dpnh != NULL && h_dpv != NULL,
          "Load dplay DLLs dpnet=%p dplayx=%p dpnh=%p dpv=%p",
          (void *)h_dpnet, (void *)h_dplayx, (void *)h_dpnh, (void *)h_dpv);
    if (!h_dpnet || !h_dplayx || !h_dpnh || !h_dpv) return;

    pfn_DirectPlay8Create_t pDP8Create = (pfn_DirectPlay8Create_t)GetProcAddress(h_dpnet, "DirectPlay8Create");
    pfn_DirectPlayCreate_t pDPCreate = (pfn_DirectPlayCreate_t)GetProcAddress(h_dplayx, "DirectPlayCreate");
    pfn_DirectPlayLobbyCreateW_t pDPLCreate = (pfn_DirectPlayLobbyCreateW_t)GetProcAddress(h_dplayx, "DirectPlayLobbyCreateW");
    pfn_DirectPlayNATHelpCreate_t pDPNHCreate = (pfn_DirectPlayNATHelpCreate_t)GetProcAddress(h_dpnh, "DirectPlayNATHelpCreate");
    pfn_DirectPlayVoiceCreate_t pDPVCreate = (pfn_DirectPlayVoiceCreate_t)GetProcAddress(h_dpv, "DirectPlayVoiceCreate");
    CHECK(pDP8Create && pDPCreate && pDPLCreate && pDPNHCreate && pDPVCreate, "GetProcAddress dplay exports");

    /* Export bad-pointer fault safety */
    HRESULT hr;
    void *obj = NULL;
    XMM_GUARD_BEGIN();
    hr = pDP8Create(&kIID_DP8Address, (void **)g_ro_page, NULL);
    XMM_GUARD_END("DirectPlay8Create(RO)");
    CHECK(FAILED(hr), "DirectPlay8Create(RO) hr=0x%08lx", (unsigned long)hr);

    XMM_GUARD_BEGIN();
    hr = pDP8Create((const GUID *)g_na_page, &obj, NULL);
    XMM_GUARD_END("DirectPlay8Create(bad iid)");
    CHECK(FAILED(hr) && obj == NULL, "DirectPlay8Create(bad iid) hr=0x%08lx", (unsigned long)hr);

    XMM_GUARD_BEGIN();
    hr = pDPCreate(&GUID_NULL, (void **)g_ro_page, NULL);
    XMM_GUARD_END("DirectPlayCreate(RO)");
    CHECK(FAILED(hr), "DirectPlayCreate(RO) hr=0x%08lx", (unsigned long)hr);

    XMM_GUARD_BEGIN();
    hr = pDPLCreate(NULL, (void **)g_na_page, NULL, NULL, 0);
    XMM_GUARD_END("DirectPlayLobbyCreateW(NA)");
    CHECK(FAILED(hr), "DirectPlayLobbyCreateW(NA) hr=0x%08lx", (unsigned long)hr);

    XMM_GUARD_BEGIN();
    hr = pDPNHCreate(&kIID_DPNATHelp, (void **)g_ro_page);
    XMM_GUARD_END("DirectPlayNATHelpCreate(RO)");
    CHECK(FAILED(hr), "DirectPlayNATHelpCreate(RO) hr=0x%08lx", (unsigned long)hr);

    XMM_GUARD_BEGIN();
    hr = pDPVCreate(&kIID_DPVClient, (void **)g_ro_page, NULL);
    XMM_GUARD_END("DirectPlayVoiceCreate(RO)");
    CHECK(FAILED(hr), "DirectPlayVoiceCreate(RO) hr=0x%08lx", (unsigned long)hr);

    /* IDirectPlay8Address: QI, SetSP, GetSP, Duplicate (SysvScopedLock!), GetNumComponents */
    void *addr_raw = NULL;
    hr = CoCreateInstance(&kCLSID_DP8Address, NULL, CLSCTX_INPROC_SERVER, &kIID_DP8Address, &addr_raw);
    CHECK(hr == S_OK && addr_raw != NULL, "CoCreate DP8Address hr=0x%08lx", (unsigned long)hr);
    if (addr_raw) {
        check_qi_fault_safe("DP8Address", (IUnknown *)addr_raw, &kIID_DP8Address);
        check_qi_fault_safe("DP8Address->IP", (IUnknown *)addr_raw, &kIID_DP8AddressIP);
        IDP8AddrVtbl *a = *(IDP8AddrVtbl **)addr_raw;

        XMM_GUARD_BEGIN();
        hr = a->SetSP(addr_raw, (const GUID *)g_na_page);
        XMM_GUARD_END("dp8addr.SetSP(NA)");
        CHECK(FAILED(hr), "dp8addr.SetSP(NA) hr=0x%08lx", (unsigned long)hr);

        XMM_GUARD_BEGIN();
        hr = a->SetSP(addr_raw, &kCLSID_DP8TCPIP);
        XMM_GUARD_END("dp8addr.SetSP(ok)");
        CHECK(hr == S_OK, "dp8addr.SetSP(ok) hr=0x%08lx", (unsigned long)hr);

        XMM_GUARD_BEGIN();
        hr = a->GetSP(addr_raw, (GUID *)g_ro_page);
        XMM_GUARD_END("dp8addr.GetSP(RO)");
        CHECK(FAILED(hr), "dp8addr.GetSP(RO) hr=0x%08lx", (unsigned long)hr);

        GUID sp = {0};
        XMM_GUARD_BEGIN();
        hr = a->GetSP(addr_raw, &sp);
        XMM_GUARD_END("dp8addr.GetSP(ok)");
        CHECK(hr == S_OK && memcmp(&sp, &kCLSID_DP8TCPIP, sizeof(sp)) == 0, "dp8addr.GetSP(ok) hr=0x%08lx", (unsigned long)hr);

        XMM_GUARD_BEGIN();
        hr = a->Duplicate(addr_raw, (void **)g_ro_page);
        XMM_GUARD_END("dp8addr.Duplicate(RO)");
        CHECK(FAILED(hr), "dp8addr.Duplicate(RO) hr=0x%08lx", (unsigned long)hr);

        void *dup_raw = NULL;
        XMM_GUARD_BEGIN();
        hr = a->Duplicate(addr_raw, &dup_raw);
        XMM_GUARD_END("dp8addr.Duplicate(ok)");
        CHECK(hr == S_OK && dup_raw != NULL, "dp8addr.Duplicate(ok) hr=0x%08lx", (unsigned long)hr);
        if (dup_raw) {
            DWORD ncomp = 0;
            XMM_GUARD_BEGIN();
            hr = (*(IDP8AddrVtbl **)dup_raw)->GetNumComponents(dup_raw, (DWORD *)g_ro_page);
            XMM_GUARD_END("dp8addr.GetNumComponents(RO)");
            CHECK(FAILED(hr), "dp8addr.GetNumComponents(RO) hr=0x%08lx", (unsigned long)hr);

            hr = (*(IDP8AddrVtbl **)dup_raw)->GetNumComponents(dup_raw, &ncomp);
            CHECK(hr == S_OK && ncomp >= 1, "dp8addr.GetNumComponents(ok) hr=0x%08lx n=%lu", (unsigned long)hr, (unsigned long)ncomp);
            ((IUnknown *)dup_raw)->lpVtbl->Release((IUnknown *)dup_raw);
        }
        a->Release(addr_raw);
    }

    /* DP8Peer, DirectPlay4, DirectPlayLobby3, NATHelp, DPVoice QI fault-safety */
    void *peer_raw = NULL;
    hr = CoCreateInstance(&kCLSID_DP8Peer, NULL, CLSCTX_INPROC_SERVER, &kIID_DP8Peer, &peer_raw);
    CHECK(hr == S_OK && peer_raw != NULL, "CoCreate DP8Peer hr=0x%08lx", (unsigned long)hr);
    if (peer_raw) {
        check_qi_fault_safe("DP8Peer", (IUnknown *)peer_raw, &kIID_DP8Peer);
        ((IUnknown *)peer_raw)->lpVtbl->Release((IUnknown *)peer_raw);
    }

    void *dp4_raw = NULL;
    hr = pDPCreate(&GUID_NULL, &dp4_raw, NULL);
    CHECK(hr == S_OK && dp4_raw != NULL, "DirectPlayCreate(ok) hr=0x%08lx", (unsigned long)hr);
    if (dp4_raw) {
        check_qi_fault_safe("DirectPlay4", (IUnknown *)dp4_raw, &kIID_DirectPlay4);
        ((IUnknown *)dp4_raw)->lpVtbl->Release((IUnknown *)dp4_raw);
    }

    void *dpl_raw = NULL;
    hr = pDPLCreate(NULL, &dpl_raw, NULL, NULL, 0);
    CHECK(hr == S_OK && dpl_raw != NULL, "DirectPlayLobbyCreateW(ok) hr=0x%08lx", (unsigned long)hr);
    if (dpl_raw) {
        check_qi_fault_safe("DirectPlayLobby", (IUnknown *)dpl_raw, &kIID_DPLobby3);
        ((IUnknown *)dpl_raw)->lpVtbl->Release((IUnknown *)dpl_raw);
    }

    void *nh_raw = NULL;
    hr = pDPNHCreate(&kIID_DPNATHelp, &nh_raw);
    CHECK(hr == S_OK && nh_raw != NULL, "DirectPlayNATHelpCreate(ok) hr=0x%08lx", (unsigned long)hr);
    if (nh_raw) {
        check_qi_fault_safe("DirectPlayNATHelp", (IUnknown *)nh_raw, &kIID_DPNATHelp);
        ((IUnknown *)nh_raw)->lpVtbl->Release((IUnknown *)nh_raw);
    }

    void *dpv_raw = NULL;
    hr = pDPVCreate(&kIID_DPVClient, &dpv_raw, NULL);
    CHECK(hr == S_OK && dpv_raw != NULL, "DirectPlayVoiceCreate(ok) hr=0x%08lx", (unsigned long)hr);
    if (dpv_raw) {
        check_qi_fault_safe("DirectPlayVoiceClient", (IUnknown *)dpv_raw, &kIID_DPVClient);
        ((IUnknown *)dpv_raw)->lpVtbl->Release((IUnknown *)dpv_raw);
    }
}

/* ================================================================== 3. mf_ext */

static const GUID kIID_IMFSystemId = { 0xfff4af3a, 0x1fc1, 0x4ef9, { 0xa2,0x9b,0xd2,0x6c,0x49,0xe2,0xf3,0x1a } };
static const GUID kIID_IMFNetCredentialCache = { 0x5b87ef6c, 0x7ed8, 0x434f, { 0xba,0x0e,0x18,0x4f,0xac,0x16,0x28,0xd1 } };
static const GUID kIID_IMFNetProxyLocator = { 0xe9cd0383, 0xa268, 0x4bb4, { 0x82,0xde,0x65,0x8d,0x53,0x57,0x4d,0x41 } };
static const GUID kIID_IMFPMPServer = { 0x994e23af, 0x1cc2, 0x493c, { 0xb9,0xfa,0x46,0xf1,0xcb,0x04,0x0f,0xa4 } };
static const GUID kIID_IMFPMPHost   = { 0xf70ca1a9, 0xfdc7, 0x4782, { 0xb9,0x94,0xad,0xff,0xb1,0xc9,0x86,0x06 } };
static const GUID kIID_IMF2DBuffer  = { 0x7dc9d5f9, 0x9ed9, 0x44ec, { 0x9b,0xbf,0x06,0x00,0xbb,0x58,0x9f,0xbb } };
static const GUID kIID_IMF2DBuffer2 = { 0x33ae5ea6, 0x4316, 0x436f, { 0x8d,0xdd,0xd7,0x3d,0x22,0xf8,0x29,0xec } };
static const GUID kIID_IMFByteStream= { 0xad4c1b00, 0x4bf7, 0x422f, { 0x91,0x75,0x75,0x66,0x93,0xd9,0x13,0x0d } };
static const GUID kIID_IMFMediaBuffer={ 0x045fa593, 0x8799, 0x42b8, { 0xbc,0x8d,0x89,0x68,0xc6,0x45,0x35,0x07 } };
static const GUID kIID_IMFSchemeHandler={0x6d4c7b74, 0x52a0, 0x4bb7, { 0xb0,0xdb,0x55,0xf2,0x9f,0x47,0xa6,0x68 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const IID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetData)(void *, UINT32 *, BYTE **);
    HRESULT (WINAPI *GetSize)(void *, UINT32 *);
    HRESULT (WINAPI *Setup)(void *, UINT32, UINT32, const BYTE *, UINT32 *, BYTE **);
} IMFSystemIdVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const IID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCredential)(void *, const WCHAR *, const WCHAR *, DWORD, void **, DWORD *);
    HRESULT (WINAPI *SetGood)(void *, void *, BOOL);
    HRESULT (WINAPI *SetUserOptions)(void *, void *, DWORD);
} IMFCredCacheVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const IID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *FindFirstProxy)(void *, const WCHAR *, const WCHAR *, BOOL);
    HRESULT (WINAPI *FindNextProxy)(void *);
    HRESULT (WINAPI *RegisterProxyResult)(void *, HRESULT);
    HRESULT (WINAPI *GetCurrentProxy)(void *, WCHAR *, DWORD *);
    HRESULT (WINAPI *Clone)(void *, void **);
} IMFProxyLocVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const IID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Lock2D)(void *, BYTE **, LONG *);
    HRESULT (WINAPI *Unlock2D)(void *);
    HRESULT (WINAPI *GetScanline0AndPitch)(void *, BYTE **, LONG *);
    HRESULT (WINAPI *IsContiguousFormat)(void *, BOOL *);
    HRESULT (WINAPI *GetContiguousLength)(void *, DWORD *);
} IMF2DBufVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const IID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCapabilities)(void *, DWORD *);
    HRESULT (WINAPI *GetLength)(void *, uint64_t *);
    HRESULT (WINAPI *SetLength)(void *, uint64_t);
    HRESULT (WINAPI *GetCurrentPosition)(void *, uint64_t *);
    HRESULT (WINAPI *SetCurrentPosition)(void *, uint64_t);
    HRESULT (WINAPI *IsEndOfStream)(void *, BOOL *);
    HRESULT (WINAPI *Read)(void *, BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginRead)(void *, BYTE *, ULONG, void *, IUnknown *);
    HRESULT (WINAPI *EndRead)(void *, void *, ULONG *);
    HRESULT (WINAPI *Write)(void *, const BYTE *, ULONG, ULONG *);
    HRESULT (WINAPI *BeginWrite)(void *, const BYTE *, ULONG, void *, IUnknown *);
    HRESULT (WINAPI *EndWrite)(void *, void *, ULONG *);
    HRESULT (WINAPI *Seek)(void *, int, int64_t, DWORD, uint64_t *);
    HRESULT (WINAPI *Flush)(void *);
    HRESULT (WINAPI *Close)(void *);
} IMFByteStreamVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const IID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *BeginCreateObject)(void *, const WCHAR *, DWORD, IUnknown *, IUnknown **, void *, IUnknown *);
    HRESULT (WINAPI *EndCreateObject)(void *, void *, DWORD *, IUnknown **);
} IMFSchemeVtbl;

static void test_mf_ext(void)
{
    HMODULE h_mfp = LoadLibraryA("mfplat.dll");
    HMODULE h_mf  = LoadLibraryA("mf.dll");
    CHECK(h_mfp != NULL && h_mf != NULL, "Load mfplat=%p mf=%p", (void *)h_mfp, (void *)h_mf);
    if (!h_mfp || !h_mf) return;

    typedef HRESULT (WINAPI *pfn_MFStartup_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *pfn_MFShutdown_t)(void);
    typedef HRESULT (WINAPI *pfn_MFCreateGuid_t)(GUID *);
    typedef HRESULT (WINAPI *pfn_MFGetPrivateWorkqueues_t)(DWORD *);
    typedef HRESULT (WINAPI *pfn_MFCreateMemoryStream_t)(const BYTE *, DWORD, DWORD, void **);
    typedef HRESULT (WINAPI *pfn_MFCreateSystemUnderlyingClock_t)(void **);
    typedef HRESULT (WINAPI *pfn_MFGetLocalId_t)(const BYTE *, DWORD, WCHAR **);
    typedef HRESULT (WINAPI *pfn_MFGetSystemId_t)(void **);
    typedef HRESULT (WINAPI *pfn_MFCreateCredentialCache_t)(void **);
    typedef HRESULT (WINAPI *pfn_MFCreateProxyLocator_t)(const WCHAR *, void *, void **);
    typedef HRESULT (WINAPI *pfn_MFCreatePMPHost_t)(DWORD, void **, void **);
    typedef HRESULT (WINAPI *pfn_MFCreateSoundEventSchemePlugin_t)(const GUID *, void **);
    typedef HRESULT (WINAPI *pfn_MFCreateMemoryBufferFromRawBuffer_t)(void *, DWORD, DWORD, DWORD, void *, void **);
    typedef HRESULT (WINAPI *pfn_MFCreate2DOn1D_t)(void *, DWORD, DWORD, DWORD, DWORD, BOOL, void **);
    typedef HRESULT (WINAPI *pfn_MFCreateFileFromHandle_t)(DWORD, DWORD, DWORD, HANDLE, void *, void **);
    typedef HRESULT (WINAPI *pfn_MFCreateSocket_t)(int, int, int, SOCKET *);
    typedef HRESULT (WINAPI *pfn_MFCreateUdpSockets_t)(const void *, DWORD, DWORD, DWORD, DWORD, SOCKET *, SOCKET *, USHORT *, USHORT *);
    typedef HRESULT (WINAPI *pfn_MFWrapSocket_t)(void *, void *, void *, void *, void *, void *, void **);
    typedef HRESULT (WINAPI *pfn_MFCreateReusableByteStream_t)(void *, void **);

    pfn_MFStartup_t pMFStartup = (pfn_MFStartup_t)GetProcAddress(h_mfp, "MFStartup");
    pfn_MFShutdown_t pMFShutdown = (pfn_MFShutdown_t)GetProcAddress(h_mfp, "MFShutdown");
    pfn_MFCreateGuid_t pMFCreateGuid = (pfn_MFCreateGuid_t)GetProcAddress(h_mfp, "MFCreateGuid");
    pfn_MFGetPrivateWorkqueues_t pMFGetPWQ = (pfn_MFGetPrivateWorkqueues_t)GetProcAddress(h_mfp, "MFGetPrivateWorkqueues");
    pfn_MFCreateMemoryStream_t pMFCreateMemStm = (pfn_MFCreateMemoryStream_t)GetProcAddress(h_mfp, "MFCreateMemoryStream");
    pfn_MFCreateSystemUnderlyingClock_t pMFCreateClk = (pfn_MFCreateSystemUnderlyingClock_t)GetProcAddress(h_mfp, "MFCreateSystemUnderlyingClock");
    pfn_MFGetLocalId_t pMFGetLocalId = (pfn_MFGetLocalId_t)GetProcAddress(h_mf, "MFGetLocalId");
    pfn_MFGetSystemId_t pMFGetSystemId = (pfn_MFGetSystemId_t)GetProcAddress(h_mf, "MFGetSystemId");
    pfn_MFCreateCredentialCache_t pMFCreateCredCache = (pfn_MFCreateCredentialCache_t)GetProcAddress(h_mf, "MFCreateCredentialCache");
    pfn_MFCreateProxyLocator_t pMFCreateProxyLoc = (pfn_MFCreateProxyLocator_t)GetProcAddress(h_mf, "MFCreateProxyLocator");
    pfn_MFCreatePMPHost_t pMFCreatePMPHost = (pfn_MFCreatePMPHost_t)GetProcAddress(h_mf, "MFCreatePMPHost");
    pfn_MFCreateSoundEventSchemePlugin_t pMFCreateSoundScheme = (pfn_MFCreateSoundEventSchemePlugin_t)GetProcAddress(h_mf, "MFCreateSoundEventSchemePlugin");
    pfn_MFCreateMemoryBufferFromRawBuffer_t pMFCreateRawBuf = (pfn_MFCreateMemoryBufferFromRawBuffer_t)GetProcAddress(h_mfp, "MFCreateMemoryBufferFromRawBuffer");
    pfn_MFCreate2DOn1D_t pMFCreate2DOn1D = (pfn_MFCreate2DOn1D_t)GetProcAddress(h_mfp, "MFCreate2DMediaBufferOn1DMediaBuffer");
    pfn_MFCreateFileFromHandle_t pMFCreateFileH = (pfn_MFCreateFileFromHandle_t)GetProcAddress(h_mfp, "MFCreateFileFromHandle");
    pfn_MFCreateSocket_t pMFCreateSocket = (pfn_MFCreateSocket_t)GetProcAddress(h_mfp, "MFCreateSocket");
    pfn_MFCreateUdpSockets_t pMFCreateUdp = (pfn_MFCreateUdpSockets_t)GetProcAddress(h_mfp, "MFCreateUdpSockets");
    pfn_MFWrapSocket_t pMFWrapSocket = (pfn_MFWrapSocket_t)GetProcAddress(h_mfp, "MFWrapSocket");
    pfn_MFCreateReusableByteStream_t pMFCreateReusable = (pfn_MFCreateReusableByteStream_t)GetProcAddress(h_mfp, "MFCreateReusableByteStream");

    CHECK(pMFStartup && pMFShutdown && pMFCreateGuid && pMFGetPWQ && pMFCreateMemStm && pMFCreateClk &&
          pMFGetLocalId && pMFGetSystemId && pMFCreateCredCache && pMFCreateProxyLoc && pMFCreatePMPHost &&
          pMFCreateSoundScheme && pMFCreateRawBuf && pMFCreate2DOn1D && pMFCreateFileH &&
          pMFCreateSocket && pMFCreateUdp && pMFWrapSocket && pMFCreateReusable, "Resolve mf_ext exports");
    if (!pMFStartup || !pMFShutdown) return;

    HRESULT hr = pMFStartup(0x00020070u, 0);
    CHECK(hr == S_OK, "MFStartup hr=0x%08lx", (unsigned long)hr);

    /* MFCreateGuid / MFGetPrivateWorkqueues / MFCreateMemoryStream / MFCreateSystemUnderlyingClock */
    XMM_GUARD_BEGIN();
    hr = pMFCreateGuid((GUID *)g_ro_page);
    XMM_GUARD_END("MFCreateGuid(RO)");
    CHECK(FAILED(hr), "MFCreateGuid(RO) hr=0x%08lx", (unsigned long)hr);

    XMM_GUARD_BEGIN();
    hr = pMFGetPWQ((DWORD *)g_ro_page);
    XMM_GUARD_END("MFGetPrivateWorkqueues(RO)");
    CHECK(FAILED(hr), "MFGetPrivateWorkqueues(RO) hr=0x%08lx", (unsigned long)hr);

    DWORD pwq = 99;
    hr = pMFGetPWQ(&pwq);
    CHECK(hr == S_OK && pwq == 0, "MFGetPrivateWorkqueues(ok) hr=0x%08lx pwq=%lu", (unsigned long)hr, (unsigned long)pwq);

    void *stm = NULL;
    XMM_GUARD_BEGIN();
    hr = pMFCreateMemStm((const BYTE *)g_na_page, 16, 0, &stm);
    XMM_GUARD_END("MFCreateMemoryStream(bad data)");
    CHECK(FAILED(hr) && stm == NULL, "MFCreateMemoryStream(bad data) hr=0x%08lx", (unsigned long)hr);

    static const BYTE kBytes[8] = { 1,2,3,4,5,6,7,8 };
    XMM_GUARD_BEGIN();
    hr = pMFCreateMemStm(kBytes, 8, 0, (void **)g_ro_page);
    XMM_GUARD_END("MFCreateMemoryStream(RO out)");
    CHECK(FAILED(hr), "MFCreateMemoryStream(RO out) hr=0x%08lx", (unsigned long)hr);

    hr = pMFCreateMemStm(kBytes, 8, 0, &stm);
    CHECK(hr == S_OK && stm != NULL, "MFCreateMemoryStream(ok) hr=0x%08lx", (unsigned long)hr);
    if (stm) ((IUnknown *)stm)->lpVtbl->Release((IUnknown *)stm);

    XMM_GUARD_BEGIN();
    hr = pMFCreateClk((void **)g_ro_page);
    XMM_GUARD_END("MFCreateSystemUnderlyingClock(RO)");
    CHECK(FAILED(hr), "MFCreateSystemUnderlyingClock(RO) hr=0x%08lx", (unsigned long)hr);

    void *clk = NULL;
    hr = pMFCreateClk(&clk);
    CHECK(hr == S_OK && clk != NULL, "MFCreateSystemUnderlyingClock(ok) hr=0x%08lx", (unsigned long)hr);
    if (clk) ((IUnknown *)clk)->lpVtbl->Release((IUnknown *)clk);

    /* MFGetLocalId: bad verifier & bad out-ptr */
    WCHAR *lid = (WCHAR *)(uintptr_t)0xCAFEu;
    XMM_GUARD_BEGIN();
    hr = pMFGetLocalId((const BYTE *)g_na_page, 16, &lid);
    XMM_GUARD_END("MFGetLocalId(NA verifier)");
    CHECK(FAILED(hr) && lid == NULL, "MFGetLocalId(NA verifier) hr=0x%08lx", (unsigned long)hr);

    XMM_GUARD_BEGIN();
    hr = pMFGetLocalId(kBytes, 8, (WCHAR **)g_ro_page);
    XMM_GUARD_END("MFGetLocalId(RO out)");
    CHECK(FAILED(hr), "MFGetLocalId(RO out) hr=0x%08lx", (unsigned long)hr);

    hr = pMFGetLocalId(kBytes, 8, &lid);
    CHECK(hr == S_OK && lid != NULL && wcslen(lid) == 32, "MFGetLocalId(ok) hr=0x%08lx", (unsigned long)hr);
    if (lid) CoTaskMemFree(lid);

    /* MFGetSystemId + SystemIdObj::Setup multi-out non-clobber */
    void *sid_raw = NULL;
    hr = pMFGetSystemId(&sid_raw);
    CHECK(hr == S_OK && sid_raw != NULL, "MFGetSystemId(ok) hr=0x%08lx", (unsigned long)hr);
    if (sid_raw) {
        check_qi_fault_safe("SystemIdObj", (IUnknown *)sid_raw, &kIID_IMFSystemId);
        IMFSystemIdVtbl *sid = *(IMFSystemIdVtbl **)sid_raw;
        UINT32 sentinel_sz = 0x55AA55AAu;
        XMM_GUARD_BEGIN();
        hr = sid->Setup(sid_raw, 1, 8, kBytes, &sentinel_sz, (BYTE **)g_ro_page);
        XMM_GUARD_END("SystemId.Setup(bad ppbOut)");
        CHECK(hr == E_POINTER && sentinel_sz == 0x55AA55AAu,
              "SystemId.Setup(bad ppbOut) hr=0x%08lx sentinel=0x%08lx", (unsigned long)hr, (unsigned long)sentinel_sz);

        UINT32 out_sz = 0;
        BYTE *out_buf = NULL;
        hr = sid->Setup(sid_raw, 1, 8, kBytes, &out_sz, &out_buf);
        CHECK(hr == S_OK && out_sz == 16 && out_buf != NULL, "SystemId.Setup(ok) hr=0x%08lx sz=%u", (unsigned long)hr, out_sz);
        if (out_buf) CoTaskMemFree(out_buf);
        sid->Release(sid_raw);
    }

    /* MFCreatePMPHost multi-out non-clobber: bad out must not clobber enabler */
    void *enabler_sentinel = (void *)(uintptr_t)0x12345678u;
    XMM_GUARD_BEGIN();
    hr = pMFCreatePMPHost(0, (void **)g_ro_page, &enabler_sentinel);
    XMM_GUARD_END("MFCreatePMPHost(RO out)");
    CHECK(hr == E_POINTER && enabler_sentinel == (void *)(uintptr_t)0x12345678u,
          "MFCreatePMPHost(RO out) hr=0x%08lx enabler=%p", (unsigned long)hr, enabler_sentinel);

    void *pmp_host = NULL;
    hr = pMFCreatePMPHost(0, &pmp_host, &enabler_sentinel);
    CHECK(hr == S_OK && pmp_host != NULL && enabler_sentinel == NULL, "MFCreatePMPHost(ok) hr=0x%08lx", (unsigned long)hr);
    if (pmp_host) {
        check_qi_fault_safe("PmpHost", (IUnknown *)pmp_host, &kIID_IMFPMPHost);
        ((IUnknown *)pmp_host)->lpVtbl->Release((IUnknown *)pmp_host);
    }

    /* SoundEventSchemeHandler: QI + BeginCreateObject multi-out non-clobber */
    void *sh_raw = NULL;
    hr = pMFCreateSoundScheme(&kIID_IMFSchemeHandler, &sh_raw);
    CHECK(hr == S_OK && sh_raw != NULL, "MFCreateSoundEventSchemePlugin(ok) hr=0x%08lx", (unsigned long)hr);
    if (sh_raw) {
        check_qi_fault_safe("SoundEventSchemeHandler", (IUnknown *)sh_raw, &kIID_IMFSchemeHandler);
        IMFSchemeVtbl *sh = *(IMFSchemeVtbl **)sh_raw;
        IUnknown *cookie_sentinel = (IUnknown *)(uintptr_t)0x55551111u;
        XMM_GUARD_BEGIN();
        hr = sh->BeginCreateObject(sh_raw, L"sound://test", 0, NULL, &cookie_sentinel, NULL, NULL);
        XMM_GUARD_END("SoundScheme.BeginCreateObject(NULL cb)");
        CHECK(hr == E_POINTER && cookie_sentinel == (IUnknown *)(uintptr_t)0x55551111u,
              "SoundScheme.BeginCreateObject(NULL cb) hr=0x%08lx cookie=%p", (unsigned long)hr, (void *)cookie_sentinel);
        sh->Release(sh_raw);
    }

    /* CredentialCache & ProxyLocator */
    void *cc_raw = NULL;
    hr = pMFCreateCredCache(&cc_raw);
    CHECK(hr == S_OK && cc_raw != NULL, "MFCreateCredentialCache hr=0x%08lx", (unsigned long)hr);
    if (cc_raw) {
        check_qi_fault_safe("CredentialCache", (IUnknown *)cc_raw, &kIID_IMFNetCredentialCache);
        IMFCredCacheVtbl *cc = *(IMFCredCacheVtbl **)cc_raw;
        void *cred = (void *)(uintptr_t)0x9999u;
        XMM_GUARD_BEGIN();
        hr = cc->GetCredential(cc_raw, L"http://example.com", L"realm", 0, &cred, (DWORD *)g_ro_page);
        XMM_GUARD_END("CredCache.GetCredential(RO req)");
        CHECK(FAILED(hr), "CredCache.GetCredential(RO req) hr=0x%08lx", (unsigned long)hr);

        DWORD req = 0;
        hr = cc->GetCredential(cc_raw, L"http://example.com", L"realm", 0, &cred, &req);
        CHECK(hr == S_OK && cred != NULL, "CredCache.GetCredential(ok) hr=0x%08lx", (unsigned long)hr);
        if (cred) ((IUnknown *)cred)->lpVtbl->Release((IUnknown *)cred);
        cc->Release(cc_raw);
    }

    void *pl_raw = NULL;
    hr = pMFCreateProxyLoc(L"http", NULL, &pl_raw);
    CHECK(hr == S_OK && pl_raw != NULL, "MFCreateProxyLocator hr=0x%08lx", (unsigned long)hr);
    if (pl_raw) {
        check_qi_fault_safe("ProxyLocator", (IUnknown *)pl_raw, &kIID_IMFNetProxyLocator);
        IMFProxyLocVtbl *pl = *(IMFProxyLocVtbl **)pl_raw;
        hr = pl->FindFirstProxy(pl_raw, L"localhost", L"http://localhost/", FALSE);
        CHECK(hr == S_OK, "ProxyLocator.FindFirstProxy hr=0x%08lx", (unsigned long)hr);
        XMM_GUARD_BEGIN();
        hr = pl->Clone(pl_raw, (void **)g_ro_page);
        XMM_GUARD_END("ProxyLocator.Clone(RO)");
        CHECK(hr == E_POINTER, "ProxyLocator.Clone(RO) hr=0x%08lx", (unsigned long)hr);
        pl->Release(pl_raw);
    }

    /* TwoDOnOneDBuffer: QI tear-off fault-safety + Lock2D/GetScanline0AndPitch/Unlock2D */
    BYTE raw_pixels[64 * 4];
    memset(raw_pixels, 0x33, sizeof(raw_pixels));
    void *buf1d = NULL;
    hr = pMFCreateRawBuf(raw_pixels, sizeof(raw_pixels), sizeof(raw_pixels), 0, NULL, &buf1d);
    CHECK(hr == S_OK && buf1d != NULL, "MFCreateMemoryBufferFromRawBuffer hr=0x%08lx", (unsigned long)hr);
    if (buf1d) {
        void *buf2d = NULL;
        hr = pMFCreate2DOn1D(buf1d, 0, 16, 4, 21 /* D3DFMT_A8R8G8B8 */, FALSE, &buf2d);
        CHECK(hr == S_OK && buf2d != NULL, "MFCreate2DOn1D hr=0x%08lx", (unsigned long)hr);
        if (buf2d) {
            check_qi_fault_safe("TwoDOnOneDBuffer", (IUnknown *)buf2d, &kIID_IMF2DBuffer2);
            void *b2_raw = NULL;
            hr = ((IUnknown *)buf2d)->lpVtbl->QueryInterface((IUnknown *)buf2d, &kIID_IMF2DBuffer, &b2_raw);
            CHECK(hr == S_OK && b2_raw != NULL, "TwoD QI(IMF2DBuffer) hr=0x%08lx", (unsigned long)hr);
            if (b2_raw) {
                IMF2DBufVtbl *b2 = *(IMF2DBufVtbl **)b2_raw;
                BYTE *s0 = NULL;
                LONG pitch = 0;
                XMM_GUARD_BEGIN();
                hr = b2->Lock2D(b2_raw, &s0, (LONG *)g_ro_page);
                XMM_GUARD_END("TwoD.Lock2D(RO pitch)");
                CHECK(hr == E_POINTER, "TwoD.Lock2D(RO pitch) hr=0x%08lx", (unsigned long)hr);

                hr = b2->Lock2D(b2_raw, &s0, &pitch);
                CHECK(hr == S_OK && s0 != NULL && pitch == 64, "TwoD.Lock2D(ok) hr=0x%08lx pitch=%ld", (unsigned long)hr, (long)pitch);
                if (SUCCEEDED(hr)) {
                    BYTE *s0b = NULL;
                    LONG pb = 0;
                    XMM_GUARD_BEGIN();
                    hr = b2->GetScanline0AndPitch(b2_raw, &s0b, (LONG *)g_ro_page);
                    XMM_GUARD_END("TwoD.GetScanline0AndPitch(RO)");
                    CHECK(hr == E_POINTER, "TwoD.GetScanline0AndPitch(RO) hr=0x%08lx", (unsigned long)hr);

                    hr = b2->GetScanline0AndPitch(b2_raw, &s0b, &pb);
                    CHECK(hr == S_OK && s0b == s0 && pb == pitch, "TwoD.GetScanline0AndPitch(ok) hr=0x%08lx", (unsigned long)hr);
                    b2->Unlock2D(b2_raw);
                }
                b2->Release(b2_raw);
            }
            ((IUnknown *)buf2d)->lpVtbl->Release((IUnknown *)buf2d);
        }
        ((IUnknown *)buf1d)->lpVtbl->Release((IUnknown *)buf1d);
    }

    /* MFCreateSocket / MFCreateUdpSockets / MFWrapSocket + SocketByteStream + ReusableByteStream */
    XMM_GUARD_BEGIN();
    hr = pMFCreateSocket(AF_INET, SOCK_DGRAM, IPPROTO_UDP, (SOCKET *)g_ro_page);
    XMM_GUARD_END("MFCreateSocket(RO)");
    CHECK(FAILED(hr), "MFCreateSocket(RO) hr=0x%08lx", (unsigned long)hr);

    SOCKET rtp = INVALID_SOCKET, rtcp = INVALID_SOCKET;
    USHORT p1 = 0, p2 = 0;
    XMM_GUARD_BEGIN();
    hr = pMFCreateUdp(NULL, 0, 0, 0, 0, &rtp, &rtcp, &p1, (USHORT *)g_ro_page);
    XMM_GUARD_END("MFCreateUdpSockets(RO rtcp_port)");
    CHECK(FAILED(hr), "MFCreateUdpSockets(RO rtcp_port) hr=0x%08lx", (unsigned long)hr);

    hr = pMFCreateUdp(NULL, 0, 0, 0, 0, &rtp, &rtcp, &p1, &p2);
    CHECK(hr == S_OK && rtp != INVALID_SOCKET && rtcp != INVALID_SOCKET && p2 == (USHORT)(p1 + 1),
          "MFCreateUdpSockets(ok) hr=0x%08lx p1=%u p2=%u", (unsigned long)hr, p1, p2);
    if (hr == S_OK) {
        void *sbs_raw = NULL;
        hr = pMFWrapSocket((void *)(uintptr_t)rtp, NULL, NULL, NULL, NULL, NULL, &sbs_raw);
        CHECK(hr == S_OK && sbs_raw != NULL, "MFWrapSocket(ok) hr=0x%08lx", (unsigned long)hr);
        if (sbs_raw) {
            check_qi_fault_safe("SocketByteStream", (IUnknown *)sbs_raw, &kIID_IMFByteStream);
            check_qi_fault_safe("SocketByteStream->Proxy", (IUnknown *)sbs_raw, &kIID_IMFNetProxyLocator);
            IMFByteStreamVtbl *sbs = *(IMFByteStreamVtbl **)sbs_raw;
            XMM_GUARD_BEGIN();
            hr = sbs->GetCapabilities(sbs_raw, (DWORD *)g_ro_page);
            XMM_GUARD_END("SocketByteStream.GetCaps(RO)");
            CHECK(hr == E_POINTER, "SocketByteStream.GetCaps(RO) hr=0x%08lx", (unsigned long)hr);

            XMM_GUARD_BEGIN();
            hr = sbs->BeginRead(sbs_raw, raw_pixels, 4, (void *)g_na_page, NULL);
            XMM_GUARD_END("SocketByteStream.BeginRead(NA cb)");
            CHECK(hr == E_POINTER, "SocketByteStream.BeginRead(NA cb) hr=0x%08lx", (unsigned long)hr);

            void *rbs_raw = NULL;
            hr = pMFCreateReusable(sbs_raw, &rbs_raw);
            CHECK(hr == S_OK && rbs_raw != NULL, "MFCreateReusableByteStream hr=0x%08lx", (unsigned long)hr);
            if (rbs_raw) {
                check_qi_fault_safe("ReusableByteStream", (IUnknown *)rbs_raw, &kIID_IMFByteStream);
                ((IUnknown *)rbs_raw)->lpVtbl->Release((IUnknown *)rbs_raw);
            }
            sbs->Close(sbs_raw);
            sbs->Release(sbs_raw);
        }
        closesocket(rtp);
        closesocket(rtcp);
    }

    pMFShutdown();
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (!g_ro_page || !g_na_page) {
        fprintf(stderr, "VirtualAlloc failed\n");
        return 1;
    }
    memset(g_ro_page, 0xCC, 4096);
    DWORD oldp = 0;
    VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp);

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_dmusic();
    test_dplay();
    test_mf_ext();

    CoUninitialize();
    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "FAILED: %d / %d checks\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H87_P3_COM23_1440 OK (%d checks)\n", g_checks);
    return 0;
}
