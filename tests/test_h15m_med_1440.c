/* Regression test for Hunt-15 P5C Legacy Media & DPlay fixes + SIB-H15P4-1:
 *   acm    (msacm.cpp):   H15M-1, H15M-2, H15M-24, H15M-33
 *   dplay  (dplay.cpp):   H15M-8, H15M-33
 *   vfw    (msvfw32.cpp): H15M-7, H15M-22, H15M-25
 *   avi    (avifil32.cpp):H15M-13, H15M-21, H15M-29
 *   d3drm  (d3drm.cpp):   H15M-14, H15M-22, H15M-32
 *   dmusic (dmusic.cpp):  H15M-15, H15M-21, H15M-32, SIB-H15P4-1
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0, g_checks = 0;
#define CHECK(c, ...) do { g_checks++; if (!(c)) { g_fail++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

#define TEST_SEH_CODE 0xE0001440u

static jmp_buf g_jb;
static volatile LONG g_catch_seh = 0;
static DWORD g_main_tid = 0;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (GetCurrentThreadId() != g_main_tid || !g_catch_seh)
        return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode == TEST_SEH_CODE) {
        g_catch_seh = 0;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void *alloc_guard_pair(void **out_base)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD oldp = 0;
    VirtualProtect(p + 4096, 4096, PAGE_NOACCESS, &oldp);
    if (out_base) *out_base = p;
    return p;
}

/* ================================================================== ACM (H15M-1, H15M-2, H15M-24, H15M-33) */

#pragma pack(push, 1)
typedef struct {
    DWORD cbStruct, fdwStatus;
    DWORD_PTR dwUser;
    BYTE *pbSrc; DWORD cbSrcLength, cbSrcLengthUsed; DWORD_PTR dwSrcUser;
    BYTE *pbDst; DWORD cbDstLength, cbDstLengthUsed; DWORD_PTR dwDstUser;
    DWORD dwReservedDriver[10];
} ACMHDR_;

typedef struct {
    DWORD cbStruct, dwFormatTagIndex, dwFormatTag, cbFormatSize, fdwSupport, cStandardFormats;
    WCHAR szFormatTag[48];
} ACMTAGDW_;

typedef struct {
    DWORD cbStruct, dwFilterIndex, dwFilterTag, fdwSupport;
    void *pwfltr;
    DWORD cbwfltr;
    WCHAR szFilter[128];
} ACMFLTRDW_;

typedef struct {
    DWORD cbStruct, fccType, fccComp;
    WORD wMid, wPid;
    DWORD vdwACM, vdwDriver, fdwSupport, cFormatTags, cFilterTags;
    HANDLE hicon;
    WCHAR szShortName[32], szLongName[128], szCopyright[80], szLicensing[128], szFeatures[512];
} ACMDRVDETW_;
#pragma pack(pop)

static volatile int g_acm_drv_throw_close = 0;
static LRESULT WINAPI acm_test_drv_proc(DWORD_PTR id, HANDLE h, UINT msg, LPARAM lp1, LPARAM lp2)
{
    (void)id; (void)h; (void)lp2;
    switch (msg) {
    case 0x0001: /* DRV_LOAD */
    case 0x0002: /* DRV_ENABLE */
    case 0x0005: /* DRV_DISABLE */
    case 0x0006: /* DRV_FREE */
        return 1;
    case 0x0003: /* DRV_OPEN */
        return 0x1234;
    case 0x0004: /* DRV_CLOSE */
        if (g_acm_drv_throw_close) {
            g_acm_drv_throw_close = 0;
            RaiseException(TEST_SEH_CODE, 0, 0, NULL);
        }
        return 1;
    case 0x600A: { /* ACMDM_DRIVER_DETAILS */
        ACMDRVDETW_ *dd = (ACMDRVDETW_ *)(uintptr_t)lp1;
        if (dd) {
            dd->fccType = 0x63647561;
            dd->cFormatTags = 0;
        }
        return 0;
    }
    default:
        return 0;
    }
}

static ACMTAGDW_ *g_acm_enum_free_buf = NULL;
static volatile int g_acm_enum_calls = 0;
static BOOL WINAPI acm_tag_cb_unmap(HANDLE hadid, void *paftd, DWORD_PTR inst, DWORD supp)
{
    (void)hadid; (void)paftd; (void)inst; (void)supp;
    g_acm_enum_calls++;
    if (g_acm_enum_calls == 1 && g_acm_enum_free_buf) {
        VirtualFree(g_acm_enum_free_buf, 0, MEM_RELEASE);
        g_acm_enum_free_buf = NULL;
    }
    return TRUE;
}

static BOOL WINAPI acm_filter_dummy_cb(HANDLE hadid, void *pafd, DWORD_PTR inst, DWORD supp)
{
    (void)hadid; (void)pafd; (void)inst; (void)supp;
    return TRUE;
}

static void test_acm(void)
{
    HMODULE hm = LoadLibraryA("msacm32.dll");
    CHECK(hm != NULL, "LoadLibrary msacm32");
    if (!hm) return;

    typedef MMRESULT (WINAPI *pAcmStreamOpen)(HANDLE *, HANDLE, const void *, const void *, const void *, DWORD_PTR, DWORD_PTR, DWORD);
    typedef MMRESULT (WINAPI *pAcmStreamClose)(HANDLE, DWORD);
    typedef MMRESULT (WINAPI *pAcmStreamSize)(HANDLE, DWORD, DWORD *, DWORD);
    typedef MMRESULT (WINAPI *pAcmStreamPrepareHeader)(HANDLE, ACMHDR_ *, DWORD);
    typedef MMRESULT (WINAPI *pAcmStreamUnprepareHeader)(HANDLE, ACMHDR_ *, DWORD);
    typedef MMRESULT (WINAPI *pAcmDriverAddW)(HANDLE *, HANDLE, LPARAM, DWORD, DWORD);
    typedef MMRESULT (WINAPI *pAcmDriverOpen)(HANDLE *, HANDLE, DWORD);
    typedef MMRESULT (WINAPI *pAcmDriverClose)(HANDLE, DWORD);
    typedef MMRESULT (WINAPI *pAcmDriverRemove)(HANDLE, DWORD);
    typedef MMRESULT (WINAPI *pAcmFormatTagEnumW)(HANDLE, ACMTAGDW_ *, void *, DWORD_PTR, DWORD);
    typedef MMRESULT (WINAPI *pAcmFilterEnumW)(HANDLE, ACMFLTRDW_ *, void *, DWORD_PTR, DWORD);

    pAcmStreamOpen fnOpen = (pAcmStreamOpen)(void *)GetProcAddress(hm, "acmStreamOpen");
    pAcmStreamClose fnClose = (pAcmStreamClose)(void *)GetProcAddress(hm, "acmStreamClose");
    pAcmStreamSize fnSize = (pAcmStreamSize)(void *)GetProcAddress(hm, "acmStreamSize");
    pAcmStreamPrepareHeader fnPrep = (pAcmStreamPrepareHeader)(void *)GetProcAddress(hm, "acmStreamPrepareHeader");
    pAcmStreamUnprepareHeader fnUnprep = (pAcmStreamUnprepareHeader)(void *)GetProcAddress(hm, "acmStreamUnprepareHeader");
    pAcmDriverAddW fnDrvAdd = (pAcmDriverAddW)(void *)GetProcAddress(hm, "acmDriverAddW");
    pAcmDriverOpen fnDrvOpen = (pAcmDriverOpen)(void *)GetProcAddress(hm, "acmDriverOpen");
    pAcmDriverClose fnDrvClose = (pAcmDriverClose)(void *)GetProcAddress(hm, "acmDriverClose");
    pAcmDriverRemove fnDrvRem = (pAcmDriverRemove)(void *)GetProcAddress(hm, "acmDriverRemove");
    pAcmFormatTagEnumW fnTagEnum = (pAcmFormatTagEnumW)(void *)GetProcAddress(hm, "acmFormatTagEnumW");
    pAcmFilterEnumW fnFltrEnum = (pAcmFilterEnumW)(void *)GetProcAddress(hm, "acmFilterEnumW");

    void *base = NULL;
    BYTE *guard_pair = (BYTE *)alloc_guard_pair(&base);
    CHECK(guard_pair != NULL, "alloc_guard_pair");
    if (!guard_pair) return;

    /* H15M-1: 16-byte WAVEFORMATEX for IMA_ADPCM / MS_ADPCM right before NOACCESS page */
    WAVEFORMATEX pcm = { 1, 1, 8000, 16000, 2, 16, 0 };
    BYTE *tail16 = guard_pair + 4096 - 16;
    WAVEFORMATEX bad_ima = { 0x0011, 1, 8000, 4055, 256, 4, 0 };
    memcpy(tail16, &bad_ima, 16);
    MMRESULT mr = fnOpen(NULL, NULL, tail16, &pcm, NULL, 0, 0, 1 /* ACM_STREAMOPENF_QUERY */);
    CHECK(mr == 512 /* ACMERR_NOTPOSSIBLE */, "H15M-1 IMA tail16 got %u", mr);

    WAVEFORMATEX bad_ms = { 0x0002, 1, 8000, 4096, 256, 4, 0 };
    memcpy(tail16, &bad_ms, 16);
    mr = fnOpen(NULL, NULL, tail16, &pcm, NULL, 0, 0, 1);
    CHECK(mr == 512 /* ACMERR_NOTPOSSIBLE */, "H15M-1 MSADPCM tail16 got %u", mr);

    /* H15M-2: Unprobed ACMSTREAMHEADER in Prepare/Unprepare + pointer-wrap on x64 */
    HANDLE has = NULL;
    WAVEFORMATEX pcm2 = { 1, 2, 16000, 64000, 4, 16, 0 };
    mr = fnOpen(&has, NULL, &pcm, &pcm2, NULL, 0, 0, 0);
    CHECK(mr == 0 && has != NULL, "acmStreamOpen PCM failed %u", mr);
    if (has) {
        mr = fnPrep(has, (ACMHDR_ *)(guard_pair + 4096), 0);
        CHECK(mr == MMSYSERR_INVALPARAM, "H15M-2 PrepareHeader bad h got %u", mr);
        mr = fnUnprep(has, (ACMHDR_ *)(guard_pair + 4096), 0);
        CHECK(mr == MMSYSERR_INVALPARAM, "H15M-2 UnprepareHeader bad h got %u", mr);

        if (sizeof(void *) == 8) {
            BYTE src_buf[64] = { 0 };
            ACMHDR_ wrap_hdr;
            memset(&wrap_hdr, 0, sizeof(wrap_hdr));
            wrap_hdr.cbStruct = sizeof(wrap_hdr);
            wrap_hdr.pbSrc = src_buf;
            wrap_hdr.cbSrcLength = sizeof(src_buf);
            wrap_hdr.pbDst = (BYTE *)(uintptr_t)-16;
            wrap_hdr.cbDstLength = 32;
            mr = fnPrep(has, &wrap_hdr, 0);
            CHECK(mr == MMSYSERR_INVALPARAM, "H15M-2 x64 pbDst+cbDstLength wrap got %u", mr);
        }
        fnClose(has, 0);
    }

    /* H15M-24 (1): stream_size K_PCM uint64_t overflow: (2^31 * 2^31) * 4 == 2^64 == 0 mod 2^64 */
    WAVEFORMATEX slow_src = { 1, 1, 1, 1, 1, 8, 0 };
    WAVEFORMATEX huge_dst = { 1, 2, 0x80000000u, 0, 4, 16, 0 }; /* 0x80000000 * 4 == 0 mod 2^32 */
    HANDLE has_ov = NULL;
    mr = fnOpen(&has_ov, NULL, &slow_src, &huge_dst, NULL, 0, 0, 0);
    CHECK(mr == 0 && has_ov != NULL, "H15M-24 open overflow PCM stream got %u", mr);
    if (has_ov) {
        DWORD out_sz = 12345;
        mr = fnSize(has_ov, 0x80000000u, &out_sz, 0 /* ACM_STREAMSIZEF_SOURCE */);
        CHECK(mr == 512 /* ACMERR_NOTPOSSIBLE */, "H15M-24 stream_size K_PCM overflow got mr=%u out=%u", mr, out_sz);
        fnClose(has_ov, 0);
    }

    /* H15M-24 (2): acmDriverClose SEH unwind must not trap o->fd->opens >= 1 */
    HANDLE hadid = NULL, had = NULL;
    mr = fnDrvAdd(&hadid, GetModuleHandleA(NULL), (LPARAM)(uintptr_t)acm_test_drv_proc, 0, 3 /* ACM_DRIVERADDF_FUNCTION */);
    CHECK(mr == 0 && hadid != NULL, "H15M-24 acmDriverAddW got %u", mr);
    if (hadid) {
        mr = fnDrvOpen(&had, hadid, 0);
        CHECK(mr == 0 && had != NULL, "H15M-24 acmDriverOpen got %u", mr);
        if (had) {
            g_acm_drv_throw_close = 1;
            int unwound = 0;
            if (!setjmp(g_jb)) {
                g_catch_seh = 1;
                fnDrvClose(had, 0);
            } else {
                unwound = 1;
            }
            g_catch_seh = 0;
            CHECK(unwound == 1, "H15M-24 acmDriverClose expected SEH unwind");
        }
        mr = fnDrvRem(hadid, 0);
        CHECK(mr == 0, "H15M-24 acmDriverRemove after SEH unwind in DRV_CLOSE got %u (want 0)", mr);
    }

    /* H15M-24 (3): post-callback unprobed write in acmFormatTagEnumW */
    g_acm_enum_free_buf = (ACMTAGDW_ *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    g_acm_enum_calls = 0;
    if (g_acm_enum_free_buf) {
        memset(g_acm_enum_free_buf, 0, sizeof(ACMTAGDW_));
        g_acm_enum_free_buf->cbStruct = sizeof(ACMTAGDW_);
        mr = fnTagEnum(NULL, g_acm_enum_free_buf, (void *)acm_tag_cb_unmap, 0, 0);
        CHECK(g_acm_enum_calls == 1 && mr == MMSYSERR_INVALPARAM,
              "H15M-24 tag_enum unmap got calls=%d mr=%u", (int)g_acm_enum_calls, mr);
        if (g_acm_enum_free_buf) { VirtualFree(g_acm_enum_free_buf, 0, MEM_RELEASE); g_acm_enum_free_buf = NULL; }
    }

    /* H15M-33 (msacm): acmFilterEnumW wide=true precedence + tt_code_callable(cb) */
    mr = fnFltrEnum(NULL, NULL, (void *)acm_filter_dummy_cb, 0, 0xDEADBEEFu);
    CHECK(mr == MMSYSERR_INVALFLAG, "H15M-33 acmFilterEnumW bad flags+NULL struct got %u (want INVALFLAG=10)", mr);
    ACMFLTRDW_ afd;
    memset(&afd, 0, sizeof(afd));
    afd.cbStruct = sizeof(afd);
    mr = fnFltrEnum(NULL, &afd, (void *)(uintptr_t)0x1234, 0, 0);
    CHECK(mr == MMSYSERR_INVALPARAM, "H15M-33 acmFilterEnumW non-callable cb got %u (want INVALPARAM=11)", mr);

    VirtualFree(base, 0, MEM_RELEASE);
}

/* ================================================================== DPlay (H15M-8, H15M-33) */

static const GUID CLSID_DP8Peer_ = { 0x286f484d, 0x375e, 0x4458, { 0xa2,0x72,0xb1,0x38,0xe2,0xf8,0x0a,0x6a } };
static const GUID IID_IDP8Peer_  = { 0x5102dacf, 0x241b, 0x11d3, { 0xae,0xa7,0x00,0x60,0x97,0xb0,0x14,0x11 } };
static const GUID CLSID_DPLobby_ = { 0x2fe8f810, 0xb2a5, 0x11d0, { 0xa7,0x87,0x00,0x00,0xf8,0x03,0xab,0xfc } };
static const GUID IID_IDPLobby_  = { 0xaf465c71, 0x9588, 0x11cf, { 0xa0,0x20,0x00,0xaa,0x00,0x61,0x57,0xac } };
static const GUID CLSID_DP_      = { 0xd1eb6d20, 0x8923, 0x11d0, { 0x9d,0x97,0x00,0xa0,0xc9,0x0a,0x43,0xcb } };
static const GUID IID_IDP4A_     = { 0x0ab1c531, 0x4745, 0x11d1, { 0xa7,0xa1,0x00,0x00,0xf8,0x03,0xab,0xfc } };
static const GUID DPSP_TCPIP_    = { 0x36e95ee0, 0x8577, 0x11cf, { 0x96,0x0c,0x00,0x80,0xc7,0x53,0x4e,0x82 } };

static HRESULT WINAPI dp8_dummy_handler(void *ctx, DWORD msgid, void *msg)
{
    (void)ctx; (void)msgid; (void)msg;
    return S_OK;
}

static void *g_dpl_addr_buf = NULL;
static volatile int g_dpl_chunks_seen = 0;
static BOOL WINAPI dpl_enum_cb_unmap(const GUID *g, DWORD sz, const void *data, void *ctx)
{
    (void)g; (void)sz; (void)data; (void)ctx;
    g_dpl_chunks_seen++;
    if (g_dpl_chunks_seen == 1 && g_dpl_addr_buf) {
        VirtualFree(g_dpl_addr_buf, 0, MEM_RELEASE);
        g_dpl_addr_buf = NULL;
    }
    return TRUE;
}

typedef struct {
    DWORD dwSize, dwFlags;
    const char *lpszShortNameA;
    const char *lpszLongNameA;
} DPNAMEA_;

typedef struct {
    DWORD dwSize, dwFlags;
    GUID guidInstance, guidApplication;
    DWORD dwMaxPlayers, dwCurrentPlayers;
    const char *lpszSessionNameA;
    const char *lpszPasswordA;
    DWORD dwReserved1, dwReserved2;
    DWORD dwUser1, dwUser2, dwUser3, dwUser4;
} DPSESSIONDESC2A_;

static void test_dplay(void)
{
    typedef HRESULT (WINAPI *pCoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
    HMODULE hole = LoadLibraryA("ole32.dll");
    pCoCreateInstance fnCoCreate = (pCoCreateInstance)(void *)GetProcAddress(hole, "CoCreateInstance");
    CHECK(fnCoCreate != NULL, "CoCreateInstance lookup");
    if (!fnCoCreate) return;

    void *base = NULL;
    BYTE *guard_pair = (BYTE *)alloc_guard_pair(&base);
    if (!guard_pair) return;

    /* H15M-8 (1): dp8net_EnumSP with bad out pointers must not fault under lock */
    void *peer = NULL;
    HRESULT hr = fnCoCreate(&CLSID_DP8Peer_, NULL, 1, &IID_IDP8Peer_, &peer);
    CHECK(SUCCEEDED(hr) && peer != NULL, "CoCreate DP8Peer hr=0x%lx", (unsigned long)hr);
    if (peer) {
        void **vt = *(void ***)peer;
        typedef HRESULT (WINAPI *pInit)(void *, void *, void *, DWORD);
        typedef HRESULT (WINAPI *pEnumSP)(void *, const GUID *, const GUID *, void *, DWORD *, DWORD *, DWORD);
        typedef HRESULT (WINAPI *pClose)(void *, DWORD);
        typedef ULONG (WINAPI *pRel)(void *);
        hr = ((pInit)vt[3])(peer, NULL, (void *)dp8_dummy_handler, 0);
        CHECK(SUCCEEDED(hr), "DP8Peer::Initialize hr=0x%lx", (unsigned long)hr);
        DWORD cnt = 0;
        hr = ((pEnumSP)vt[4])(peer, NULL, NULL, NULL, (DWORD *)(guard_pair + 4096), &cnt, 0);
        CHECK(hr == E_POINTER, "H15M-8 dp8net_EnumSP bad pcb got 0x%lx", (unsigned long)hr);
        ((pClose)vt[24])(peer, 0);
        ((pRel)vt[2])(peer);
    }

    /* H15M-8 (2): dpl_EnumAddress callback unmapping addr buffer */
    void *lobby = NULL;
    hr = fnCoCreate(&CLSID_DPLobby_, NULL, 1, &IID_IDPLobby_, &lobby);
    CHECK(SUCCEEDED(hr) && lobby != NULL, "CoCreate DPLobby hr=0x%lx", (unsigned long)hr);
    if (lobby) {
        void **vt = *(void ***)lobby;
        typedef HRESULT (WINAPI *pCreateAddr)(void *, const GUID *, const GUID *, const void *, DWORD, void *, DWORD *);
        typedef HRESULT (WINAPI *pEnumAddr)(void *, void *, const void *, DWORD, void *);
        typedef ULONG (WINAPI *pRel)(void *);
        DWORD need = 0;
        const char payload[] = "127.0.0.1";
        hr = ((pCreateAddr)vt[4])(lobby, &DPSP_TCPIP_, &DPSP_TCPIP_, payload, sizeof(payload), NULL, &need);
        CHECK(need > 40, "dpl_CreateAddress size=%u", need);
        g_dpl_addr_buf = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (g_dpl_addr_buf && need <= 4096) {
            hr = ((pCreateAddr)vt[4])(lobby, &DPSP_TCPIP_, &DPSP_TCPIP_, payload, sizeof(payload), g_dpl_addr_buf, &need);
            CHECK(SUCCEEDED(hr), "dpl_CreateAddress hr=0x%lx", (unsigned long)hr);
            g_dpl_chunks_seen = 0;
            hr = ((pEnumAddr)vt[5])(lobby, (void *)dpl_enum_cb_unmap, g_dpl_addr_buf, need, NULL);
            CHECK(SUCCEEDED(hr) && g_dpl_chunks_seen == 2,
                  "H15M-8 dpl_EnumAddress unmap hr=0x%lx chunks=%d", (unsigned long)hr, (int)g_dpl_chunks_seen);
            if (g_dpl_addr_buf) { VirtualFree(g_dpl_addr_buf, 0, MEM_RELEASE); g_dpl_addr_buf = NULL; }
        }
        ((pRel)vt[2])(lobby);
    }

    /* H15M-33 (dplay): dp4a_CreateGroupInGroup and dp4a_SecureOpen ANSI handling */
    void *dp4a = NULL;
    hr = fnCoCreate(&CLSID_DP_, NULL, 1, &IID_IDP4A_, &dp4a);
    CHECK(SUCCEEDED(hr) && dp4a != NULL, "CoCreate IDirectPlay4A hr=0x%lx", (unsigned long)hr);
    if (dp4a) {
        void **vt = *(void ***)dp4a;
        typedef HRESULT (WINAPI *pInit)(void *, const GUID *);
        typedef HRESULT (WINAPI *pSecOpen)(void *, const void *, DWORD, const void *, const void *);
        typedef HRESULT (WINAPI *pCreateGrpInGrp)(void *, DWORD, DWORD *, void *, void *, DWORD, DWORD);
        typedef HRESULT (WINAPI *pGetGrpName)(void *, DWORD, void *, DWORD *);
        typedef ULONG (WINAPI *pRel)(void *);
        /* vtable indices: 23=Initialize, 39=SecureOpen, 33=CreateGroupInGroup, 16=GetGroupName */
        hr = ((pInit)vt[23])(dp4a, &DPSP_TCPIP_);
        CHECK(SUCCEEDED(hr), "IDirectPlay4A::Initialize hr=0x%lx", (unsigned long)hr);
        DPSESSIONDESC2A_ sd;
        memset(&sd, 0, sizeof(sd));
        sd.dwSize = sizeof(sd);
        sd.lpszSessionNameA = "AnsiSession1440";
        hr = ((pSecOpen)vt[39])(dp4a, &sd, 2 /* DPOPEN_CREATE */, NULL, NULL);
        CHECK(SUCCEEDED(hr), "H15M-33 dp4a_SecureOpen hr=0x%lx", (unsigned long)hr);

        DWORD gid = 0;
        DPNAMEA_ gn = { sizeof(DPNAMEA_), 0, "AnsiGrp", "AnsiGrpLong" };
        hr = ((pCreateGrpInGrp)vt[33])(dp4a, 0, &gid, &gn, NULL, 0, 0);
        CHECK(SUCCEEDED(hr) && gid != 0, "H15M-33 dp4a_CreateGroupInGroup hr=0x%lx gid=%u", (unsigned long)hr, gid);
        if (gid) {
            BYTE nbuf[256];
            memset(nbuf, 0, sizeof(nbuf));
            DWORD nsz = sizeof(nbuf);
            hr = ((pGetGrpName)vt[16])(dp4a, gid, nbuf, &nsz);
            DPNAMEA_ *out_gn = (DPNAMEA_ *)nbuf;
            CHECK(SUCCEEDED(hr) && out_gn->lpszShortNameA && strcmp(out_gn->lpszShortNameA, "AnsiGrp") == 0,
                  "H15M-33 dp4a_CreateGroupInGroup ANSI roundtrip got '%s'",
                  out_gn->lpszShortNameA ? out_gn->lpszShortNameA : "(null)");
        }
        ((pRel)vt[2])(dp4a);
    }

    VirtualFree(base, 0, MEM_RELEASE);
}

/* ================================================================== MSVFW32 (H15M-7, H15M-25) */

static volatile int g_vfw_comp_end = 0;
static volatile int g_vfw_decomp_end = 0;
static LRESULT WINAPI vfw_throw_codec(DWORD_PTR id, HANDLE h, UINT msg, LPARAM lp1, LPARAM lp2)
{
    (void)id; (void)h;
    switch (msg) {
    case 0x0001: case 0x0002: case 0x0003: case 0x0004: case 0x0005: case 0x0006:
        return 1;
    case 0x4004: /* ICM_COMPRESS_GET_FORMAT */
        if (!lp2) return (LRESULT)sizeof(BITMAPINFOHEADER);
        memcpy((void *)(uintptr_t)lp2, (const void *)(uintptr_t)lp1, sizeof(BITMAPINFOHEADER));
        return 0;
    case 0x4005: /* ICM_COMPRESS_GET_SIZE */
        return 64;
    case 0x4006: /* ICM_COMPRESS_QUERY */
    case 0x4007: /* ICM_COMPRESS_BEGIN */
        return 0;
    case 0x4008: /* ICM_COMPRESS */
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
        return 0;
    case 0x4009: /* ICM_COMPRESS_END */
        g_vfw_comp_end++;
        return 0;
    case 0x400A: /* ICM_DECOMPRESS_GET_FORMAT */
        if (!lp2) return (LRESULT)sizeof(BITMAPINFOHEADER);
        memcpy((void *)(uintptr_t)lp2, (const void *)(uintptr_t)lp1, sizeof(BITMAPINFOHEADER));
        ((BITMAPINFOHEADER *)(uintptr_t)lp2)->biCompression = BI_RGB;
        ((BITMAPINFOHEADER *)(uintptr_t)lp2)->biBitCount = 24;
        return 0;
    case 0x400B: /* ICM_DECOMPRESS_QUERY */
    case 0x400C: /* ICM_DECOMPRESS_BEGIN */
        return 0;
    case 0x400D: /* ICM_DECOMPRESS */
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
        return 0;
    case 0x400E: /* ICM_DECOMPRESS_END */
        g_vfw_decomp_end++;
        return 0;
    default:
        return -3; /* ICERR_UNSUPPORTED */
    }
}

static void test_vfw(void)
{
    HMODULE hm = LoadLibraryA("msvfw32.dll");
    CHECK(hm != NULL, "LoadLibrary msvfw32");
    if (!hm) return;

    typedef HANDLE (WINAPI *pICOpen)(DWORD, DWORD, UINT);
    typedef LRESULT (WINAPI *pICClose)(HANDLE);
    typedef LRESULT (WINAPI *pICSendMessage)(HANDLE, UINT, DWORD_PTR, DWORD_PTR);
    typedef BOOL (WINAPI *pICInstall)(DWORD, DWORD, LPARAM, LPSTR, UINT);
    typedef BOOL (WINAPI *pICRemove)(DWORD, DWORD, UINT);
    typedef HANDLE (WINAPI *pICImageCompress)(HANDLE, UINT, void *, void *, void *, LONG, LONG *);
    typedef HANDLE (WINAPI *pICImageDecompress)(HANDLE, UINT, void *, void *, void *);
    typedef BOOL (WINAPI *pICCompressorChoose)(HWND, UINT, void *, void *, void *, char *);
    typedef BOOL (WINAPI *pICSeqStart)(void *, void *);
    typedef void *(WINAPI *pICSeqFrame)(void *, UINT, void *, BOOL *, LONG *);
    typedef void (WINAPI *pICSeqEnd)(void *);
    typedef void (WINAPI *pICCompFree)(void *);
    typedef HWND (CDECL *pMCIWndCreateA)(HWND, HINSTANCE, DWORD, const char *);

    pICOpen fnOpen = (pICOpen)(void *)GetProcAddress(hm, "ICOpen");
    pICClose fnClose = (pICClose)(void *)GetProcAddress(hm, "ICClose");
    pICSendMessage fnSend = (pICSendMessage)(void *)GetProcAddress(hm, "ICSendMessage");
    pICInstall fnInstall = (pICInstall)(void *)GetProcAddress(hm, "ICInstall");
    pICRemove fnRemove = (pICRemove)(void *)GetProcAddress(hm, "ICRemove");
    pICImageCompress fnImgComp = (pICImageCompress)(void *)GetProcAddress(hm, "ICImageCompress");
    pICImageDecompress fnImgDecomp = (pICImageDecompress)(void *)GetProcAddress(hm, "ICImageDecompress");
    pICCompressorChoose fnChoose = (pICCompressorChoose)(void *)GetProcAddress(hm, "ICCompressorChoose");
    pICSeqStart fnSeqStart = (pICSeqStart)(void *)GetProcAddress(hm, "ICSeqCompressFrameStart");
    pICSeqFrame fnSeqFrame = (pICSeqFrame)(void *)GetProcAddress(hm, "ICSeqCompressFrame");
    pICSeqEnd fnSeqEnd = (pICSeqEnd)(void *)GetProcAddress(hm, "ICSeqCompressFrameEnd");
    pICCompFree fnCompFree = (pICCompFree)(void *)GetProcAddress(hm, "ICCompressorFree");
    pMCIWndCreateA fnMciA = (pMCIWndCreateA)(void *)GetProcAddress(hm, "MCIWndCreateA");

    void *base = NULL;
    BYTE *guard_pair = (BYTE *)alloc_guard_pair(&base);
    if (!guard_pair) return;
    void *bad = guard_pair + 4096;

    DWORD fcc_vidc = mmioFOURCC('v','i','d','c');
    DWORD fcc_mrle = mmioFOURCC('M','R','L','E');
    DWORD fcc_dib  = mmioFOURCC('D','I','B',' ');
    DWORD fcc_iyuv = mmioFOURCC('I','Y','U','V');

    /* H15M-7: unprobed guest derefs in builtin DRIVERPROCs and public exports */
    HANDLE h_mrle = fnOpen(fcc_vidc, fcc_mrle, 1 /* ICMODE_COMPRESS */);
    CHECK(h_mrle != NULL, "ICOpen MRLE");
    if (h_mrle) {
        CHECK(fnSend(h_mrle, 0x5002 /* ICM_GETINFO */, (DWORD_PTR)bad, 1024) == 0, "H15M-7 MRLE GETINFO bad");
        CHECK(fnSend(h_mrle, 0x501E /* ICM_GETDEFAULTQUALITY */, (DWORD_PTR)bad, 0) != 0, "H15M-7 MRLE GETDEFAULTQUALITY bad");
        CHECK(fnSend(h_mrle, 0x400D /* ICM_DECOMPRESS */, (DWORD_PTR)bad, 64) != 0, "H15M-7 MRLE DECOMPRESS bad");
        CHECK(fnSend(h_mrle, 0x4008 /* ICM_COMPRESS */, (DWORD_PTR)bad, 64) != 0, "H15M-7 MRLE COMPRESS bad");
        /* Review fix #1: MRLE ICM_COMPRESS must allow output buffer smaller than worst-case max_rle when compressed output fits */
        {
            struct { BITMAPINFOHEADER h; RGBQUAD pal[256]; } bi_in, bi_out;
            memset(&bi_in, 0, sizeof(bi_in));
            bi_in.h.biSize = sizeof(BITMAPINFOHEADER);
            bi_in.h.biWidth = 32; bi_in.h.biHeight = 1; bi_in.h.biPlanes = 1; bi_in.h.biBitCount = 8;
            bi_in.h.biCompression = BI_RGB; bi_in.h.biSizeImage = 32;
            bi_out = bi_in;
            bi_out.h.biCompression = BI_RLE8;
            bi_out.h.biSizeImage = 0;
            BYTE src_pix[32];
            memset(src_pix, 7, sizeof(src_pix));
            /* 64-byte output buffer immediately before NOACCESS page (max_rle = 70 > 64, actual RLE8 = 4 bytes) */
            BYTE *small_out = guard_pair + 4096 - 64;
            DWORD flags = 0, ckid = 0;
            struct {
                DWORD dwFlags;
                BITMAPINFOHEADER *lpbiOutput; void *lpOutput;
                BITMAPINFOHEADER *lpbiInput;  void *lpInput;
                DWORD *lpckid; DWORD *lpdwFlags;
                LONG lFrameNum; DWORD dwFrameSize; DWORD dwQuality;
                BITMAPINFOHEADER *lpbiPrev; void *lpPrev;
            } icc;
            memset(&icc, 0, sizeof(icc));
            icc.lpbiOutput = &bi_out.h; icc.lpOutput = small_out;
            icc.lpbiInput = &bi_in.h;   icc.lpInput = src_pix;
            icc.lpckid = &ckid;         icc.lpdwFlags = &flags;
            LRESULT mr = fnSend(h_mrle, 0x4008 /* ICM_COMPRESS */, (DWORD_PTR)&icc, sizeof(icc));
            CHECK(mr == 0 && bi_out.h.biSizeImage > 0 && bi_out.h.biSizeImage <= 64,
                  "R1-1 MRLE small output buf mr=%ld sz=%u", (long)mr, bi_out.h.biSizeImage);
        }
        CHECK(fnImgComp(h_mrle, 0, bad, NULL, NULL, 7500, NULL) == NULL, "H15M-7 ICImageCompress bad lpbiIn");
        fnClose(h_mrle);
    }
    HANDLE h_dib = fnOpen(fcc_vidc, fcc_dib, 2 /* ICMODE_DECOMPRESS */);
    if (h_dib) {
        CHECK(fnSend(h_dib, 0x5002, (DWORD_PTR)bad, 1024) == 0, "H15M-7 DIB GETINFO bad");
        CHECK(fnSend(h_dib, 0x400D, (DWORD_PTR)bad, 64) != 0, "H15M-7 DIB DECOMPRESS bad");
        CHECK(fnSend(h_dib, 0x4008, (DWORD_PTR)bad, 64) != 0, "H15M-7 DIB COMPRESS bad");
        fnClose(h_dib);
    }
    HANDLE h_yuv = fnOpen(fcc_vidc, fcc_iyuv, 2);
    if (h_yuv) {
        CHECK(fnSend(h_yuv, 0x5002, (DWORD_PTR)bad, 1024) == 0, "H15M-7 YUV GETINFO bad");
        CHECK(fnSend(h_yuv, 0x400D, (DWORD_PTR)bad, 64) != 0, "H15M-7 YUV DECOMPRESS bad");
        fnClose(h_yuv);
    }
    CHECK(fnChoose(NULL, 0, NULL, NULL, bad, NULL) == FALSE, "H15M-7 ICCompressorChoose bad pc");
    CHECK(fnSeqStart(bad, NULL) == FALSE, "H15M-7 ICSeqCompressFrameStart bad pc");
    CHECK(fnSeqFrame(bad, 0, NULL, NULL, NULL) == NULL, "H15M-7 ICSeqCompressFrame bad pc");
    fnSeqEnd(bad);
    fnCompFree(bad);
    CHECK(fnMciA(NULL, NULL, 0, (const char *)bad) == NULL, "H15M-7 MCIWndCreateA bad szFile");

    /* H15M-25: SEH unwind resource cleanup in ICImageCompress / ICImageDecompress */
    DWORD fcc_t = mmioFOURCC('T','1','4','4');
    CHECK(fnInstall(fcc_vidc, fcc_t, (LPARAM)(uintptr_t)vfw_throw_codec, NULL, 1 /* ICINSTALL_FUNCTION */), "ICInstall T144");
    HANDLE h_t = fnOpen(fcc_vidc, fcc_t, 1);
    CHECK(h_t != NULL, "ICOpen T144");
    if (h_t) {
        BITMAPINFOHEADER bih;
        memset(&bih, 0, sizeof(bih));
        bih.biSize = sizeof(bih);
        bih.biWidth = 4; bih.biHeight = 4; bih.biPlanes = 1; bih.biBitCount = 24;
        bih.biCompression = BI_RGB; bih.biSizeImage = 48;
        BYTE pix[48] = { 0 };

        g_vfw_comp_end = 0;
        int unwound = 0;
        if (!setjmp(g_jb)) { g_catch_seh = 1; fnImgComp(h_t, 0, &bih, pix, NULL, 7500, NULL); }
        else { unwound = 1; }
        g_catch_seh = 0;
        CHECK(unwound == 1 && g_vfw_comp_end == 1,
              "H15M-25 ICImageCompress SEH unwind comp_end=%d", (int)g_vfw_comp_end);

        g_vfw_decomp_end = 0;
        unwound = 0;
        if (!setjmp(g_jb)) { g_catch_seh = 1; fnImgDecomp(h_t, 0, &bih, pix, NULL); }
        else { unwound = 1; }
        g_catch_seh = 0;
        CHECK(unwound == 1 && g_vfw_decomp_end == 1,
              "H15M-25 ICImageDecompress SEH unwind decomp_end=%d", (int)g_vfw_decomp_end);

        fnClose(h_t);
    }
    fnRemove(fcc_vidc, fcc_t, 0);
    VirtualFree(base, 0, MEM_RELEASE);
}

/* ================================================================== AVIFIL32 (H15M-13, H15M-21, H15M-29) */

typedef struct {
    DWORD fccType, fccHandler, dwFlags, dwCaps;
    WORD wPriority, wLanguage;
    DWORD dwScale, dwRate, dwStart, dwLength, dwInitialFrames, dwSuggestedBufferSize, dwQuality, dwSampleSize;
    RECT rcFrame;
    DWORD dwEditCount, dwFormatChangeCount;
    WCHAR szName[64];
} AVISTREAMINFOW_T;

static const GUID IID_IAVIStreaming_T = { 0x00020022, 0, 0, { 0xc0,0,0,0,0,0,0,0x46 } };

typedef struct {
    void **vtbl;
    LONG refs;
    int throw_begin;
    int throw_end;
} FakeAviStreaming;

static HRESULT WINAPI fas_QI(FakeAviStreaming *s, const GUID *riid, void **out) { (void)s; (void)riid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fas_AddRef(FakeAviStreaming *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI fas_Release(FakeAviStreaming *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI fas_Begin(FakeAviStreaming *s, LONG a, LONG b, LONG c) { (void)a; (void)b; (void)c; if (s->throw_begin) RaiseException(TEST_SEH_CODE, 0, 0, NULL); return 0; }
static HRESULT WINAPI fas_End(FakeAviStreaming *s) { if (s->throw_end) RaiseException(TEST_SEH_CODE, 0, 0, NULL); return 0; }
static void *g_fas_vtbl[] = { (void*)fas_QI, (void*)fas_AddRef, (void*)fas_Release, (void*)fas_Begin, (void*)fas_End };

typedef struct {
    void **vtbl;
    LONG refs;
    void *target_es;
    int release_es_in_info;
    int throw_read_format;
    FakeAviStreaming *streaming;
} FakeAviStream;

static HRESULT WINAPI favi_QI(FakeAviStream *s, const GUID *riid, void **out)
{
    if (s->streaming && memcmp(riid, &IID_IAVIStreaming_T, sizeof(GUID)) == 0) {
        fas_AddRef(s->streaming);
        *out = s->streaming;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI favi_AddRef(FakeAviStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI favi_Release(FakeAviStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI favi_Create(FakeAviStream *s, LONG_PTR a, LONG_PTR b) { (void)s; (void)a; (void)b; return 0; }
static HRESULT WINAPI favi_Info(FakeAviStream *s, AVISTREAMINFOW_T *psi, LONG lSize)
{
    if (s->release_es_in_info && s->target_es) {
        s->release_es_in_info = 0;
        typedef ULONG (WINAPI *pRel)(void *);
        void **evt = *(void ***)s->target_es;
        ((pRel)evt[2])(s->target_es);
        s->target_es = NULL;
    }
    if (psi && lSize >= (LONG)sizeof(AVISTREAMINFOW_T)) {
        memset(psi, 0, sizeof(*psi));
        psi->fccType = mmioFOURCC('v','i','d','s');
        psi->dwScale = 1; psi->dwRate = 30; psi->dwStart = 0; psi->dwLength = 4;
    }
    return 0;
}
static LONG WINAPI favi_FindSample(FakeAviStream *s, LONG p, LONG f) { (void)s; (void)f; return p; }
static HRESULT WINAPI favi_ReadFormat(FakeAviStream *s, LONG p, void *f, LONG *cb)
{
    (void)p; (void)f; (void)cb;
    if (s->throw_read_format) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return E_FAIL;
}
static HRESULT WINAPI favi_SetFormat(FakeAviStream *s, LONG p, void *f, LONG cb) { (void)s; (void)p; (void)f; (void)cb; return E_FAIL; }
static HRESULT WINAPI favi_Read(FakeAviStream *s, LONG a, LONG b, void *c, LONG d, LONG *e, LONG *f) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f; return E_FAIL; }
static HRESULT WINAPI favi_Write(FakeAviStream *s, LONG a, LONG b, void *c, LONG d, DWORD e, LONG *f, LONG *g) { (void)s;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; return E_FAIL; }
static HRESULT WINAPI favi_Delete(FakeAviStream *s, LONG a, LONG b) { (void)s;(void)a;(void)b; return E_FAIL; }
static HRESULT WINAPI favi_ReadData(FakeAviStream *s, DWORD a, void *b, LONG *c) { (void)s;(void)a;(void)b;(void)c; return E_FAIL; }
static HRESULT WINAPI favi_WriteData(FakeAviStream *s, DWORD a, void *b, LONG c) { (void)s;(void)a;(void)b;(void)c; return E_FAIL; }
static HRESULT WINAPI favi_SetInfo(FakeAviStream *s, AVISTREAMINFOW_T *a, LONG b) { (void)s;(void)a;(void)b; return E_FAIL; }
static void *g_favi_vtbl[] = {
    (void*)favi_QI, (void*)favi_AddRef, (void*)favi_Release,
    (void*)favi_Create, (void*)favi_Info, (void*)favi_FindSample,
    (void*)favi_ReadFormat, (void*)favi_SetFormat, (void*)favi_Read,
    (void*)favi_Write, (void*)favi_Delete, (void*)favi_ReadData,
    (void*)favi_WriteData, (void*)favi_SetInfo
};

static void test_avi(void)
{
    HMODULE hm = LoadLibraryA("avifil32.dll");
    CHECK(hm != NULL, "LoadLibrary avifil32");
    if (!hm) return;

    typedef void (WINAPI *pAVIFileInit)(void);
    typedef void (WINAPI *pAVIFileExit)(void);
    typedef HRESULT (WINAPI *pCreateEditableStream)(void **, void *);
    typedef HRESULT (WINAPI *pEditStreamPaste)(void *, LONG *, LONG *, void *, LONG, LONG);
    typedef HRESULT (WINAPI *pEditStreamSetNameA)(void *, const char *);
    typedef HRESULT (WINAPI *pEditStreamSetNameW)(void *, const WCHAR *);
    typedef HRESULT (WINAPI *pAVIMakeStreamFromClipboard)(UINT, HANDLE, void **);
    typedef void *(WINAPI *pAVIStreamGetFrameOpen)(void *, BITMAPINFOHEADER *);
    typedef void *(WINAPI *pAVIStreamGetFrame)(void *, LONG);
    typedef HRESULT (WINAPI *pAVIStreamGetFrameClose)(void *);
    typedef HRESULT (WINAPI *pAVIStreamBeginStreaming)(void *, LONG, LONG, LONG);
    typedef HRESULT (WINAPI *pAVIStreamEndStreaming)(void *);
    typedef HRESULT (WINAPI *pAVIStreamInfoA)(void *, void *, LONG);
    typedef HRESULT (WINAPI *pAVIMakeFileFromStreams)(void **, int, void **);
    typedef HRESULT (WINAPI *pAVISaveOptionsFree)(int, void **);
    typedef ULONG (WINAPI *pAVIStreamRelease)(void *);

    pAVIFileInit fnInit = (pAVIFileInit)(void *)GetProcAddress(hm, "AVIFileInit");
    pAVIFileExit fnExit = (pAVIFileExit)(void *)GetProcAddress(hm, "AVIFileExit");
    pCreateEditableStream fnCreateEd = (pCreateEditableStream)(void *)GetProcAddress(hm, "CreateEditableStream");
    pEditStreamPaste fnEdPaste = (pEditStreamPaste)(void *)GetProcAddress(hm, "EditStreamPaste");
    pEditStreamSetNameA fnEdNameA = (pEditStreamSetNameA)(void *)GetProcAddress(hm, "EditStreamSetNameA");
    pEditStreamSetNameW fnEdNameW = (pEditStreamSetNameW)(void *)GetProcAddress(hm, "EditStreamSetNameW");
    pAVIMakeStreamFromClipboard fnMakeClip = (pAVIMakeStreamFromClipboard)(void *)GetProcAddress(hm, "AVIMakeStreamFromClipboard");
    pAVIStreamGetFrameOpen fnGFOpen = (pAVIStreamGetFrameOpen)(void *)GetProcAddress(hm, "AVIStreamGetFrameOpen");
    pAVIStreamGetFrame fnGF = (pAVIStreamGetFrame)(void *)GetProcAddress(hm, "AVIStreamGetFrame");
    pAVIStreamGetFrameClose fnGFClose = (pAVIStreamGetFrameClose)(void *)GetProcAddress(hm, "AVIStreamGetFrameClose");
    pAVIStreamBeginStreaming fnBegStrm = (pAVIStreamBeginStreaming)(void *)GetProcAddress(hm, "AVIStreamBeginStreaming");
    pAVIStreamEndStreaming fnEndStrm = (pAVIStreamEndStreaming)(void *)GetProcAddress(hm, "AVIStreamEndStreaming");
    pAVIStreamInfoA fnStrmInfoA = (pAVIStreamInfoA)(void *)GetProcAddress(hm, "AVIStreamInfoA");
    pAVIMakeFileFromStreams fnMakeFile = (pAVIMakeFileFromStreams)(void *)GetProcAddress(hm, "AVIMakeFileFromStreams");
    pAVISaveOptionsFree fnSaveOptFree = (pAVISaveOptionsFree)(void *)GetProcAddress(hm, "AVISaveOptionsFree");
    pAVIStreamRelease fnStrmRel = (pAVIStreamRelease)(void *)GetProcAddress(hm, "AVIStreamRelease");

    fnInit();

    void *base = NULL;
    BYTE *guard_pair = (BYTE *)alloc_guard_pair(&base);
    if (!guard_pair) { fnExit(); return; }
    void *bad = guard_pair + 4096;

    /* H15M-13 (1): EditableStreamImpl::edit_paste self-pin UAF */
    void *es = NULL;
    HRESULT hr = fnCreateEd(&es, NULL);
    CHECK(SUCCEEDED(hr) && es != NULL, "CreateEditableStream hr=0x%lx", (unsigned long)hr);
    if (es) {
        FakeAviStream fsrc;
        memset(&fsrc, 0, sizeof(fsrc));
        fsrc.vtbl = g_favi_vtbl;
        fsrc.refs = 1;
        fsrc.target_es = es;
        fsrc.release_es_in_info = 1;
        LONG pos = 0, len = 1;
        /* es's caller ref is released inside fsrc.Info(); edit_paste must self-pin es! */
        hr = fnEdPaste(es, &pos, &len, &fsrc, 0, 1);
        CHECK(SUCCEEDED(hr) && fsrc.refs == 1, "H15M-13 edit_paste self-pin hr=0x%lx refs=%ld", (unsigned long)hr, (long)fsrc.refs);
        /* es was already released by fsrc.Info() and destroyed cleanly on edit_paste exit */
    }

    /* H15M-13 (2) & H15M-21: DIB clipboard stream -> GetFrame guest pointer + bad probes */
    SIZE_T dib_sz = sizeof(BITMAPINFOHEADER) + 48;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, dib_sz);
    if (hg) {
        BITMAPINFOHEADER *bh = (BITMAPINFOHEADER *)GlobalLock(hg);
        bh->biSize = sizeof(BITMAPINFOHEADER);
        bh->biWidth = 4; bh->biHeight = 4; bh->biPlanes = 1; bh->biBitCount = 24;
        bh->biCompression = BI_RGB; bh->biSizeImage = 48;
        GlobalUnlock(hg);
        void *st = NULL;
        hr = fnMakeClip(CF_DIB, hg, &st);
        CHECK(SUCCEEDED(hr) && st != NULL, "AVIMakeStreamFromClipboard hr=0x%lx", (unsigned long)hr);
        if (st) {
            /* H15M-13 unprobed lpbiWanted in SetFormat + unprobed exports */
            CHECK(fnGFOpen(st, (BITMAPINFOHEADER *)bad) == NULL, "H15M-13 SetFormat bad lpbi");
            CHECK(fnStrmInfoA(st, bad, 256) != 0, "H15M-13 AVIStreamInfoA bad psi");
            CHECK(fnEdNameA(st, (const char *)bad) != 0, "H15M-13 EditStreamSetNameA bad");
            CHECK(fnEdNameW(st, (const WCHAR *)bad) != 0, "H15M-13 EditStreamSetNameW bad");

            /* H15M-21: AviGetFrameImpl::GetFrame returns guest-addressable (<2GiB on non-LAA i386) DIB */
            void *pgf = fnGFOpen(st, NULL);
            CHECK(pgf != NULL, "AVIStreamGetFrameOpen");
            if (pgf) {
                void *frame = fnGF(pgf, 0);
                CHECK(frame != NULL, "H15M-21 AVIStreamGetFrame non-null");
                if (sizeof(void *) == 4) {
                    CHECK((uintptr_t)frame < 0x80000000u, "H15M-21 i386 GetFrame ptr=0x%Ix >= 2GiB", (uintptr_t)frame);
                }
                fnGFClose(pgf);
            }
            fnStrmRel(st);
        }
        GlobalFree(hg);
    }
    CHECK(fnMakeFile((void **)bad, 0, NULL) != 0, "H15M-13 AVIMakeFileFromStreams bad ppfile");
    CHECK(fnSaveOptFree(1, (void **)bad) != 0, "H15M-13 AVISaveOptionsFree bad plpOptions");

    /* H15M-29: SEH unwind leaks in AVIStreamBeginStreaming / EndStreaming / GetFrameOpen */
    FakeAviStreaming fstr;
    memset(&fstr, 0, sizeof(fstr));
    fstr.vtbl = g_fas_vtbl; fstr.refs = 0; fstr.throw_begin = 1; fstr.throw_end = 1;
    FakeAviStream fav;
    memset(&fav, 0, sizeof(fav));
    fav.vtbl = g_favi_vtbl; fav.refs = 1; fav.streaming = &fstr; fav.throw_read_format = 1;

    int unwound = 0;
    if (!setjmp(g_jb)) { g_catch_seh = 1; fnBegStrm(&fav, 0, 10, 1000); } else { unwound = 1; }
    g_catch_seh = 0;
    CHECK(unwound == 1 && fstr.refs == 0, "H15M-29 BeginStreaming SEH leak refs=%ld", (long)fstr.refs);

    unwound = 0;
    if (!setjmp(g_jb)) { g_catch_seh = 1; fnEndStrm(&fav); } else { unwound = 1; }
    g_catch_seh = 0;
    CHECK(unwound == 1 && fstr.refs == 0, "H15M-29 EndStreaming SEH leak refs=%ld", (long)fstr.refs);

    unwound = 0;
    if (!setjmp(g_jb)) { g_catch_seh = 1; fnGFOpen(&fav, NULL); } else { unwound = 1; }
    g_catch_seh = 0;
    CHECK(unwound == 1 && fav.refs == 1, "H15M-29 GetFrameOpen SEH leak refs=%ld (want 1)", (long)fav.refs);

    VirtualFree(base, 0, MEM_RELEASE);
    fnExit();
}

/* ================================================================== D3DRM (H15M-14, H15M-32) */

static const GUID IID_ID3DRM3_T = { 0x4516ec83, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
static const GUID IID_ID3DRMMB3_T = { 0x4516ec82, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
static const GUID IID_ID3DViewport_T = { 0x4417c146, 0x33ad, 0x11cf, { 0x81, 0x6f, 0x00, 0x00, 0xc0, 0x20, 0x15, 0x6e } };

static void *g_d3drm_iids_page = NULL;
static volatile int g_d3drm_load_hits = 0;
static void CDECL d3drm_load_cb_unmap(void *obj, GUID *iid, void *arg)
{
    (void)obj; (void)iid; (void)arg;
    g_d3drm_load_hits++;
    if (g_d3drm_load_hits == 1 && g_d3drm_iids_page) {
        VirtualFree(g_d3drm_iids_page, 0, MEM_RELEASE);
        g_d3drm_iids_page = NULL;
    }
}

typedef struct {
    void **vtbl;
    LONG refs;
    void *dev_to_release;
    int desc_called;
} FakeDdSurf;
static HRESULT WINAPI fdds_QI(FakeDdSurf *s, const GUID *r, void **o) { (void)s;(void)r; if(o)*o=NULL; return E_NOINTERFACE; }
static ULONG WINAPI fdds_AddRef(FakeDdSurf *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI fdds_Release(FakeDdSurf *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI fdds_GetAttached(FakeDdSurf *s, void *c, void **o) { (void)s;(void)c; if(o)*o=NULL; return E_FAIL; }
typedef struct {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG lPitch;
    DWORD dwBackBufferCount, dwMipMapCount, dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    DWORD ck[8];
    DWORD pf[8];
    DWORD caps[4];
    DWORD dwTextureStage;
} D3DRM_DDSD1_T;
static HRESULT WINAPI fdds_GetDesc(FakeDdSurf *s, D3DRM_DDSD1_T *sd)
{
    s->desc_called++;
    if (s->dev_to_release) {
        void *d = s->dev_to_release;
        s->dev_to_release = NULL;
        typedef ULONG (WINAPI *pRel)(void *);
        void **dvt = *(void ***)d;
        ((pRel)dvt[2])(d);
    }
    if (sd) {
        sd->dwFlags = 7; sd->dwHeight = 16; sd->dwWidth = 16;
        sd->caps[0] = 0x00002000u; /* DDSCAPS_3DDEVICE */
    }
    return S_OK;
}
static void *g_fdds_vtbl[32];

static void test_d3drm(void)
{
    HMODULE hm = LoadLibraryA("d3drm.dll");
    CHECK(hm != NULL, "LoadLibrary d3drm");
    if (!hm) return;

    typedef HRESULT (WINAPI *pDirect3DRMCreate)(void **);
    pDirect3DRMCreate fnCreate = (pDirect3DRMCreate)(void *)GetProcAddress(hm, "Direct3DRMCreate");
    CHECK(fnCreate != NULL, "Direct3DRMCreate");
    if (!fnCreate) return;

    void *base = NULL;
    BYTE *guard_pair = (BYTE *)alloc_guard_pair(&base);
    if (!guard_pair) return;
    void *bad = guard_pair + 4096;

    void *drm1 = NULL;
    HRESULT hr = fnCreate(&drm1);
    CHECK(SUCCEEDED(hr) && drm1 != NULL, "Direct3DRMCreate hr=0x%lx", (unsigned long)hr);
    if (drm1) {
        void **vt1 = *(void ***)drm1;
        typedef HRESULT (WINAPI *pQI)(void *, const GUID *, void **);
        typedef ULONG (WINAPI *pRel)(void *);
        void *drm3 = NULL;
        hr = ((pQI)vt1[0])(drm1, &IID_ID3DRM3_T, &drm3);
        CHECK(SUCCEEDED(hr) && drm3 != NULL, "QI IDirect3DRM3 hr=0x%lx", (unsigned long)hr);
        if (drm3) {
            void **vt3 = *(void ***)drm3;
            /* H15M-14: Direct3DRM::Load (vtable slot 31 on IDirect3DRM3) derefs iids[i] after load_cb unmaps it */
            static const char xfile[] =
                "xof 0302txt 0064\n"
                "Mesh m1 { 3; 0;0;0;, 1;0;0;, 0;1;0;; 1; 3;0,1,2;; }\n"
                "Mesh m2 { 3; 0;0;0;, 1;0;0;, 0;1;0;; 1; 3;0,1,2;; }\n";
            struct { const void *buf; DWORD len; } load_mem = { xfile, (DWORD)(sizeof(xfile) - 1) };
            g_d3drm_iids_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (g_d3drm_iids_page) {
                GUID *gslot = (GUID *)((BYTE *)g_d3drm_iids_page + 64);
                *gslot = IID_ID3DRMMB3_T;
                GUID **iids = (GUID **)g_d3drm_iids_page;
                iids[0] = gslot;
                g_d3drm_load_hits = 0;
                typedef HRESULT (WINAPI *pLoad)(void *, void *, void *, GUID **, DWORD, DWORD, void *, void *, void *, void *, void *);
                /* IDirect3DRM1::Load is vtable slot 33 */
                hr = ((pLoad)vt1[33])(drm1, &load_mem, NULL, iids, 1, 0x002 /* D3DRMLOAD_FROMMEMORY */,
                                      (void *)d3drm_load_cb_unmap, NULL, NULL, NULL, NULL);
                CHECK(SUCCEEDED(hr) && g_d3drm_load_hits == 2,
                      "H15M-14 Direct3DRM::Load unmap iids hr=0x%lx hits=%d", (unsigned long)hr, (int)g_d3drm_load_hits);
                if (g_d3drm_iids_page) { VirtualFree(g_d3drm_iids_page, 0, MEM_RELEASE); g_d3drm_iids_page = NULL; }
            }

            /* H15M-14: CreateDeviceFromSurface / InitFromSurface with bad vtable must not crash */
            void *fake_vt[32] = { 0 };
            fake_vt[22] = (void *)(uintptr_t)0x1234; /* non-executable GetSurfaceDesc */
            void *fake_obj = (void *)fake_vt;
            void *dev = NULL;
            typedef HRESULT (WINAPI *pCreateDevSurf)(void *, GUID *, void *, void *, void **);
            hr = ((pCreateDevSurf)vt1[15])(drm1, NULL, &fake_obj, &fake_obj, &dev);
            CHECK(FAILED(hr) && dev == NULL, "H15M-14 CreateDeviceFromSurface non-exec vtable hr=0x%lx", (unsigned long)hr);

            /* Review fix #5: D3DRMDevice::InitFromSurface self-pin when GetSurfaceDesc releases device */
            {
                typedef HRESULT (WINAPI *pCreateDev)(void *, DWORD, DWORD, void **);
                typedef HRESULT (WINAPI *pInitFromSurf)(void *, GUID *, void *, void *);
                void *sdev = NULL;
                if (SUCCEEDED(((pCreateDev)vt1[14])(drm1, 16, 16, &sdev)) && sdev) {
                    memset(g_fdds_vtbl, 0, sizeof(g_fdds_vtbl));
                    g_fdds_vtbl[0] = (void *)fdds_QI;
                    g_fdds_vtbl[1] = (void *)fdds_AddRef;
                    g_fdds_vtbl[2] = (void *)fdds_Release;
                    g_fdds_vtbl[12] = (void *)fdds_GetAttached;
                    g_fdds_vtbl[22] = (void *)fdds_GetDesc;
                    FakeDdSurf fsurf = { g_fdds_vtbl, 1, sdev, 0 };
                    void **sdvt = *(void ***)sdev;
                    /* ID3DRMDevice3::InitFromSurface is slot 35 */
                    hr = ((pInitFromSurf)sdvt[35])(sdev, NULL, &fsurf, &fsurf);
                    CHECK(SUCCEEDED(hr) && fsurf.desc_called == 1 && fsurf.refs == 1,
                          "R1-5 InitFromSurface self-pin hr=0x%lx called=%d refs=%ld",
                          (unsigned long)hr, fsurf.desc_called, (long)fsurf.refs);
                }
            }

            /* H15M-32: D3DViewportImpl::GetBackground / GetBackgroundDepth unprobed out-ptrs */
            typedef HRESULT (WINAPI *pCreateDev)(void *, DWORD, DWORD, void **);
            typedef HRESULT (WINAPI *pCreateFrame)(void *, void *, void **);
            typedef HRESULT (WINAPI *pCreateVP)(void *, void *, void *, DWORD, DWORD, DWORD, DWORD, void **);
            void *ddev = NULL, *cam = NULL, *vp = NULL;
            if (SUCCEEDED(((pCreateDev)vt1[14])(drm1, 64, 64, &ddev)) && ddev &&
                SUCCEEDED(((pCreateFrame)vt1[4])(drm1, NULL, &cam)) && cam &&
                SUCCEEDED(((pCreateVP)vt1[20])(drm1, ddev, cam, 0, 0, 64, 64, &vp)) && vp) {
                void **vpvt = *(void ***)vp;
                /* ID3DRMObject=0..10, ID3DRMViewport: 11..37, 38=GetDirect3DViewport */
                typedef HRESULT (WINAPI *pGetD3DVP)(void *, void **);
                void *d3dvp = NULL;
                hr = ((pGetD3DVP)vpvt[38])(vp, &d3dvp);
                CHECK(SUCCEEDED(hr) && d3dvp != NULL, "GetDirect3DViewport hr=0x%lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && d3dvp) {
                    void **dvpvt = *(void ***)d3dvp;
                    typedef HRESULT (WINAPI *pGetBg)(void *, DWORD *, BOOL *);
                    typedef HRESULT (WINAPI *pGetBgD)(void *, void **, BOOL *);
                    /* IDirect3DViewport: 0..2 IUnk, 3 Init, 4 GetVP, 5 SetVP, 6 Transform, 7 Light, 8 SetBg, 9 GetBg, 10 SetBgDepth, 11 GetBgDepth */
                    CHECK(((pGetBg)dvpvt[9])(d3dvp, (DWORD *)bad, (BOOL *)bad) == E_INVALIDARG,
                          "H15M-32 D3DViewport::GetBackground bad ptr");
                    CHECK(((pGetBgD)dvpvt[11])(d3dvp, (void **)bad, (BOOL *)bad) == E_INVALIDARG,
                          "H15M-32 D3DViewport::GetBackgroundDepth bad ptr");
                    ((pRel)dvpvt[2])(d3dvp);
                }
                ((pRel)vpvt[2])(vp);
            }
            if (cam) { void **cvt = *(void ***)cam; ((pRel)cvt[2])(cam); }
            if (ddev) { void **dvt = *(void ***)ddev; ((pRel)dvt[2])(ddev); }

            ((pRel)vt3[2])(drm3);
        }
        ((pRel)vt1[2])(drm1);
    }
    VirtualFree(base, 0, MEM_RELEASE);
}

/* ================================================================== DMUSIC (H15M-15, H15M-21, H15M-32, SIB-H15P4-1) */

static const GUID CLSID_DM_      = { 0x636b9f10, 0x0c7d, 0x11d1, { 0x95,0xb2,0x00,0x20,0xaf,0xdc,0x74,0x21 } };
static const GUID IID_IDM8_      = { 0x2d3629f7, 0x813d, 0x4939, { 0x85,0x08,0xf0,0x5c,0x6b,0x75,0xfd,0x97 } };
static const GUID CLSID_DMPerf_  = { 0xd2ac2881, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID IID_IDMPerf8_  = { 0x679c4137, 0xc62e, 0x4147, { 0xb2,0xb4,0x9d,0x56,0x9a,0xcb,0x25,0x4c } };
static const GUID CLSID_DMSynth_ = { 0x58c2b4d0, 0x46e7, 0x11d1, { 0x89,0xac,0x00,0xa0,0xc9,0x05,0x41,0x29 } };
static const GUID IID_IDMSynth8_ = { 0x53cab625, 0x2711, 0x4c9f, { 0x9d,0xe7,0x1b,0x7f,0x92,0x5f,0x6f,0xc8 } };
static const GUID IID_IDMPortDl_ = { 0xd2ac287a, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID IID_IDMAudioPath_ = { 0xc87631f5, 0x23be, 0x4986, { 0x88,0x36,0x05,0x83,0x2f,0xcc,0x48,0xf9 } };
static const GUID IID_IDMSeg8_   = { 0xc6784488, 0x41a3, 0x418f, { 0xaa,0x15,0xb3,0x50,0x93,0xba,0x42,0xd4 } };
static const GUID CLSID_DMSeg_   = { 0xd2ac2882, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID CLSID_DMSong_  = { 0xaed5f0a5, 0xd972, 0x483d, { 0xa3,0x84,0x64,0x9d,0xfe,0xb9,0xc1,0x81 } };
static const GUID IID_IPersistStream_T = { 0x00000109, 0x0000, 0x0000, { 0xc0,0,0,0,0,0,0,0x46 } };

typedef struct {
    DWORD dwSize, dwFlags;
    GUID guidBufferFormat;
    DWORD cbBuffer;
} DMUS_BUFFERDESC_T;

typedef struct {
    DWORD dwSize, dwValidParams, dwVoices, dwChannelGroups, dwAudioChannels, dwSampleRate, dwEffectFlags, fShare;
    GUID guidAudioGroup;
    DWORD dwFeatures;
} DMUS_PORTPARAMS8_T;

typedef struct {
    DWORD dwSize;
    DWORD _pad0;
    int64_t rtTime;
    LONG mtTime;
    DWORD dwFlags;
    DWORD dwPChannel;
    DWORD dwVirtualTrackID;
    void *pTool;
    void *pGraph;
    DWORD dwType;
    DWORD dwVoiceID;
    DWORD dwGroupID;
    void *punkUser;
} DMUS_PMSG_T;

/* Fake IDirectMusicTool8 that unmaps pPMSG and returns DMUS_S_REQUEUE */
typedef struct {
    void **vtbl;
    LONG refs;
    int called;
} FakeDmTool;
static HRESULT WINAPI ftool_QI(FakeDmTool *t, const GUID *r, void **o) { (void)t;(void)r; *o=NULL; return E_NOINTERFACE; }
static ULONG WINAPI ftool_AddRef(FakeDmTool *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG WINAPI ftool_Release(FakeDmTool *t) { return (ULONG)InterlockedDecrement(&t->refs); }
static HRESULT WINAPI ftool_Init(FakeDmTool *t, void *g) { (void)t;(void)g; return S_OK; }
static HRESULT WINAPI ftool_GetMsgDeliveryType(FakeDmTool *t, void *p) { (void)t;(void)p; return S_OK; }
static HRESULT WINAPI ftool_GetMediaTypeArraySize(FakeDmTool *t, DWORD *s) { (void)t; if(s)*s=0; return S_OK; }
static HRESULT WINAPI ftool_GetMediaTypes(FakeDmTool *t, DWORD **a, DWORD n) { (void)t;(void)a;(void)n; return S_OK; }
static HRESULT WINAPI ftool_ProcessPMsg(FakeDmTool *t, void *perf, DMUS_PMSG_T *pmsg)
{
    (void)perf;
    t->called++;
    VirtualFree(pmsg, 0, MEM_RELEASE);
    return 0x08781200; /* DMUS_S_REQUEUE */
}
static HRESULT WINAPI ftool_Flush(FakeDmTool *t, void *p, void *m, int64_t rt) { (void)t;(void)p;(void)m;(void)rt; return S_OK; }
static void *g_ftool_vtbl[] = {
    (void*)ftool_QI, (void*)ftool_AddRef, (void*)ftool_Release,
    (void*)ftool_Init, (void*)ftool_GetMsgDeliveryType, (void*)ftool_GetMediaTypeArraySize,
    (void*)ftool_GetMediaTypes, (void*)ftool_ProcessPMsg, (void*)ftool_Flush
};

/* Fake IDirectMusicSegment8 that releases perf inside GetRepeats */
typedef struct {
    void **vtbl;
    LONG refs;
    void *perf_to_rel;
} FakeDmSeg;
static HRESULT WINAPI fseg_QI(FakeDmSeg *s, const GUID *r, void **o) {
    if (memcmp(r, &IID_IDMSeg8_, sizeof(GUID)) == 0) { InterlockedIncrement(&s->refs); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fseg_AddRef(FakeDmSeg *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI fseg_Release(FakeDmSeg *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI fseg_GetLen(FakeDmSeg *s, LONG *l) { (void)s; if (l) *l = 100; return S_OK; }
static HRESULT WINAPI fseg_SetLen(FakeDmSeg *s, LONG l) { (void)s;(void)l; return S_OK; }
static HRESULT WINAPI fseg_GetRepeats(FakeDmSeg *s, DWORD *r)
{
    if (r) *r = 0;
    if (s->perf_to_rel) {
        void *p = s->perf_to_rel;
        s->perf_to_rel = NULL;
        typedef ULONG (WINAPI *pRel)(void *);
        void **vt = *(void ***)p;
        ((pRel)vt[2])(p);
    }
    return S_OK;
}
static HRESULT WINAPI fseg_InitPlay(FakeDmSeg *s, void **pp, void *perf, DWORD fl) { (void)s;(void)pp;(void)perf;(void)fl; return E_NOTIMPL; }
static HRESULT WINAPI fseg_GetStartPt(FakeDmSeg *s, LONG *p) { (void)s; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI fseg_Stub0(FakeDmSeg *s) { (void)s; return E_NOTIMPL; }
static void *g_fseg_vtbl[32];

/* Fake IStream for save_stream H15M-21 check */
typedef struct {
    void **vtbl;
    LONG refs;
    int read_pos;
    int writes;
    int bad_addr;
} FakeIStream;
static HRESULT WINAPI fistm_QI(FakeIStream *s, const GUID *r, void **o) { (void)s;(void)r; *o=NULL; return E_NOINTERFACE; }
static ULONG WINAPI fistm_AddRef(FakeIStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI fistm_Release(FakeIStream *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI fistm_Read(FakeIStream *s, void *pv, ULONG cb, ULONG *r)
{
    static const BYTE riff_dmsg[12] = { 'R','I','F','F', 4,0,0,0, 'D','M','S','G' };
    int rem = (int)sizeof(riff_dmsg) - s->read_pos;
    if (rem <= 0) { if (r) *r = 0; return S_FALSE; }
    ULONG n = cb < (ULONG)rem ? cb : (ULONG)rem;
    memcpy(pv, riff_dmsg + s->read_pos, n);
    s->read_pos += (int)n;
    if (r) *r = n;
    return S_OK;
}
static HRESULT WINAPI fistm_Write(FakeIStream *s, const void *pv, ULONG cb, ULONG *w)
{
    s->writes++;
    if (sizeof(void *) == 4 && ((uintptr_t)pv >= 0x80000000u || (uintptr_t)w >= 0x80000000u))
        s->bad_addr = 1;
    if (w) *w = cb;
    return S_OK;
}
static void *g_fistm_vtbl[] = { (void*)fistm_QI, (void*)fistm_AddRef, (void*)fistm_Release, (void*)fistm_Read, (void*)fistm_Write };

static void test_dmusic(void)
{
    typedef HRESULT (WINAPI *pCoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
    HMODULE hole = LoadLibraryA("ole32.dll");
    pCoCreateInstance fnCoCreate = (pCoCreateInstance)(void *)GetProcAddress(hole, "CoCreateInstance");
    if (!fnCoCreate) return;

    void *base = NULL;
    BYTE *guard_pair = (BYTE *)alloc_guard_pair(&base);
    if (!guard_pair) return;

    for (int i = 0; i < 32; i++) g_fseg_vtbl[i] = (void *)fseg_Stub0;
    g_fseg_vtbl[0] = (void *)fseg_QI;
    g_fseg_vtbl[1] = (void *)fseg_AddRef;
    g_fseg_vtbl[2] = (void *)fseg_Release;
    g_fseg_vtbl[3] = (void *)fseg_GetLen;
    g_fseg_vtbl[4] = (void *)fseg_SetLen;
    g_fseg_vtbl[5] = (void *)fseg_GetRepeats;
    g_fseg_vtbl[13] = (void *)fseg_InitPlay;
    g_fseg_vtbl[22] = (void *)fseg_GetStartPt;

    /* H15M-15 (1): DirectMusicSynthObj::Unload non-callable lpFreeHandle */
    void *synth = NULL;
    HRESULT hr = fnCoCreate(&CLSID_DMSynth_, NULL, 1, &IID_IDMSynth8_, &synth);
    CHECK(SUCCEEDED(hr) && synth != NULL, "CoCreate DirectMusicSynth hr=0x%lx", (unsigned long)hr);
    if (synth) {
        void **svt = *(void ***)synth;
        typedef HRESULT (WINAPI *pOpen)(void *, void *);
        typedef HRESULT (WINAPI *pDownload)(void *, HANDLE *, void *, BOOL *);
        typedef HRESULT (WINAPI *pUnload)(void *, HANDLE, void *, HANDLE);
        typedef ULONG (WINAPI *pRel)(void *);
        /* IDirectMusicSynth: 3 Open, 4 Close, 5 SetNumChannelGroups, 6 Download, 7 Unload */
        hr = ((pOpen)svt[3])(synth, NULL);
        CHECK(SUCCEEDED(hr), "Synth::Open hr=0x%lx", (unsigned long)hr);
        HANDLE hdl = NULL;
        BOOL bfree = FALSE;
        DWORD dummy_dl = 1;
        hr = ((pDownload)svt[6])(synth, &hdl, &dummy_dl, &bfree);
        CHECK(SUCCEEDED(hr) && hdl != NULL, "Synth::Download hr=0x%lx", (unsigned long)hr);
        if (hdl) {
            hr = ((pUnload)svt[7])(synth, hdl, (void *)(uintptr_t)0x1234, NULL);
            CHECK(hr == E_INVALIDARG, "H15M-15 Synth::Unload NX callback got 0x%lx", (unsigned long)hr);
            hr = ((pUnload)svt[7])(synth, hdl, NULL, NULL);
            CHECK(SUCCEEDED(hr), "Synth::Unload cleanup hr=0x%lx", (unsigned long)hr);
        }
        ((pRel)svt[2])(synth);
    }

    /* H15M-15 (2) + H15M-21: DirectMusicBufferObj + DirectMusicDownloadObj + download_buffer vtable probe */
    void *dm = NULL;
    hr = fnCoCreate(&CLSID_DM_, NULL, 1, &IID_IDM8_, &dm);
    CHECK(SUCCEEDED(hr) && dm != NULL, "CoCreate DirectMusic8 hr=0x%lx", (unsigned long)hr);
    if (dm) {
        void **dvt = *(void ***)dm;
        typedef HRESULT (WINAPI *pCreateBuf)(void *, DMUS_BUFFERDESC_T *, void **, void *);
        typedef HRESULT (WINAPI *pCreatePort)(void *, const GUID *, DMUS_PORTPARAMS8_T *, void **, void *);
        typedef HRESULT (WINAPI *pSetDS)(void *, void *, HWND);
        typedef ULONG (WINAPI *pRel)(void *);
        typedef HRESULT (WINAPI *pQI)(void *, const GUID *, void **);

        /* IDirectMusic8::SetDirectSound (slot 11) must be called before CreatePort */
        hr = ((pSetDS)dvt[11])(dm, NULL, NULL);
        CHECK(SUCCEEDED(hr), "DirectMusic8::SetDirectSound hr=0x%lx", (unsigned long)hr);

        DMUS_BUFFERDESC_T bd;
        memset(&bd, 0, sizeof(bd));
        bd.dwSize = sizeof(bd);
        bd.cbBuffer = 1024;
        void *mbuf = NULL;
        /* IDirectMusic8: 3 EnumPort, 4 CreateMusicBuffer, 5 CreatePort */
        hr = ((pCreateBuf)dvt[4])(dm, &bd, &mbuf, NULL);
        CHECK(SUCCEEDED(hr) && mbuf != NULL, "CreateMusicBuffer hr=0x%lx", (unsigned long)hr);
        if (mbuf) {
            void **bvt = *(void ***)mbuf;
            typedef HRESULT (WINAPI *pGetRaw)(void *, BYTE **);
            BYTE *raw = NULL;
            /* IDirectMusicBuffer: 3 Flush, 4 TotalTime, 5 PackStruct, 6 PackUnstruct, 7 ResetRead, 8 GetNext, 9 GetRawBufferPtr */
            hr = ((pGetRaw)bvt[9])(mbuf, &raw);
            CHECK(SUCCEEDED(hr) && raw != NULL, "GetRawBufferPtr hr=0x%lx", (unsigned long)hr);
            if (sizeof(void *) == 4) {
                CHECK((uintptr_t)raw < 0x80000000u, "H15M-21 i386 DMBuffer raw=0x%Ix >= 2GiB", (uintptr_t)raw);
            }
            ((pRel)bvt[2])(mbuf);
        }

        DMUS_PORTPARAMS8_T pp;
        memset(&pp, 0, sizeof(pp));
        pp.dwSize = sizeof(pp);
        void *port = NULL;
        hr = ((pCreatePort)dvt[5])(dm, &CLSID_DMSynth_, &pp, &port, NULL);
        CHECK(SUCCEEDED(hr) && port != NULL, "CreatePort hr=0x%lx", (unsigned long)hr);
        if (port) {
            void **pvt = *(void ***)port;
            void *pdl = NULL;
            hr = ((pQI)pvt[0])(port, &IID_IDMPortDl_, &pdl);
            CHECK(SUCCEEDED(hr) && pdl != NULL, "QI IDirectMusicPortDownload hr=0x%lx", (unsigned long)hr);
            if (pdl) {
                void **dlvt = *(void ***)pdl;
                /* IDirectMusicPortDownload: 3 GetBuffer, 4 AllocateBuffer, 5 GetDLId, 6 GetAppend, 7 Download, 8 Unload */
                typedef HRESULT (WINAPI *pAllocBuf)(void *, DWORD, void **);
                typedef HRESULT (WINAPI *pDl)(void *, void *);
                void *dlobj = NULL;
                hr = ((pAllocBuf)dlvt[4])(pdl, 256, &dlobj);
                CHECK(SUCCEEDED(hr) && dlobj != NULL, "AllocateBuffer hr=0x%lx", (unsigned long)hr);
                if (dlobj) {
                    void **dovt = *(void ***)dlobj;
                    typedef HRESULT (WINAPI *pGetBuf)(void *, void **, DWORD *);
                    void *dbuf = NULL; DWORD dsz = 0;
                    hr = ((pGetBuf)dovt[3])(dlobj, &dbuf, &dsz);
                    CHECK(SUCCEEDED(hr) && dbuf != NULL && dsz == 256, "Download::GetBuffer hr=0x%lx", (unsigned long)hr);
                    if (sizeof(void *) == 4) {
                        CHECK((uintptr_t)dbuf < 0x80000000u, "H15M-21 i386 DMDownload buf=0x%Ix >= 2GiB", (uintptr_t)dbuf);
                    }
                    ((pRel)dovt[2])(dlobj);
                }
                /* H15M-15: download_buffer with non-callable GetBuffer vtable slot */
                void *bad_vt[8] = { 0 };
                bad_vt[3] = (void *)(uintptr_t)0x1234;
                void *bad_dl = (void *)bad_vt;
                hr = ((pDl)dlvt[7])(pdl, &bad_dl);
                CHECK(hr == E_POINTER, "H15M-15 download_buffer NX vtable got 0x%lx", (unsigned long)hr);
                ((pRel)dlvt[2])(pdl);
            }
            ((pRel)pvt[2])(port);
        }
        ((pRel)dvt[2])(dm);
    }

#if !defined(_WIN64)
    /* dmime.dll (DirectMusicPerformance, DirectMusicSegment, AudioPath) is 32-bit only on Win11 */
    /* H15M-15 (3): SendPMsg post-callback unprobed pPMSG + SIB-H15P4-1 spoofed AudioPath vtable */
    void *perf = NULL;
    hr = fnCoCreate(&CLSID_DMPerf_, NULL, 1, &IID_IDMPerf8_, &perf);
    CHECK(SUCCEEDED(hr) && perf != NULL, "CoCreate DMPerformance8 hr=0x%lx", (unsigned long)hr);
    if (perf) {
        void **pvt = *(void ***)perf;
        typedef HRESULT (WINAPI *pInitAudio)(void *, void **, void **, HWND, DWORD, DWORD, DWORD, void *);
        typedef HRESULT (WINAPI *pSendPMsg)(void *, DMUS_PMSG_T *);
        typedef HRESULT (WINAPI *pCreateStdAP)(void *, DWORD, DWORD, BOOL, void **);
        typedef HRESULT (WINAPI *pSetDefAP)(void *, void *);
        typedef HRESULT (WINAPI *pPlaySegEx)(void *, void *, WCHAR *, void *, DWORD, int64_t, void **, void *, void *);
        typedef HRESULT (WINAPI *pCloseDown)(void *);
        typedef ULONG (WINAPI *pRel)(void *);

        /* IDirectMusicPerformance8 vtable: 3 Init, 4 PlaySegment, 11 SendPMsg, 38 CloseDown, 44 InitAudio, 49 CreateStandardAudioPath, 50 SetDefaultAudioPath */
        hr = ((pInitAudio)pvt[44])(perf, NULL, NULL, NULL, 1 /* DMUS_APATH_SHARED_STEREOPLUSREVERB */, 16, 0, NULL);
        CHECK(SUCCEEDED(hr), "DMPerf8::InitAudio hr=0x%lx", (unsigned long)hr);

        /* H15M-15: SendPMsg with tool that unmaps pPMSG and returns DMUS_S_REQUEUE */
        DMUS_PMSG_T *gmsg = (DMUS_PMSG_T *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (gmsg) {
            FakeDmTool tool = { g_ftool_vtbl, 1, 0 };
            gmsg->dwSize = sizeof(DMUS_PMSG_T);
            gmsg->dwFlags = 1 /* DMUS_PMSGF_REFTIME */;
            gmsg->pTool = &tool;
            hr = ((pSendPMsg)pvt[11])(perf, gmsg);
            CHECK(SUCCEEDED(hr) && tool.called == 1, "H15M-15 SendPMsg unmapped pPMSG hr=0x%lx called=%d", (unsigned long)hr, tool.called);
        }

        /* SIB-H15P4-1: spoofed AudioPath vtable placed right before guard page */
        void *real_ap = NULL;
        hr = ((pCreateStdAP)pvt[49])(perf, 1, 16, TRUE, &real_ap);
        CHECK(SUCCEEDED(hr) && real_ap != NULL, "CreateStandardAudioPath hr=0x%lx", (unsigned long)hr);
        if (real_ap) {
            void *real_vt = *(void **)real_ap;
            BYTE *sp_raw = guard_pair + 4096 - 64; /* room for vtbl + refs_ + DmObjectCore partial, mtx_ is past +64 in guard page! */
            memset(sp_raw, 0, 64);
            *(void **)sp_raw = real_vt;
            *(DWORD *)(sp_raw + sizeof(void *)) = 100; /* refs_ */
            hr = ((pSetDefAP)pvt[50])(perf, sp_raw);
            CHECK(SUCCEEDED(hr), "SIB-H15P4-1 SetDefaultAudioPath(spoof) hr=0x%lx", (unsigned long)hr);
            /* Trigger playback so safe_volume_of(default_ap_) runs on player thread! */
            void *seg = NULL;
            if (SUCCEEDED(fnCoCreate(&CLSID_DMSeg_, NULL, 1, &IID_IDMSeg8_, &seg)) && seg) {
                typedef HRESULT (WINAPI *pPlaySeg)(void *, void *, DWORD, int64_t, void **);
                ((pPlaySeg)pvt[4])(perf, seg, 0, 0, NULL);
                Sleep(30);
                void **sgvt = *(void ***)seg;
                ((pRel)sgvt[2])(seg);
            }
            /* Restore real_ap before CloseDown so Release doesn't touch spoof_ap's dtor */
            ((pSetDefAP)pvt[50])(perf, real_ap);
            void **apvt = *(void ***)real_ap;
            ((pRel)apvt[2])(real_ap);
        }

        ((pCloseDown)pvt[38])(perf);
        ((pRel)pvt[2])(perf);
    }

    /* H15M-15 (4): PlaySegment self-pin UAF */
    void *perf2 = NULL;
    hr = fnCoCreate(&CLSID_DMPerf_, NULL, 1, &IID_IDMPerf8_, &perf2);
    if (SUCCEEDED(hr) && perf2) {
        void **pvt = *(void ***)perf2;
        typedef HRESULT (WINAPI *pInit)(void *, void **, void *, HWND);
        typedef HRESULT (WINAPI *pPlaySeg)(void *, void *, DWORD, int64_t, void **);
        hr = ((pInit)pvt[3])(perf2, NULL, NULL, NULL);
        CHECK(SUCCEEDED(hr), "DMPerf8 #2 Init hr=0x%lx", (unsigned long)hr);
        FakeDmSeg fseg = { g_fseg_vtbl, 1, perf2 };
        /* perf2's only caller ref is dropped inside fseg.GetRepeats(); PlaySegment must self-pin perf2! */
        hr = ((pPlaySeg)pvt[4])(perf2, &fseg, 0, 0, NULL);
        CHECK(SUCCEEDED(hr), "H15M-15 PlaySegment self-pin hr=0x%lx", (unsigned long)hr);
    }

    /* H15M-21: save_stream passes guest-addressable buffer (<2GiB on i386) */
    void *ps = NULL;
    hr = fnCoCreate(&CLSID_DMSong_, NULL, 1, &IID_IPersistStream_T, &ps);
    CHECK(SUCCEEDED(hr) && ps != NULL, "CoCreate DMSong IPersistStream hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ps) {
        void **psvt = *(void ***)ps;
        typedef HRESULT (WINAPI *pLoad)(void *, void *);
        typedef HRESULT (WINAPI *pSave)(void *, void *, BOOL);
        typedef ULONG (WINAPI *pRel)(void *);
        FakeIStream fistm = { g_fistm_vtbl, 1, 0, 0, 0 };
        hr = ((pLoad)psvt[5])(ps, &fistm);
        CHECK(SUCCEEDED(hr), "H15M-21 IPersistStream::Load hr=0x%lx", (unsigned long)hr);
        hr = ((pSave)psvt[6])(ps, &fistm, FALSE);
        CHECK(SUCCEEDED(hr) && fistm.writes >= 1 && fistm.bad_addr == 0,
              "H15M-21 save_stream hr=0x%lx writes=%d bad_addr=%d", (unsigned long)hr, fistm.writes, fistm.bad_addr);
        ((pRel)psvt[2])(ps);
    }
#endif

    VirtualFree(base, 0, MEM_RELEASE);
}

int main(int argc, char **argv)
{
    g_main_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    typedef HRESULT (WINAPI *pCoInit)(void *, DWORD);
    typedef void (WINAPI *pCoUninit)(void);
    HMODULE hole = LoadLibraryA("ole32.dll");
    pCoInit fnCoInit = (pCoInit)(void *)GetProcAddress(hole, "CoInitializeEx");
    pCoUninit fnCoUninit = (pCoUninit)(void *)GetProcAddress(hole, "CoUninitialize");
    if (fnCoInit) fnCoInit(NULL, 0);

    const char *only = (argc > 1) ? argv[1] : NULL;
    if (!only || strcmp(only, "acm") == 0)    test_acm();
    if (!only || strcmp(only, "dplay") == 0)  test_dplay();
    if (!only || strcmp(only, "vfw") == 0)    test_vfw();
    if (!only || strcmp(only, "avi") == 0)    test_avi();
    if (!only || strcmp(only, "d3drm") == 0)  test_d3drm();
    if (!only || strcmp(only, "dmusic") == 0) test_dmusic();

    if (fnCoUninit) fnCoUninit();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail) {
        printf("FAILED (%d / %d checks)\n", g_fail, g_checks);
        return 1;
    }
    printf("TEST_H15M_MED_1440 OK (%d checks)\n", g_checks);
    return 0;
}
