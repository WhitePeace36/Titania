/*
 * Focused dual-arch regression test for Bug Hunt 87 Domain 1 (w-h87-p1-dlk1):
 *   - H87-DLK-01: p2_launcher_ui_classes.cpp (ObjectCollection, ACLMulti, NewMenu, TxtPreviewHandler)
 *     destroy(void *) re-arming UnwindUndo & delete-before-unpin zero-leak.
 *   - H87-DLK-02 + H87-WSI-03: mfplat.cpp Collection::RemoveAllElements re-arming drain_slots;
 *     MFInitMediaTypeFromWaveFormatEx 0xFFFE cbSize < 22 rejection & unreadable extra bytes rejection.
 *   - H87-DLK-03: mfsession.cpp NamedPropertyStore PropBox::unpin + destroy(void *) re-arming zero-leak.
 *   - H87-DLK-05: dshow_classes.cpp TimelineMtBox::unpin + AMTimelineObjImpl::destroy + AddGroup SEH zero-leak.
 *   - H87-DLK-08: uiautomation.cpp UiaEventSub::release handler guard across provider release + uia_release_subs.
 *   - H87-DLK-09: msxml.cpp EnumConnImpl::destroy re-arming + XSLTemplate::Release delete-before-Release.
 *   - H87-DLK-11: qedit.cpp Grabber::destroy want_+cb_ unwind zero-leak; oleclip.cpp ClipData::Release delete-before-unpin.
 *   - H87-DLK-12: wic_codecs.cpp FrameEncodeBlockWriter::InitializeFromBlockReader re-arming drain_writers.
 *   - x86_64 XMM6-15 callee-saved preservation across target COM/Win32 calls.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <ocidl.h>
#include <wincodec.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        fprintf(stderr, "FAIL line %d: %s: ", __LINE__, #c); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

#define H87_EXC_CODE 0xE0000087u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;
static LONG CALLBACK h87_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != H87_EXC_CODE)
        return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid || !InterlockedCompareExchange(&g_seh_armed, 0, 0))
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedExchange(&g_seh_armed, 0);
    longjmp(g_seh_jb, 1);
}

#define RUN_EXPECT_UNWIND(stmt, tag) do { \
    PVOID _vh = AddVectoredExceptionHandler(1, h87_veh); \
    g_seh_tid = GetCurrentThreadId(); \
    volatile int _caught = 0; \
    if (setjmp(g_seh_jb) == 0) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
        InterlockedExchange(&g_seh_armed, 0); \
    } else { \
        _caught = 1; \
    } \
    RemoveVectoredExceptionHandler(_vh); \
    CHECK(_caught == 1, "%s: expected SEH unwind", tag); \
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
#define XMM_GUARD(stmt, tag) do { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s); stmt; CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); } while (0)
#else
#define XMM_GUARD(stmt, tag) do { stmt; (void)(tag); } while (0)
#endif

static inline HRESULT com_qi(void *p, const GUID *iid, void **out)
{
    return ((HRESULT (WINAPI *)(void *, const GUID *, void **))(*(void ***)p)[0])(p, iid, out);
}
static inline ULONG com_rel(void *p)
{
    return ((ULONG (WINAPI *)(void *))(*(void ***)p)[2])(p);
}

/* Generic throwing COM mock (16 stub slots so any COM slot probe succeeds) */
typedef struct ThrowUnk {
    void **vtbl;
    LONG refs;
    int throw_release;
    int throw_slot3;
    int accept_all_qi;
    GUID extra_iid;
} ThrowUnk;

static HRESULT WINAPI tu_qi(void *s, const GUID *iid, void **out)
{
    ThrowUnk *u = (ThrowUnk *)s;
    if (!out) return E_POINTER;
    if (u->accept_all_qi || IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &u->extra_iid)) {
        InterlockedIncrement(&u->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tu_ar(void *s) { return (ULONG)InterlockedIncrement(&((ThrowUnk *)s)->refs); }
static ULONG WINAPI tu_rl(void *s)
{
    ThrowUnk *u = (ThrowUnk *)s;
    ULONG r = (ULONG)InterlockedDecrement(&u->refs);
    if (u->throw_release) {
        u->throw_release = 0;
        RaiseException(H87_EXC_CODE, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI tu_slot3(void *s, void *a)
{
    ThrowUnk *u = (ThrowUnk *)s;
    (void)a;
    if (u->throw_slot3) {
        u->throw_slot3 = 0;
        RaiseException(H87_EXC_CODE, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI tu_ok(void *s) { (void)s; return S_OK; }
static void *g_tu_vtbl[16] = {
    (void *)tu_qi, (void *)tu_ar, (void *)tu_rl,
    (void *)tu_slot3, (void *)tu_ok, (void *)tu_ok, (void *)tu_ok, (void *)tu_ok,
    (void *)tu_ok, (void *)tu_ok, (void *)tu_ok, (void *)tu_ok,
    (void *)tu_ok, (void *)tu_ok, (void *)tu_ok, (void *)tu_ok
};

static void tu_init(ThrowUnk *u, int accept_all)
{
    memset(u, 0, sizeof(*u));
    u->vtbl = g_tu_vtbl;
    u->refs = 1;
    u->accept_all_qi = accept_all;
}

/* ============================================================================
 * 1. H87-DLK-02 & H87-WSI-03: mfplat Collection::RemoveAllElements + WFX
 * ============================================================================ */
#pragma pack(push, 1)
typedef struct WFX_TEST {
    WORD wFormatTag, nChannels;
    DWORD nSamplesPerSec, nAvgBytesPerSec;
    WORD nBlockAlign, wBitsPerSample, cbSize;
} WFX_TEST;
typedef struct WFEXT_TEST {
    WFX_TEST Format;
    WORD wValidBitsPerSample;
    DWORD dwChannelMask;
    GUID SubFormat;
} WFEXT_TEST;
#pragma pack(pop)

static const GUID kSubFormatPcm = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };

static void test_mfplat_dlk02_wsi03(void)
{
    HMODULE mod = LoadLibraryA("mfplat.dll");
    CHECK(mod != NULL, "LoadLibrary(mfplat.dll)");
    if (!mod) return;

    typedef HRESULT (WINAPI *fn_MFCreateCollection)(void **);
    typedef HRESULT (WINAPI *fn_MFCreateMediaType)(void **);
    typedef HRESULT (WINAPI *fn_MFInitMTFromWfx)(void *, const void *, UINT);
    fn_MFCreateCollection pCreateCol = (fn_MFCreateCollection)(void *)GetProcAddress(mod, "MFCreateCollection");
    fn_MFCreateMediaType pCreateMT = (fn_MFCreateMediaType)(void *)GetProcAddress(mod, "MFCreateMediaType");
    fn_MFInitMTFromWfx pInitWfx = (fn_MFInitMTFromWfx)(void *)GetProcAddress(mod, "MFInitMediaTypeFromWaveFormatEx");
    CHECK(pCreateCol && pCreateMT && pInitWfx, "mfplat exports missing");
    if (!pCreateCol || !pCreateMT || !pInitWfx) return;

    /* H87-DLK-02: RemoveAllElements SEH unwind in element #1 -> all 3 elements zero-leak */
    void *col = NULL;
    HRESULT hr = E_FAIL;
    XMM_GUARD(hr = pCreateCol(&col), "MFCreateCollection");
    CHECK(hr == S_OK && col, "MFCreateCollection hr=0x%08lx", (unsigned long)hr);
    if (col) {
        typedef HRESULT (WINAPI *fn_AddEl)(void *, void *);
        typedef HRESULT (WINAPI *fn_RemAll)(void *);
        typedef HRESULT (WINAPI *fn_GetCnt)(void *, DWORD *);
        fn_GetCnt pGetCnt = (fn_GetCnt)(*(void ***)col)[3];
        fn_AddEl pAddEl = (fn_AddEl)(*(void ***)col)[5];
        fn_RemAll pRemAll = (fn_RemAll)(*(void ***)col)[8];

        ThrowUnk e0, e1, e2;
        tu_init(&e0, 0); tu_init(&e1, 0); tu_init(&e2, 0);
        CHECK(pAddEl(col, &e0) == S_OK && e0.refs == 2, "AddElement e0");
        CHECK(pAddEl(col, &e1) == S_OK && e1.refs == 2, "AddElement e1");
        CHECK(pAddEl(col, &e2) == S_OK && e2.refs == 2, "AddElement e2");

        e1.throw_release = 1;
        RUN_EXPECT_UNWIND((void)pRemAll(col), "IMFCollection::RemoveAllElements SEH");
        CHECK(e0.refs == 1 && e1.refs == 1 && e2.refs == 1,
              "RemoveAllElements SEH zero-leak: e0=%ld e1=%ld e2=%ld",
              (long)e0.refs, (long)e1.refs, (long)e2.refs);
        DWORD cnt = 99;
        CHECK(pGetCnt(col, &cnt) == S_OK && cnt == 0, "RemoveAllElements count=%lu", (unsigned long)cnt);
        com_rel(col);
    }

    /* H87-WSI-03: 0xFFFE cbSize < 22 rejection & unreadable trailing extra bytes rejection */
    void *mt = NULL;
    hr = pCreateMT(&mt);
    CHECK(hr == S_OK && mt, "MFCreateMediaType hr=0x%08lx", (unsigned long)hr);
    if (mt) {
        WFEXT_TEST wf;
        memset(&wf, 0, sizeof(wf));
        wf.Format.wFormatTag = 0xFFFE;
        wf.Format.nChannels = 2;
        wf.Format.nSamplesPerSec = 48000;
        wf.Format.nAvgBytesPerSec = 192000;
        wf.Format.nBlockAlign = 4;
        wf.Format.wBitsPerSample = 16;
        wf.wValidBitsPerSample = 16;
        wf.dwChannelMask = 3;
        wf.SubFormat = kSubFormatPcm;

        wf.Format.cbSize = 0;
        XMM_GUARD(hr = pInitWfx(mt, &wf, sizeof(wf)), "MFInitMediaTypeFromWaveFormatEx 0xFFFE cb=0");
        CHECK(hr == E_INVALIDARG, "0xFFFE cbSize=0 expected E_INVALIDARG got 0x%08lx", (unsigned long)hr);

        wf.Format.cbSize = 21;
        hr = pInitWfx(mt, &wf, sizeof(wf));
        CHECK(hr == E_INVALIDARG, "0xFFFE cbSize=21 expected E_INVALIDARG got 0x%08lx", (unsigned long)hr);

        wf.Format.cbSize = 22;
        XMM_GUARD(hr = pInitWfx(mt, &wf, sizeof(wf)), "MFInitMediaTypeFromWaveFormatEx 0xFFFE cb=22");
        CHECK(hr == S_OK, "0xFFFE cbSize=22 expected S_OK got 0x%08lx", (unsigned long)hr);

        /* Non-extensible with cbSize=16 straddling into a NOACCESS page -> E_INVALIDARG */
        BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(pages != NULL, "VirtualAlloc guard pages");
        if (pages) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS");
            WFX_TEST *straddle = (WFX_TEST *)(pages + 4096 - sizeof(WFX_TEST));
            memset(straddle, 0, sizeof(*straddle));
            straddle->wFormatTag = 1;
            straddle->nChannels = 2;
            straddle->nSamplesPerSec = 44100;
            straddle->nAvgBytesPerSec = 176400;
            straddle->nBlockAlign = 4;
            straddle->wBitsPerSample = 16;
            straddle->cbSize = 16;
            hr = pInitWfx(mt, straddle, sizeof(WFX_TEST) + 16);
            CHECK(hr == E_INVALIDARG, "unreadable cbSize extra bytes expected E_INVALIDARG got 0x%08lx", (unsigned long)hr);
            VirtualFree(pages, 0, MEM_RELEASE);
        }
        com_rel(mt);
    }
}

/* ============================================================================
 * 2. H87-DLK-03: mfsession NamedPropertyStore PropBox + destroy re-arming
 * ============================================================================ */
typedef struct PROPVAR_TEST {
    USHORT vt, r1, r2, r3;
    union {
        void *punkVal;
        ULONGLONG raw;
    };
#ifdef __x86_64__
    ULONGLONG pad;
#endif
} PROPVAR_TEST;

static void test_mfsession_dlk03(void)
{
    HMODULE mod = LoadLibraryA("mf.dll");
    CHECK(mod != NULL, "LoadLibrary(mf.dll)");
    if (!mod) return;

    typedef HRESULT (WINAPI *fn_CreateNPS)(void **);
    fn_CreateNPS pCreateNPS = (fn_CreateNPS)(void *)GetProcAddress(mod, "CreateNamedPropertyStore");
    CHECK(pCreateNPS != NULL, "GetProcAddress(CreateNamedPropertyStore)");
    if (!pCreateNPS) return;

    void *nps = NULL;
    HRESULT hr = E_FAIL;
    XMM_GUARD(hr = pCreateNPS(&nps), "CreateNamedPropertyStore");
    CHECK(hr == S_OK && nps, "CreateNamedPropertyStore hr=0x%08lx", (unsigned long)hr);
    if (!nps) return;

    typedef HRESULT (WINAPI *fn_SetNamed)(void *, const WCHAR *, const PROPVAR_TEST *);
    fn_SetNamed pSet = (fn_SetNamed)(*(void ***)nps)[4];

    ThrowUnk p0, p1, p2;
    tu_init(&p0, 0); tu_init(&p1, 0); tu_init(&p2, 0);
    PROPVAR_TEST pv;
    memset(&pv, 0, sizeof(pv));
    pv.vt = VT_UNKNOWN;
    pv.punkVal = &p0; CHECK(pSet(nps, L"k0", &pv) == S_OK && p0.refs == 2, "SetNamedValue k0 refs=%ld", (long)p0.refs);
    pv.punkVal = &p1; CHECK(pSet(nps, L"k1", &pv) == S_OK && p1.refs == 2, "SetNamedValue k1 refs=%ld", (long)p1.refs);
    pv.punkVal = &p2; CHECK(pSet(nps, L"k2", &pv) == S_OK && p2.refs == 2, "SetNamedValue k2 refs=%ld", (long)p2.refs);

    p1.throw_release = 1;
    RUN_EXPECT_UNWIND((void)com_rel(nps), "NamedPropertyStore::Release SEH");
    CHECK(p0.refs == 1 && p1.refs == 1 && p2.refs == 1,
          "NamedPropertyStore SEH zero-leak: p0=%ld p1=%ld p2=%ld",
          (long)p0.refs, (long)p1.refs, (long)p2.refs);
}

/* ============================================================================
 * 3. H87-DLK-05: dshow_classes AMTimelineObjImpl + AddGroup SEH unwind
 * ============================================================================ */
static const GUID kCLSID_AMTimeline     = { 0x78530b75, 0x61f9, 0x11d2, { 0x8c, 0xad, 0x00, 0xa0, 0x24, 0x58, 0x09, 0x02 } };
static const GUID kIID_IAMTimeline      = { 0x78530b74, 0x61f9, 0x11d2, { 0x8c, 0xad, 0x00, 0xa0, 0x24, 0x58, 0x09, 0x02 } };
static const GUID kIID_IAMTimelineGroup = { 0x9eed4f00, 0xb8a6, 0x11d2, { 0x80, 0x23, 0x00, 0xc0, 0xdf, 0x10, 0xd4, 0x34 } };

typedef struct AM_MT_TEST {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    void *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} AM_MT_TEST;

typedef struct SCOMPFMT0_TEST {
    LONG nFormatId;
    AM_MT_TEST MediaType;
} SCOMPFMT0_TEST;

static void test_dshow_dlk05(void)
{
    void *tl = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_AMTimeline, NULL, CLSCTX_INPROC_SERVER, &kIID_IAMTimeline, &tl);
    CHECK(hr == S_OK && tl, "CoCreateInstance(AMTimeline) hr=0x%08lx", (unsigned long)hr);
    if (!tl) return;

    typedef HRESULT (WINAPI *fn_CreateNode)(void *, void **, DWORD);
    typedef HRESULT (WINAPI *fn_AddGroup)(void *, void *);
    fn_CreateNode pCreateNode = (fn_CreateNode)(*(void ***)tl)[3];
    fn_AddGroup pAddGroup = (fn_AddGroup)(*(void ***)tl)[4];

    /* 3a: AMTimelineObjImpl::destroy with both group_mt_ & smart_recomp_mt_ holding guest pUnk */
    void *node = NULL;
    XMM_GUARD(hr = pCreateNode(tl, &node, 128 /* TIMELINE_MAJOR_TYPE_GROUP */), "AMTimeline::CreateEmptyNode");
    CHECK(hr == S_OK && node, "CreateEmptyNode(GROUP) hr=0x%08lx", (unsigned long)hr);
    if (node) {
        void *grp = NULL;
        CHECK(com_qi(node, &kIID_IAMTimelineGroup, &grp) == S_OK && grp, "QI IAMTimelineGroup");
        if (grp) {
            typedef HRESULT (WINAPI *fn_SetMT)(void *, AM_MT_TEST *);
            typedef HRESULT (WINAPI *fn_SetSmart)(void *, LONG *);
            fn_SetMT pSetMT = (fn_SetMT)(*(void ***)grp)[7];
            fn_SetSmart pSetSmart = (fn_SetSmart)(*(void ***)grp)[17];

            ThrowUnk u0, u1;
            tu_init(&u0, 0); tu_init(&u1, 0);

            AM_MT_TEST mt;
            memset(&mt, 0, sizeof(mt));
            mt.pUnk = &u0;
            CHECK(pSetMT(grp, &mt) == S_OK && u0.refs == 2, "SetMediaType u0 refs=%ld", (long)u0.refs);

            SCOMPFMT0_TEST sc;
            memset(&sc, 0, sizeof(sc));
            sc.MediaType.pUnk = &u1;
            CHECK(pSetSmart(grp, &sc.nFormatId) == S_OK && u1.refs == 2, "SetSmartRecompressFormat u1 refs=%ld", (long)u1.refs);

            com_rel(grp);
            u0.throw_release = 1;
            RUN_EXPECT_UNWIND((void)com_rel(node), "AMTimelineObjImpl::Release SEH");
            CHECK(u0.refs == 1 && u1.refs == 1,
                  "AMTimelineObjImpl SEH zero-leak: u0=%ld u1=%ld", (long)u0.refs, (long)u1.refs);
        } else {
            com_rel(node);
        }
    }

    /* 3b: AMTimeline::AddGroup SEH unwind inside IAMTimelineGroup::SetTimeline -> mock sp zero-leak */
    ThrowUnk gmock;
    tu_init(&gmock, 0);
    gmock.extra_iid = kIID_IAMTimelineGroup;
    gmock.throw_slot3 = 1; /* slot 3 on IAMTimelineGroup is SetTimeline */
    RUN_EXPECT_UNWIND((void)pAddGroup(tl, &gmock), "AMTimeline::AddGroup SetTimeline SEH");
    CHECK(gmock.refs == 1, "AMTimeline::AddGroup SEH zero-leak: gmock.refs=%ld", (long)gmock.refs);

    com_rel(tl);
}

/* ============================================================================
 * 4. H87-DLK-08: uiautomation UiaEventSub::release handler guard across rph
 * ============================================================================ */
static const GUID kCLSID_CUIAutomation = { 0xff48dba4, 0x60ef, 0x4201, { 0xaa, 0x87, 0x54, 0x10, 0x3e, 0xef, 0x59, 0x4e } };
static const GUID kIID_IUIAutomation   = { 0x30cbe57d, 0xd9d0, 0x452a, { 0xab, 0x13, 0x7a, 0xc5, 0xac, 0x48, 0x25, 0xee } };

typedef struct MockUiaProv {
    void **vtbl;
    LONG refs;
    int throw_release;
} MockUiaProv;

static const GUID kIID_IRawElementProviderSimple = { 0xd6dd68d1, 0x86fd, 0x4332, { 0x86, 0x66, 0x9a, 0xbe, 0xde, 0xa2, 0xd2, 0x4c } };

static HRESULT WINAPI mup_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &kIID_IRawElementProviderSimple)) {
        InterlockedIncrement(&((MockUiaProv *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mup_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockUiaProv *)s)->refs); }
static ULONG WINAPI mup_rl(void *s)
{
    MockUiaProv *p = (MockUiaProv *)s;
    ULONG r = (ULONG)InterlockedDecrement(&p->refs);
    if (p->throw_release && r == 1) {
        p->throw_release = 0;
        RaiseException(H87_EXC_CODE, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI mup_get_opts(void *s, DWORD *o) { (void)s; if (o) *o = 2; return S_OK; }
static HRESULT WINAPI mup_get_pat(void *s, int id, void **out) { (void)s; (void)id; if (out) *out = NULL; return S_OK; }
static HRESULT WINAPI mup_get_prop(void *s, int id, VARIANT *v) { (void)s; (void)id; if (v) VariantInit(v); return S_OK; }
static HRESULT WINAPI mup_host(void *s, void **out) { (void)s; if (out) *out = NULL; return S_OK; }
static void *g_mup_vtbl[7] = {
    (void *)mup_qi, (void *)mup_ar, (void *)mup_rl,
    (void *)mup_get_opts, (void *)mup_get_pat, (void *)mup_get_prop, (void *)mup_host
};

static MockUiaProv *g_uia_prov = NULL;
typedef LRESULT (WINAPI *fn_UiaRetRaw)(HWND, WPARAM, LPARAM, void *);
static fn_UiaRetRaw g_pUiaRetRaw = NULL;

static LRESULT CALLBACK uia_test_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_GETOBJECT && (LONG)lp == -25 /* UiaRootObjectId */ && g_uia_prov && g_pUiaRetRaw)
        return g_pUiaRetRaw(hwnd, wp, lp, g_uia_prov);
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void test_uia_dlk08(void)
{
    HMODULE umod = LoadLibraryA("uiautomationcore.dll");
    CHECK(umod != NULL, "LoadLibrary(uiautomationcore.dll)");
    if (!umod) return;
    g_pUiaRetRaw = (fn_UiaRetRaw)(void *)GetProcAddress(umod, "UiaReturnRawElementProvider");

    void *uia = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAutomation, &uia);
    CHECK(hr == S_OK && uia, "CoCreateInstance(CUIAutomation) hr=0x%08lx", (unsigned long)hr);
    if (!uia) return;

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = uia_test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H87UiaTestWnd";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"t", WS_OVERLAPPEDWINDOW, 0, 0, 32, 32, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW for UIA test");

    typedef HRESULT (WINAPI *fn_ElemFromHwnd)(void *, HWND, void **);
    typedef HRESULT (WINAPI *fn_AddEv)(void *, int, void *, int, void *, void *);
    typedef HRESULT (WINAPI *fn_RemAll)(void *);
    fn_ElemFromHwnd pElemHwnd = (fn_ElemFromHwnd)(*(void ***)uia)[6];
    fn_AddEv pAddEv = (fn_AddEv)(*(void ***)uia)[32];
    fn_RemAll pRemAll = (fn_RemAll)(*(void ***)uia)[41];

    MockUiaProv prov = { g_mup_vtbl, 1, 0 };
    g_uia_prov = &prov;

    void *el = NULL;
    if (hw) {
        hr = pElemHwnd(uia, hw, &el);
        CHECK(hr == S_OK && el, "ElementFromHandle hr=0x%08lx", (unsigned long)hr);
    }
    if (el) {
        ThrowUnk h0, h1;
        tu_init(&h0, 1); tu_init(&h1, 1);
        CHECK(pAddEv(uia, 20000, el, 1, NULL, &h0) == S_OK && h0.refs == 2, "AddAutomationEventHandler h0");
        CHECK(pAddEv(uia, 20001, el, 1, NULL, &h1) == S_OK && h1.refs == 2, "AddAutomationEventHandler h1");
        com_rel(el);
        g_uia_prov = NULL;
        /* Arm throw on provider Release -> UiaEventSub::release must still release BOTH h0 and h1 */
        if (prov.refs > 1) {
            prov.throw_release = 1;
            RUN_EXPECT_UNWIND((void)pRemAll(uia), "UIA RemoveAllEventHandlers prov SEH");
        } else {
            h0.throw_release = 1;
            RUN_EXPECT_UNWIND((void)pRemAll(uia), "UIA RemoveAllEventHandlers handler SEH");
        }
        CHECK(h0.refs == 1 && h1.refs == 1,
              "UIA SEH zero-leak: h0=%ld h1=%ld prov=%ld", (long)h0.refs, (long)h1.refs, (long)prov.refs);
        CHECK(prov.refs == 1, "UIA prov refs=%ld", (long)prov.refs);
    }
    g_uia_prov = NULL;
    if (hw) DestroyWindow(hw);
    com_rel(uia);
}

/* ============================================================================
 * 5. H87-DLK-09: msxml EnumConnImpl::destroy + XSLTemplate::Release
 * ============================================================================ */
static const GUID kCLSID_DOMDocument60  = { 0x88d96a06, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } }; /* FreeThreadedDOMDocument60 */
static const GUID kCLSID_XSLTemplate60  = { 0x88d96a08, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID kIID_IXSLTemplate     = { 0x2933bf93, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };
static const GUID kDIID_XMLDOMDocEvents = { 0x3efaa427, 0x272f, 0x11d2, { 0x83, 0x6f, 0x00, 0x00, 0xf8, 0x7a, 0x77, 0x82 } };

static void test_msxml_dlk09(void)
{
    /* 5a: EnumConnImpl::destroy re-arming UnwindUndo across 2 guest sinks */
    void *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, &doc);
    CHECK(hr == S_OK && doc, "CoCreateInstance(DOMDocument60) hr=0x%08lx", (unsigned long)hr);
    if (!doc) return;

    IConnectionPointContainer *cpc = NULL;
    CHECK(com_qi(doc, &IID_IConnectionPointContainer, (void **)&cpc) == S_OK && cpc, "QI IConnectionPointContainer");
    if (cpc) {
        IConnectionPoint *cp = NULL;
        hr = IConnectionPointContainer_FindConnectionPoint(cpc, &kDIID_XMLDOMDocEvents, &cp);
        CHECK(hr == S_OK && cp, "FindConnectionPoint hr=0x%08lx", (unsigned long)hr);
        if (cp) {
            ThrowUnk s0, s1;
            tu_init(&s0, 1); tu_init(&s1, 1);
            DWORD c0 = 0, c1 = 0;
            CHECK(IConnectionPoint_Advise(cp, (IUnknown *)&s0, &c0) == S_OK, "Advise s0");
            CHECK(IConnectionPoint_Advise(cp, (IUnknown *)&s1, &c1) == S_OK, "Advise s1");
            IEnumConnections *ec = NULL;
            XMM_GUARD(hr = IConnectionPoint_EnumConnections(cp, &ec), "IConnectionPoint::EnumConnections");
            CHECK(hr == S_OK && ec, "EnumConnections hr=0x%08lx", (unsigned long)hr);
            CHECK(IConnectionPoint_Unadvise(cp, c0) == S_OK, "Unadvise c0");
            CHECK(IConnectionPoint_Unadvise(cp, c1) == S_OK, "Unadvise c1");
            if (ec) {
                s1.throw_release = 1;
                RUN_EXPECT_UNWIND((void)IEnumConnections_Release(ec), "EnumConnImpl::Release SEH");
                CHECK(s0.refs == 1 && s1.refs == 1,
                      "EnumConnImpl SEH zero-leak: s0=%ld s1=%ld", (long)s0.refs, (long)s1.refs);
            }
            IConnectionPoint_Release(cp);
        }
        IConnectionPointContainer_Release(cpc);
    }

    /* 5b: XSLTemplate::Release delete-before-old->Release() */
    void *xsl = NULL;
    hr = CoCreateInstance(&kCLSID_XSLTemplate60, NULL, CLSCTX_INPROC_SERVER, &kIID_IXSLTemplate, &xsl);
    CHECK(hr == S_OK && xsl, "CoCreateInstance(XSLTemplate60) hr=0x%08lx", (unsigned long)hr);
    if (xsl) {
        /* Load minimal XSLT into doc via IDispatch::Invoke or loadXML (slot 65 on IXMLDOMDocument) */
        IConnectionPointContainer *cpc2 = NULL;
        IConnectionPoint *cp2 = NULL;
        ThrowUnk xs;
        tu_init(&xs, 1);
        DWORD xc = 0;
        if (com_qi(doc, &IID_IConnectionPointContainer, (void **)&cpc2) == S_OK && cpc2) {
            if (IConnectionPointContainer_FindConnectionPoint(cpc2, &kDIID_XMLDOMDocEvents, &cp2) == S_OK && cp2) {
                CHECK(IConnectionPoint_Advise(cp2, (IUnknown *)&xs, &xc) == S_OK, "Advise xs on stylesheet doc");
                IConnectionPoint_Release(cp2);
            }
            IConnectionPointContainer_Release(cpc2);
        }
        /* Load valid minimal XSL stylesheet into doc via IDispatch ("loadXML") */
        IDispatch *disp = NULL;
        if (com_qi(doc, &IID_IDispatch, (void **)&disp) == S_OK && disp) {
            static const GUID kNullGuid = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };
            LPOLESTR name = (LPOLESTR)L"loadXML";
            DISPID did = 0;
            if (IDispatch_GetIDsOfNames(disp, &kNullGuid, &name, 1, 0, &did) == S_OK) {
                VARIANT arg, res;
                VariantInit(&arg); VariantInit(&res);
                arg.vt = VT_BSTR;
                arg.bstrVal = SysAllocString(L"<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform'/>");
                DISPPARAMS dp = { &arg, NULL, 1, 0 };
                hr = IDispatch_Invoke(disp, did, &kNullGuid, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
                CHECK(hr == S_OK, "loadXML stylesheet hr=0x%08lx", (unsigned long)hr);
                VariantClear(&arg); VariantClear(&res);
            }
            IDispatch_Release(disp);
        }
        /* IXSLTemplate slot 7 is putref_stylesheet */
        typedef HRESULT (WINAPI *fn_PutRefSS)(void *, void *);
        fn_PutRefSS pPutSS = (fn_PutRefSS)(*(void ***)xsl)[7];
        hr = pPutSS(xsl, doc);
#ifdef __x86_64__
        CHECK(hr == S_OK, "XSLTemplate::putref_stylesheet hr=0x%08lx", (unsigned long)hr);
#else
        CHECK(hr == S_OK || hr == E_NOTIMPL, "XSLTemplate::putref_stylesheet hr=0x%08lx", (unsigned long)hr);
#endif
        com_rel(doc);
        doc = NULL;
        if (hr == S_OK && xs.refs > 1) {
            xs.throw_release = 1;
            RUN_EXPECT_UNWIND((void)com_rel(xsl), "XSLTemplate::Release SEH");
            CHECK(xs.refs == 1, "XSLTemplate::Release SEH zero-leak: xs=%ld", (long)xs.refs);
        } else {
            com_rel(xsl);
        }
    }
    if (doc) com_rel(doc);
}

/* ============================================================================
 * 6. H87-DLK-11: qedit Grabber::destroy + oleclip ClipData::Release
 * ============================================================================ */
static const GUID kCLSID_SampleGrabber = { 0xc1f400a0, 0x3f08, 0x11d3, { 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37 } };
static const GUID kIID_ISampleGrabber  = { 0x6b652fff, 0x11fe, 0x4fce, { 0x92, 0xad, 0x02, 0x66, 0xb5, 0xd7, 0xc7, 0x8f } };

static void test_qedit_dlk11(void)
{
    void *sg = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_SampleGrabber, NULL, CLSCTX_INPROC_SERVER, &kIID_ISampleGrabber, &sg);
    CHECK(hr == S_OK && sg, "CoCreateInstance(SampleGrabber) hr=0x%08lx", (unsigned long)hr);
    if (!sg) return;

    typedef HRESULT (WINAPI *fn_SetMT)(void *, const AM_MT_TEST *);
    typedef HRESULT (WINAPI *fn_SetCB)(void *, void *, LONG);
    fn_SetMT pSetMT = (fn_SetMT)(*(void ***)sg)[4];
    fn_SetCB pSetCB = (fn_SetCB)(*(void ***)sg)[9];

    ThrowUnk mt_unk, cb;
    tu_init(&mt_unk, 0); tu_init(&cb, 0);
    AM_MT_TEST mt;
    memset(&mt, 0, sizeof(mt));
    mt.pUnk = &mt_unk;
    CHECK(pSetMT(sg, &mt) == S_OK && mt_unk.refs == 2, "SampleGrabber::SetMediaType");
    CHECK(pSetCB(sg, &cb, 0) == S_OK && cb.refs == 2, "SampleGrabber::SetCallback");

    mt_unk.throw_release = 1;
    RUN_EXPECT_UNWIND((void)com_rel(sg), "SampleGrabber::Release SEH");
    CHECK(mt_unk.refs == 1 && cb.refs == 1,
          "SampleGrabber SEH zero-leak: mt_unk=%ld cb=%ld", (long)mt_unk.refs, (long)cb.refs);
}

typedef struct MockClipDO {
    void **vtbl;
    LONG refs;
    int throw_release;
} MockClipDO;

static HRESULT WINAPI mcdo_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDataObject)) {
        InterlockedIncrement(&((MockClipDO *)s)->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mcdo_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockClipDO *)s)->refs); }
static ULONG WINAPI mcdo_rl(void *s)
{
    MockClipDO *d = (MockClipDO *)s;
    ULONG r = (ULONG)InterlockedDecrement(&d->refs);
    if (d->throw_release && r == 1) {
        d->throw_release = 0;
        RaiseException(H87_EXC_CODE, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI mcdo_getdata(void *s, FORMATETC *f, STGMEDIUM *m) { (void)s; (void)f; (void)m; return DV_E_FORMATETC; }
static HRESULT WINAPI mcdo_query(void *s, FORMATETC *f) { (void)s; (void)f; return DV_E_FORMATETC; }
static HRESULT WINAPI mcdo_canon(void *s, FORMATETC *a, FORMATETC *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI mcdo_set(void *s, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)s; (void)f; (void)m; (void)r; return E_NOTIMPL; }
typedef struct MockEnumFmt {
    void **vtbl;
    LONG refs;
    int pos;
} MockEnumFmt;
static HRESULT WINAPI mef_qi(void *s, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IEnumFORMATETC)) {
        InterlockedIncrement(&((MockEnumFmt *)s)->refs); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mef_ar(void *s) { return (ULONG)InterlockedIncrement(&((MockEnumFmt *)s)->refs); }
static ULONG WINAPI mef_rl(void *s)
{
    MockEnumFmt *e = (MockEnumFmt *)s;
    ULONG r = (ULONG)InterlockedDecrement(&e->refs);
    if (r == 0) free(e);
    return r;
}
static HRESULT WINAPI mef_next(void *s, ULONG n, FORMATETC *rg, ULONG *fetched)
{
    MockEnumFmt *e = (MockEnumFmt *)s;
    if (fetched) *fetched = 0;
    if (n == 0 || e->pos > 0) return n == 0 ? S_OK : S_FALSE;
    e->pos = 1;
    rg[0].cfFormat = CF_TEXT;
    rg[0].ptd = NULL;
    rg[0].dwAspect = DVASPECT_CONTENT;
    rg[0].lindex = -1;
    rg[0].tymed = TYMED_HGLOBAL;
    if (fetched) *fetched = 1;
    return n == 1 ? S_OK : S_FALSE;
}
static HRESULT WINAPI mef_skip(void *s, ULONG n) { ((MockEnumFmt *)s)->pos += (int)n; return S_OK; }
static HRESULT WINAPI mef_reset(void *s) { ((MockEnumFmt *)s)->pos = 0; return S_OK; }
static HRESULT WINAPI mef_clone(void *s, IEnumFORMATETC **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }
static void *g_mef_vtbl[7] = {
    (void *)mef_qi, (void *)mef_ar, (void *)mef_rl,
    (void *)mef_next, (void *)mef_skip, (void *)mef_reset, (void *)mef_clone
};

static HRESULT WINAPI mcdo_enum(void *s, DWORD d, IEnumFORMATETC **out)
{
    (void)s;
    if (!out) return E_POINTER;
    if (d != DATADIR_GET) { *out = NULL; return E_NOTIMPL; }
    MockEnumFmt *e = (MockEnumFmt *)calloc(1, sizeof(*e));
    if (!e) return E_OUTOFMEMORY;
    e->vtbl = g_mef_vtbl;
    e->refs = 1;
    *out = (IEnumFORMATETC *)e;
    return S_OK;
}
static HRESULT WINAPI mcdo_dadv(void *s, FORMATETC *f, DWORD a, IAdviseSink *b, DWORD *c) { (void)s; (void)f; (void)a; (void)b; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI mcdo_dunadv(void *s, DWORD c) { (void)s; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT WINAPI mcdo_enumadv(void *s, IEnumSTATDATA **o) { (void)s; if (o) *o = NULL; return OLE_E_ADVISENOTSUPPORTED; }
static void *g_mcdo_vtbl[12] = {
    (void *)mcdo_qi, (void *)mcdo_ar, (void *)mcdo_rl,
    (void *)mcdo_getdata, (void *)mcdo_getdata, (void *)mcdo_query,
    (void *)mcdo_canon, (void *)mcdo_set, (void *)mcdo_enum,
    (void *)mcdo_dadv, (void *)mcdo_dunadv, (void *)mcdo_enumadv
};

static void test_oleclip_dlk11(void)
{
    MockClipDO src = { g_mcdo_vtbl, 1, 0 };
    HRESULT hr = OleSetClipboard((IDataObject *)&src);
    CHECK(hr == S_OK, "OleSetClipboard hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK) return;

    IDataObject *clip_do = NULL;
    XMM_GUARD(hr = OleGetClipboard(&clip_do), "OleGetClipboard");
    CHECK(hr == S_OK && clip_do, "OleGetClipboard hr=0x%08lx", (unsigned long)hr);
    if (clip_do) {
        FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        STGMEDIUM sm;
        memset(&sm, 0, sizeof(sm));
        /* Triggers ClipData::get_live_src() latching src into latched_ */
        (void)IDataObject_GetData(clip_do, &fe, &sm);
        CHECK(OleSetClipboard(NULL) == S_OK, "OleSetClipboard(NULL)");
        if (src.refs > 1) {
            src.throw_release = 1;
            RUN_EXPECT_UNWIND((void)IDataObject_Release(clip_do), "ClipData::Release SEH");
        } else {
            IDataObject_Release(clip_do);
        }
    } else {
        OleSetClipboard(NULL);
    }
    CHECK(src.refs == 1, "oleclip ClipData SEH zero-leak: src.refs=%ld", (long)src.refs);
}

/* ============================================================================
 * 7. H87-DLK-01: p2_launcher_ui_classes destroy(void *) across 4 classes
 * ============================================================================ */
static const GUID kCLSID_ObjectCollection  = { 0x2d3468c1, 0x36a7, 0x43b6, { 0xac, 0x24, 0xd3, 0xf0, 0x2f, 0xd9, 0x60, 0x7a } };
static const GUID kIID_IObjectCollection   = { 0x5632b1a4, 0xe38a, 0x400a, { 0x92, 0x8a, 0xd4, 0xcd, 0x63, 0x23, 0x02, 0x95 } };
static const GUID kCLSID_ACLMulti          = { 0x00bb2765, 0x6a77, 0x11d0, { 0xa5, 0x35, 0x00, 0xc0, 0x4f, 0xd7, 0xd0, 0x62 } };
static const GUID kIID_IObjMgr             = { 0x00bb2761, 0x6a77, 0x11d0, { 0xa5, 0x35, 0x00, 0xc0, 0x4f, 0xd7, 0xd0, 0x62 } };
static const GUID kCLSID_NewMenu           = { 0xd969a300, 0xe7ff, 0x11d0, { 0xa9, 0x3b, 0x00, 0xa0, 0xc9, 0x0f, 0x27, 0x19 } };
static const GUID kCLSID_TxtPreviewHandler = { 0x1531d583, 0x8375, 0x4d3f, { 0xb5, 0xfb, 0xd2, 0x3b, 0xbd, 0x16, 0x9f, 0x22 } };
static const GUID kIID_IObjectWithSite     = { 0xfc4801a3, 0x2ba9, 0x11cf, { 0xa2, 0x29, 0x00, 0xaa, 0x00, 0x3d, 0x73, 0x52 } };
static const GUID kIID_IInitWithStream     = { 0xb824b49d, 0x22ac, 0x4161, { 0xac, 0x8a, 0x99, 0x16, 0xe8, 0xfa, 0x3f, 0x7f } };

static void test_p2_launcher_dlk01(void)
{
    /* 7a: ObjectCollectionImpl */
    void *oc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_ObjectCollection, NULL, CLSCTX_INPROC_SERVER, &kIID_IObjectCollection, &oc);
    CHECK(hr == S_OK && oc, "CoCreateInstance(ObjectCollection) hr=0x%08lx", (unsigned long)hr);
    if (oc) {
        typedef HRESULT (WINAPI *fn_AddObj)(void *, void *);
        fn_AddObj pAdd = (fn_AddObj)(*(void ***)oc)[5];
        ThrowUnk a0, a1, a2;
        tu_init(&a0, 0); tu_init(&a1, 0); tu_init(&a2, 0);
        CHECK(pAdd(oc, &a0) == S_OK && a0.refs == 2, "ObjectCollection AddObject a0");
        CHECK(pAdd(oc, &a1) == S_OK && a1.refs == 2, "ObjectCollection AddObject a1");
        CHECK(pAdd(oc, &a2) == S_OK && a2.refs == 2, "ObjectCollection AddObject a2");
        a1.throw_release = 1;
        RUN_EXPECT_UNWIND((void)com_rel(oc), "ObjectCollectionImpl::Release SEH");
        CHECK(a0.refs == 1 && a1.refs == 1 && a2.refs == 1,
              "ObjectCollection SEH zero-leak: a0=%ld a1=%ld a2=%ld", (long)a0.refs, (long)a1.refs, (long)a2.refs);
    }

    /* 7b: ACLMultiImpl */
    void *acl = NULL;
    hr = CoCreateInstance(&kCLSID_ACLMulti, NULL, CLSCTX_INPROC_SERVER, &kIID_IObjMgr, &acl);
    CHECK(hr == S_OK && acl, "CoCreateInstance(ACLMulti) hr=0x%08lx", (unsigned long)hr);
    if (acl) {
        typedef HRESULT (WINAPI *fn_Append)(void *, void *);
        fn_Append pAppend = (fn_Append)(*(void ***)acl)[3];
        ThrowUnk b0, b1;
        tu_init(&b0, 0); tu_init(&b1, 0);
        CHECK(pAppend(acl, &b0) == S_OK && b0.refs == 2, "ACLMulti Append b0");
        CHECK(pAppend(acl, &b1) == S_OK && b1.refs == 2, "ACLMulti Append b1");
        b1.throw_release = 1;
        RUN_EXPECT_UNWIND((void)com_rel(acl), "ACLMultiImpl::Release SEH");
        CHECK(b0.refs == 1 && b1.refs == 1,
              "ACLMulti SEH zero-leak: b0=%ld b1=%ld", (long)b0.refs, (long)b1.refs);
    }

    /* 7c: NewMenuImpl */
    void *nm = NULL;
    hr = CoCreateInstance(&kCLSID_NewMenu, NULL, CLSCTX_INPROC_SERVER, &kIID_IObjectWithSite, &nm);
    CHECK(hr == S_OK && nm, "CoCreateInstance(NewMenu) hr=0x%08lx", (unsigned long)hr);
    if (nm) {
        typedef HRESULT (WINAPI *fn_SetSite)(void *, void *);
        fn_SetSite pSetSite = (fn_SetSite)(*(void ***)nm)[3];
        ThrowUnk s0;
        tu_init(&s0, 0);
        CHECK(pSetSite(nm, &s0) == S_OK && s0.refs == 2, "NewMenu SetSite");
        s0.throw_release = 1;
        RUN_EXPECT_UNWIND((void)com_rel(nm), "NewMenuImpl::Release SEH");
        CHECK(s0.refs == 1, "NewMenu SEH zero-leak: s0=%ld", (long)s0.refs);
    }

    /* 7d: TxtPreviewHandlerImpl (both stream_ and site_) */
    void *ph = NULL;
    hr = CoCreateInstance(&kCLSID_TxtPreviewHandler, NULL, CLSCTX_INPROC_SERVER, &kIID_IObjectWithSite, &ph);
    CHECK(hr == S_OK && ph, "CoCreateInstance(TxtPreviewHandler) hr=0x%08lx", (unsigned long)hr);
    if (ph) {
        void *iws = NULL;
        CHECK(com_qi(ph, &kIID_IInitWithStream, &iws) == S_OK && iws, "QI IInitializeWithStream");
        typedef HRESULT (WINAPI *fn_SetSite)(void *, void *);
        typedef HRESULT (WINAPI *fn_InitStm)(void *, void *, DWORD);
        fn_SetSite pSetSite = (fn_SetSite)(*(void ***)ph)[3];
        ThrowUnk site, stm;
        tu_init(&site, 0); tu_init(&stm, 0);
        CHECK(pSetSite(ph, &site) == S_OK && site.refs == 2, "TxtPreviewHandler SetSite");
        if (iws) {
            fn_InitStm pInit = (fn_InitStm)(*(void ***)iws)[3];
            CHECK(pInit(iws, &stm, STGM_READ) == S_OK && stm.refs == 2, "TxtPreviewHandler InitWithStream");
            com_rel(iws);
        }
        stm.throw_release = 1;
        RUN_EXPECT_UNWIND((void)com_rel(ph), "TxtPreviewHandlerImpl::Release SEH");
        CHECK(site.refs == 1 && stm.refs == 1,
              "TxtPreviewHandler SEH zero-leak: site=%ld stm=%ld", (long)site.refs, (long)stm.refs);
    }
}

/* ============================================================================
 * 8. H87-DLK-12: wic_codecs FrameEncodeBlockWriter::InitializeFromBlockReader
 * ============================================================================ */
typedef struct EmptyBlockReader {
    void **vtbl;
    LONG refs;
} EmptyBlockReader;
static HRESULT WINAPI ebr_qi(void *s, const GUID *iid, void **out)
{
    (void)iid; if (!out) return E_POINTER; InterlockedIncrement(&((EmptyBlockReader *)s)->refs); *out = s; return S_OK;
}
static ULONG WINAPI ebr_ar(void *s) { return (ULONG)InterlockedIncrement(&((EmptyBlockReader *)s)->refs); }
static ULONG WINAPI ebr_rl(void *s) { return (ULONG)InterlockedDecrement(&((EmptyBlockReader *)s)->refs); }
static HRESULT WINAPI ebr_fmt(void *s, GUID *g) { (void)s; if (g) *g = GUID_ContainerFormatPng; return S_OK; }
static HRESULT WINAPI ebr_cnt(void *s, UINT *n) { (void)s; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI ebr_get(void *s, UINT i, void **r) { (void)s; (void)i; if (r) *r = NULL; return E_INVALIDARG; }
static HRESULT WINAPI ebr_enum(void *s, void **e) { (void)s; if (e) *e = NULL; return E_NOTIMPL; }
static void *g_ebr_vtbl[7] = {
    (void *)ebr_qi, (void *)ebr_ar, (void *)ebr_rl,
    (void *)ebr_fmt, (void *)ebr_cnt, (void *)ebr_get, (void *)ebr_enum
};

static const GUID kIID_IWICMetadataBlockWriter = { 0x08fb9676, 0xb444, 0x41e8, { 0x8d, 0xbe, 0x6a, 0x53, 0xa5, 0x42, 0xbf, 0xf1 } };

static void test_wic_dlk12(void)
{
    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
    CHECK(hr == S_OK && fac, "CoCreateInstance(WICImagingFactory) hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    IWICBitmapEncoder *enc = NULL;
    hr = IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatPng, NULL, &enc);
    CHECK(hr == S_OK && enc, "CreateEncoder(PNG) hr=0x%08lx", (unsigned long)hr);
    if (enc) {
        IStream *stm = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal");
        if (stm) {
            CHECK(IWICBitmapEncoder_Initialize(enc, stm, WICBitmapEncoderNoCache) == S_OK, "Encoder::Initialize");
            IWICBitmapFrameEncode *frame = NULL;
            hr = IWICBitmapEncoder_CreateNewFrame(enc, &frame, NULL);
            CHECK(hr == S_OK && frame, "CreateNewFrame hr=0x%08lx", (unsigned long)hr);
            if (frame) {
                void *bw = NULL;
                hr = com_qi(frame, &kIID_IWICMetadataBlockWriter, &bw);
                CHECK(hr == S_OK && bw, "QI IWICMetadataBlockWriter hr=0x%08lx", (unsigned long)hr);
                if (bw) {
                    /* IWICMetadataBlockWriter: 0..2 IUnk, 3..6 Reader, 7 InitFromBlockReader, 8 GetWriter, 9 AddWriter */
                    typedef HRESULT (WINAPI *fn_InitFromBR)(void *, void *);
                    typedef HRESULT (WINAPI *fn_AddW)(void *, void *);
                    fn_InitFromBR pInitBR = (fn_InitFromBR)(*(void ***)bw)[7];
                    fn_AddW pAddW = (fn_AddW)(*(void ***)bw)[9];

                    ThrowUnk w0, w1, w2;
                    tu_init(&w0, 0); tu_init(&w1, 0); tu_init(&w2, 0);
                    CHECK(pAddW(bw, &w0) == S_OK && w0.refs == 2, "AddWriter w0");
                    CHECK(pAddW(bw, &w1) == S_OK && w1.refs == 2, "AddWriter w1");
                    CHECK(pAddW(bw, &w2) == S_OK && w2.refs == 2, "AddWriter w2");

                    EmptyBlockReader br = { g_ebr_vtbl, 1 };
                    w1.throw_release = 1;
                    RUN_EXPECT_UNWIND((void)pInitBR(bw, &br), "InitializeFromBlockReader drain_writers SEH");
                    CHECK(w0.refs == 1 && w1.refs == 1 && w2.refs == 1,
                          "WIC drain_writers SEH zero-leak: w0=%ld w1=%ld w2=%ld",
                          (long)w0.refs, (long)w1.refs, (long)w2.refs);
                    com_rel(bw);
                }
                IWICBitmapFrameEncode_Release(frame);
            }
            IStream_Release(stm);
        }
        IWICBitmapEncoder_Release(enc);
    }
    IWICImagingFactory_Release(fac);
}

int main(void)
{
    HRESULT hr = OleInitialize(NULL);
    CHECK(SUCCEEDED(hr), "OleInitialize hr=0x%08lx", (unsigned long)hr);

    test_mfplat_dlk02_wsi03();
    test_mfsession_dlk03();
    test_dshow_dlk05();
    test_uia_dlk08();
    test_msxml_dlk09();
    test_qedit_dlk11();
    test_oleclip_dlk11();
    test_p2_launcher_dlk01();
    test_wic_dlk12();

    OleUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H87_P1_DLK1_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H87_P1_DLK1_1440 OK (%d checks)\n", g_checks);
    return 0;
}
