/*
 * Focused dual-arch regression test for Bug Hunt 75 Domain-3 Perf (Part B):
 *   - H75-PRF-09:
 *     * mshtml_doc.cpp: HtmlNamespaceCollectionObj::Release / DispExSub::Release / EmptyEnumUnknown::Release
 *       0-spill cold teardown (TT_COM_DELETE_THIS, __ATOMIC_ACQ_REL) + pure-canary TT_NOSP across
 *       mshtml_doc, p2_web_mshtml_classes, mshtml_dom, mshtml_location, mshtml_events, mshtml_style
 *     * DirectShow / Quartz / RichEdit / MSXML / DirectMusic pure-canary TT_NOSP
 *       (dshow_render, dshow_classes, quartz, richedit, msxml, dmusic)
 *   - H75-PRF-10 + advapi32_ext (PRF-07) + oleaut32_ext (PRF-08):
 *     * Cached tt_builtin_lookup wrappers across advapi32_ext, advapi32_sec_audit_ext,
 *       advapi32_lsa_efs_safer, p2_security_ext, oleaut32_ext, ole32_ole, ole32_comcat
 *     * PRF-07 TT_NOSP: FindFirstFreeAce, SetAclInformation, SaferGetPolicyInformation
 *     * PRF-08 TT_NOSP: CreateTypeLibView::{GetTypeInfo,GetTypeInfoOfGuid}, CreateTypeInfoView::GetContainingTypeLib
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <aclapi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef _WIN64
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
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_CHECK(label, call_stmt) do { \
    xmm128_t _sv[10]; \
    load_xmm_canary(_sv); \
    call_stmt; \
    CHECK(check_xmm_canary(_sv), "XMM6-15 clobbered in %s", (label)); \
} while (0)
#else
#define XMM_CHECK(label, call_stmt) do { call_stmt; } while (0)
#endif

static const GUID kIID_Bogus = { 0xDEADBEEF, 0x1234, 0x5678, { 0x9A,0xBC,0xDE,0xF0,0x11,0x22,0x33,0x44 } };

/* ---- 1. H75-PRF-09: MSHTML (doc, classes, dom, location, events, style) ---- */
static const GUID kCLSID_HTMLDocument           = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
static const GUID kIID_IHTMLDocument2           = { 0x332C4425, 0x26CB, 0x11D0, { 0xB4,0x83,0x00,0xC0,0x4F,0xD9,0x01,0x19 } };
static const GUID kIID_IHTMLDocument4           = { 0x3050F69A, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };
static const GUID kIID_IDispatchEx              = { 0xA6EF9860, 0xC720, 0x11D0, { 0x93,0x37,0x00,0xA0,0xC9,0x0D,0xCA,0xA9 } };
static const GUID kIID_IOleContainer            = { 0x0000011B, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IEnumUnknown             = { 0x00000100, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_ISupportErrorInfo        = { 0xDF0B3D60, 0x548F, 0x101B, { 0x8E,0x65,0x08,0x00,0x2B,0x2B,0xD1,0x19 } };
static const GUID kIID_IOleCommandTarget        = { 0xB722BCCB, 0x4E68, 0x101B, { 0xA2,0xBC,0x00,0xAA,0x00,0x40,0x47,0x70 } };
static const GUID kIID_IHTMLNamespaceCollection = { 0x3050F6B8, 0x98B5, 0x11CF, { 0xBB,0x82,0x00,0xAA,0x00,0xBD,0xCE,0x0B } };

typedef struct { DWORD cmdID; DWORD cmdf; } OLECMD_t;

static void test_mshtml(void)
{
    IUnknown *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_HTMLDocument, NULL, CLSCTX_INPROC_SERVER, &kIID_IHTMLDocument2, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(HTMLDocument) hr=0x%lx", (unsigned long)hr);
    if (!doc) return;

    /* HtmlNamespaceCollectionObj + DispExSub::Release (outlined delete this) + QI */
    IUnknown *doc4 = NULL;
    hr = IUnknown_QueryInterface(doc, &kIID_IHTMLDocument4, (void **)&doc4);
    CHECK(hr == S_OK && doc4 != NULL, "QI IHTMLDocument4 hr=0x%lx", (unsigned long)hr);
    if (doc4) {
        typedef HRESULT (WINAPI *get_namespaces_fn)(IUnknown *, IDispatch **);
        typedef HRESULT (WINAPI *create_ev_fn)(IUnknown *, VARIANT *, void **);
        void **vt4 = *(void ***)doc4;
        /* IDispatch = 7 slots (0..6); IHTMLDocument4: focus(7), hasFocus(8), put_onsc(9), get_onsc(10), get_namespaces(11) */
        IDispatch *ns = NULL;
        hr = ((get_namespaces_fn)vt4[11])(doc4, &ns);
        CHECK(hr == S_OK && ns != NULL, "IHTMLDocument4::get_namespaces hr=0x%lx", (unsigned long)hr);
        if (ns) {
            IUnknown *dex = NULL, *ns2 = NULL, *bad = (IUnknown *)1;
            XMM_CHECK("HtmlNamespaceCollectionObj::QI(IDispatchEx)",
                hr = IUnknown_QueryInterface((IUnknown *)ns, &kIID_IDispatchEx, (void **)&dex));
            CHECK(hr == S_OK && dex != NULL, "ns QI IDispatchEx hr=0x%lx", (unsigned long)hr);
            if (dex) {
                ULONG r = 0;
                XMM_CHECK("DispExSub::QI(IHTMLNamespaceCollection)",
                    hr = IUnknown_QueryInterface(dex, &kIID_IHTMLNamespaceCollection, (void **)&ns2));
                CHECK(hr == S_OK && ns2 != NULL, "DispExSub QI hr=0x%lx", (unsigned long)hr);
                XMM_CHECK("DispExSub::QI(Bogus)",
                    hr = IUnknown_QueryInterface(dex, &kIID_Bogus, (void **)&bad));
                CHECK(hr == E_NOINTERFACE && bad == NULL, "DispExSub QI bogus hr=0x%lx", (unsigned long)hr);
                if (ns2) {
                    XMM_CHECK("HtmlNamespaceCollectionObj::Release(non-zero)", r = IUnknown_Release(ns2));
                    CHECK(r >= 2, "ns2 release=%lu", (unsigned long)r);
                }
                XMM_CHECK("DispExSub::Release(non-zero)", r = IUnknown_Release(dex));
                CHECK(r == 1, "dex release=%lu", (unsigned long)r);
            }
            /* Re-acquire dex so DispExSub::Release drives refcount 1->0 (cold delete this) */
            dex = NULL;
            hr = IUnknown_QueryInterface((IUnknown *)ns, &kIID_IDispatchEx, (void **)&dex);
            if (hr == S_OK && dex) {
                ULONG r = 0;
                XMM_CHECK("HtmlNamespaceCollectionObj::Release(2->1)", r = IUnknown_Release((IUnknown *)ns));
                CHECK(r == 1, "ns release=%lu", (unsigned long)r);
                XMM_CHECK("DispExSub::Release(1->0 cold delete)", r = IUnknown_Release(dex));
                CHECK(r == 0, "dex final release=%lu", (unsigned long)r);
            } else {
                IUnknown_Release((IUnknown *)ns);
            }
        }

        /* mshtml_events: createEventObject (slot 15 on IHTMLDocument4) */
        IUnknown *ev = NULL;
        hr = ((create_ev_fn)vt4[15])(doc4, NULL, (void **)&ev);
        CHECK(hr == S_OK && ev != NULL, "createEventObject hr=0x%lx", (unsigned long)hr);
        if (ev) {
            IUnknown *ev_dex = NULL, *bad = (IUnknown *)1;
            XMM_CHECK("HtmlEventObj::QI(IDispatchEx)",
                hr = IUnknown_QueryInterface(ev, &kIID_IDispatchEx, (void **)&ev_dex));
            CHECK(hr == S_OK && ev_dex != NULL, "EventObj QI IDispatchEx hr=0x%lx", (unsigned long)hr);
            if (ev_dex) {
                XMM_CHECK("HtmlEventObj::DispExSub::QI(Bogus)",
                    hr = IUnknown_QueryInterface(ev_dex, &kIID_Bogus, (void **)&bad));
                CHECK(hr == E_NOINTERFACE && bad == NULL, "EventObj DispEx QI bogus");
                IUnknown_Release(ev_dex);
            }
            IUnknown_Release(ev);
        }
        IUnknown_Release(doc4);
    }

    /* EmptyEnumUnknown::QI + Release (outlined delete this) via IOleContainer::EnumObjects */
    IUnknown *cont = NULL;
    hr = IUnknown_QueryInterface(doc, &kIID_IOleContainer, (void **)&cont);
    CHECK(hr == S_OK && cont != NULL, "QI IOleContainer hr=0x%lx", (unsigned long)hr);
    if (cont) {
        typedef HRESULT (WINAPI *enum_obj_fn)(IUnknown *, DWORD, IUnknown **);
        void **vtc = *(void ***)cont;
        IUnknown *en = NULL;
        hr = ((enum_obj_fn)vtc[4])(cont, 1, &en);
        CHECK(hr == S_OK && en != NULL, "IOleContainer::EnumObjects hr=0x%lx", (unsigned long)hr);
        if (en) {
            IUnknown *en2 = NULL;
            ULONG r = 0;
            XMM_CHECK("EmptyEnumUnknown::QI", hr = IUnknown_QueryInterface(en, &kIID_IEnumUnknown, (void **)&en2));
            CHECK(hr == S_OK && en2 != NULL, "EmptyEnumUnknown QI hr=0x%lx", (unsigned long)hr);
            if (en2) {
                XMM_CHECK("EmptyEnumUnknown::Release(2->1)", r = IUnknown_Release(en2));
                CHECK(r == 1, "EmptyEnumUnknown rel1=%lu", (unsigned long)r);
            }
            XMM_CHECK("EmptyEnumUnknown::Release(1->0 cold delete)", r = IUnknown_Release(en));
            CHECK(r == 0, "EmptyEnumUnknown rel0=%lu", (unsigned long)r);
        }
        IUnknown_Release(cont);
    }

    /* ISupportErrorInfo::InterfaceSupportsErrorInfo (mshtml_doc) */
    IUnknown *sei = NULL;
    hr = IUnknown_QueryInterface(doc, &kIID_ISupportErrorInfo, (void **)&sei);
    CHECK(hr == S_OK && sei != NULL, "QI ISupportErrorInfo hr=0x%lx", (unsigned long)hr);
    if (sei) {
        typedef HRESULT (WINAPI *isei_fn)(IUnknown *, const GUID *);
        void **vts = *(void ***)sei;
        XMM_CHECK("SupportErrSub::InterfaceSupportsErrorInfo(doc2)", hr = ((isei_fn)vts[3])(sei, &kIID_IHTMLDocument2));
        CHECK(hr == S_OK, "InterfaceSupportsErrorInfo(doc2) hr=0x%lx", (unsigned long)hr);
        XMM_CHECK("SupportErrSub::InterfaceSupportsErrorInfo(bogus)", hr = ((isei_fn)vts[3])(sei, &kIID_Bogus));
        CHECK(hr == S_FALSE, "InterfaceSupportsErrorInfo(bogus) hr=0x%lx", (unsigned long)hr);
        IUnknown_Release(sei);
    }

    /* IOleCommandTarget::QueryStatus (p2_web_mshtml_classes) */
    IUnknown *ct = NULL;
    hr = IUnknown_QueryInterface(doc, &kIID_IOleCommandTarget, (void **)&ct);
    CHECK(hr == S_OK && ct != NULL, "QI IOleCommandTarget hr=0x%lx", (unsigned long)hr);
    if (ct) {
        typedef HRESULT (WINAPI *qs_fn)(IUnknown *, const GUID *, ULONG, OLECMD_t *, void *);
        void **vtct = *(void ***)ct;
        OLECMD_t cmd = { 1, 0 };
        XMM_CHECK("OleCmdTargetSub::QueryStatus", hr = ((qs_fn)vtct[3])(ct, NULL, 1, &cmd, NULL));
        CHECK(hr == S_OK && cmd.cmdf != 0, "QueryStatus hr=0x%lx cmdf=%lu", (unsigned long)hr, (unsigned long)cmd.cmdf);
        IUnknown_Release(ct);
    }

    IUnknown_Release(doc);
}

/* ---- 2. H75-PRF-09: Quartz / DirectShow / MSXML / DirectMusic / RichEdit ---- */
static const GUID kCLSID_FilterGraph            = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID kIID_IMediaSeeking            = { 0x36b73880, 0xc2c8, 0x11cf, { 0x8b,0x46,0x00,0x80,0x5f,0x6c,0xef,0x60 } };
static const GUID kCLSID_VideoMixingRenderer9   = { 0x51b4abf3, 0x748f, 0x4e3b, { 0xa2,0x76,0xc8,0x28,0x33,0x0e,0x92,0x6a } };
static const GUID kIID_IVMRFilterConfig9        = { 0x5a804648, 0x4f66, 0x4867, { 0x9c,0x43,0x4f,0x5c,0x82,0x2c,0xf1,0xb8 } };
static const GUID kCLSID_AMTimeline             = { 0x78530b75, 0x61f9, 0x11d2, { 0x8c,0xad,0x00,0xa0,0x24,0x58,0x09,0x02 } };
static const GUID kIID_IAMTimeline              = { 0x78530b74, 0x61f9, 0x11d2, { 0x8c,0xad,0x00,0xa0,0x24,0x58,0x09,0x02 } };
static const GUID kCLSID_DOMDocument60          = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
static const GUID kCLSID_DirectMusic            = { 0x636b9f10, 0x0c7d, 0x11d1, { 0x95,0xb2,0x00,0x20,0xaf,0xdc,0x74,0x21 } };
static const GUID kIID_IDirectMusic8            = { 0x2d3629f7, 0x813d, 0x4939, { 0x85,0x08,0xf0,0x5c,0x6b,0x75,0xfd,0x97 } };
static const GUID kCLSID_DirectMusicPerformance = { 0xd2ac2881, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID kIID_IDirectMusicPerformance8 = { 0x679c4137, 0xc62e, 0x4147, { 0xb2,0xb4,0x9d,0x56,0x9a,0xcb,0x25,0x4c } };
static const GUID kCLSID_DirectMusicSegment     = { 0xd2ac2882, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const GUID kIID_IDirectMusicSegment8     = { 0xc6784488, 0x41a3, 0x418f, { 0xaa,0x15,0xb3,0x50,0x93,0xba,0x42,0xd4 } };

static void test_media_xml_richedit(void)
{
    /* Quartz: FilterGraph -> IMediaSeeking::CheckCapabilities / IsUsingTimeFormat */
    IUnknown *ms = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &kIID_IMediaSeeking, (void **)&ms);
    CHECK(hr == S_OK && ms != NULL, "CoCreateInstance(FilterGraph, IMediaSeeking) hr=0x%lx", (unsigned long)hr);
    if (ms) {
        typedef HRESULT (WINAPI *check_caps_fn)(IUnknown *, DWORD *);
        typedef HRESULT (WINAPI *is_using_fn)(IUnknown *, const GUID *);
        void **vt = *(void ***)ms;
        DWORD caps = 0xFFFFFFFFu;
        XMM_CHECK("Quartz Seeking::CheckCapabilities", hr = ((check_caps_fn)vt[4])(ms, &caps));
        CHECK(hr == S_OK || hr == E_FAIL, "CheckCapabilities hr=0x%lx", (unsigned long)hr);
        /* IMediaSeeking: [3]=GetCapabilities, [4]=CheckCapabilities, [5]=IsFormatSupported, [6]=QueryPreferredFormat, [7]=GetTimeFormat, [8]=IsUsingTimeFormat */
        XMM_CHECK("Quartz Seeking::IsUsingTimeFormat", hr = ((is_using_fn)vt[8])(ms, &kIID_Bogus));
        CHECK(hr == S_FALSE, "IsUsingTimeFormat(bogus) hr=0x%lx", (unsigned long)hr);
        IUnknown_Release(ms);
    }

    /* dshow_render: VMR9 -> IVMRFilterConfig9::GetNumberOfStreams */
    IUnknown *vmr = NULL;
    hr = CoCreateInstance(&kCLSID_VideoMixingRenderer9, NULL, CLSCTX_INPROC_SERVER, &kIID_IVMRFilterConfig9, (void **)&vmr);
    CHECK(hr == S_OK && vmr != NULL, "CoCreateInstance(VMR9) hr=0x%lx", (unsigned long)hr);
    if (vmr) {
        typedef HRESULT (WINAPI *set_streams_fn)(IUnknown *, DWORD);
        typedef HRESULT (WINAPI *get_streams_fn)(IUnknown *, DWORD *);
        void **vt = *(void ***)vmr;
        DWORD n = 0;
        /* IVMRFilterConfig9: SetImageCompositor(3), SetNumberOfStreams(4), GetNumberOfStreams(5) */
        hr = ((set_streams_fn)vt[4])(vmr, 1);
        CHECK(hr == S_OK, "SetNumberOfStreams(1) hr=0x%lx", (unsigned long)hr);
        XMM_CHECK("VMR9 FilterConfig::GetNumberOfStreams", hr = ((get_streams_fn)vt[5])(vmr, &n));
        CHECK(hr == S_OK && n == 1, "GetNumberOfStreams hr=0x%lx n=%lu", (unsigned long)hr, (unsigned long)n);
        IUnknown_Release(vmr);
    }

    /* dshow_classes: AMTimeline -> GetGroupCount, EffectsEnabled, GetDefaultFPS */
    IUnknown *tl = NULL;
    hr = CoCreateInstance(&kCLSID_AMTimeline, NULL, CLSCTX_INPROC_SERVER, &kIID_IAMTimeline, (void **)&tl);
    CHECK(hr == S_OK && tl != NULL, "CoCreateInstance(AMTimeline) hr=0x%lx", (unsigned long)hr);
    if (tl) {
        typedef HRESULT (WINAPI *get_long_fn)(IUnknown *, LONG *);
        typedef HRESULT (WINAPI *get_bool_fn)(IUnknown *, BOOL *);
        typedef HRESULT (WINAPI *get_dbl_fn)(IUnknown *, double *);
        void **vt = *(void ***)tl;
        LONG gc = -1;
        BOOL eff = -1;
        double fps = 0.0;
        /* IAMTimeline: CreateEmptyNode(3), AddGroup(4), RemGroup(5), GetGroup(6), GetGroupCount(7) */
        XMM_CHECK("AMTimeline::GetGroupCount", hr = ((get_long_fn)vt[7])(tl, &gc));
        CHECK(hr == S_OK && gc == 0, "GetGroupCount hr=0x%lx gc=%ld", (unsigned long)hr, (long)gc);
        /* EffectsEnabled is slot 14, GetDefaultFPS is slot 19 */
        XMM_CHECK("AMTimeline::EffectsEnabled", hr = ((get_bool_fn)vt[14])(tl, &eff));
        CHECK(hr == S_OK, "EffectsEnabled hr=0x%lx", (unsigned long)hr);
        XMM_CHECK("AMTimeline::GetDefaultFPS", hr = ((get_dbl_fn)vt[19])(tl, &fps));
        CHECK(hr == S_OK && fps > 0.0, "GetDefaultFPS hr=0x%lx fps=%f", (unsigned long)hr, fps);
        IUnknown_Release(tl);
    }

    /* msxml: DOMDocument60 -> QI IDispatchEx */
    IUnknown *xdoc = NULL;
    hr = CoCreateInstance(&kCLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&xdoc);
    CHECK(hr == S_OK && xdoc != NULL, "CoCreateInstance(DOMDocument60) hr=0x%lx", (unsigned long)hr);
    if (xdoc) {
        IUnknown *dex = NULL, *bad = (IUnknown *)1;
        XMM_CHECK("MSXML DOMDoc QI IDispatchEx", hr = IUnknown_QueryInterface(xdoc, &kIID_IDispatchEx, (void **)&dex));
        CHECK(hr == S_OK && dex != NULL, "MSXML QI IDispatchEx hr=0x%lx", (unsigned long)hr);
        if (dex) {
            XMM_CHECK("MSXML NodeDispExObj::QI(Bogus)", hr = IUnknown_QueryInterface(dex, &kIID_Bogus, (void **)&bad));
            CHECK(hr == E_NOINTERFACE && bad == NULL, "MSXML NodeDispExObj QI bogus");
            IUnknown_Release(dex);
        }
        IUnknown_Release(xdoc);
    }

    /* dmusic: DirectMusic8 / Performance8 / Segment8 */
    IUnknown *dm = NULL;
    hr = CoCreateInstance(&kCLSID_DirectMusic, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusic8, (void **)&dm);
    CHECK(hr == S_OK && dm != NULL, "CoCreateInstance(DirectMusic) hr=0x%lx", (unsigned long)hr);
    if (dm) {
        typedef HRESULT (WINAPI *get_mc_fn)(IUnknown *, GUID *, IUnknown **);
        void **vt = *(void ***)dm;
        GUID cg = {0};
        IUnknown *bad = (IUnknown *)1;
        XMM_CHECK("DirectMusicObj::QI(Bogus)", hr = IUnknown_QueryInterface(dm, &kIID_Bogus, (void **)&bad));
        CHECK(hr == E_NOINTERFACE && bad == NULL, "DM QI bogus");
        XMM_CHECK("DirectMusicObj::GetMasterClock", hr = ((get_mc_fn)vt[7])(dm, &cg, NULL));
        CHECK(hr == S_OK, "DM GetMasterClock hr=0x%lx", (unsigned long)hr);
        IUnknown_Release(dm);
    }

#ifndef _WIN64
    /* dmime.dll (Performance/Segment) is 32-bit-only on Windows 11 */
    IUnknown *perf = NULL;
    hr = CoCreateInstance(&kCLSID_DirectMusicPerformance, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicPerformance8, (void **)&perf);
    CHECK(hr == S_OK && perf != NULL, "CoCreateInstance(DMPerformance) hr=0x%lx", (unsigned long)hr);
    if (perf) {
        typedef HRESULT (WINAPI *get_dw_fn)(IUnknown *, DWORD *);
        void **vt = *(void ***)perf;
        DWORD prep = 0, bump = 0;
        /* GetPrepareTime=8, GetBumperLength=10 */
        XMM_CHECK("DMPerf::GetPrepareTime", hr = ((get_dw_fn)vt[8])(perf, &prep));
        CHECK(hr == S_OK, "DMPerf GetPrepareTime hr=0x%lx", (unsigned long)hr);
        XMM_CHECK("DMPerf::GetBumperLength", hr = ((get_dw_fn)vt[10])(perf, &bump));
        CHECK(hr == S_OK, "DMPerf GetBumperLength hr=0x%lx", (unsigned long)hr);
        IUnknown_Release(perf);
    }

    IUnknown *seg = NULL;
    hr = CoCreateInstance(&kCLSID_DirectMusicSegment, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicSegment8, (void **)&seg);
    CHECK(hr == S_OK && seg != NULL, "CoCreateInstance(DMSegment) hr=0x%lx", (unsigned long)hr);
    if (seg) {
        IUnknown *seg2 = NULL;
        XMM_CHECK("DMSegment::QI(IDirectMusicSegment8)", hr = IUnknown_QueryInterface(seg, &kIID_IDirectMusicSegment8, (void **)&seg2));
        CHECK(hr == S_OK && seg2 != NULL, "DMSegment QI hr=0x%lx", (unsigned long)hr);
        if (seg2) IUnknown_Release(seg2);
        IUnknown_Release(seg);
    }
#endif

    /* richedit: msftedit.dll GetMathAlphanumericCode */
    HMODULE hre = LoadLibraryA("msftedit.dll");
    CHECK(hre != NULL, "LoadLibrary(msftedit.dll)");
    if (hre) {
        typedef HRESULT (WINAPI *math_code_fn)(DWORD, WCHAR *);
        math_code_fn fn = (math_code_fn)GetProcAddress(hre, "GetMathAlphanumericCode");
        CHECK(fn != NULL, "GetProcAddress(GetMathAlphanumericCode)");
        if (fn) {
            WCHAR out = 0;
            XMM_CHECK("richedit GetMathAlphanumericCode", hr = fn('A', &out));
            CHECK(SUCCEEDED(hr) || hr == E_INVALIDARG, "GetMathAlphanumericCode hr=0x%lx", (unsigned long)hr);
        }
        FreeLibrary(hre);
    }
}

/* ---- 3. H75-PRF-10 + PRF-07 + PRF-08: Cached builtins & TT_NOSP ---- */
static void test_advapi32_and_sec_cached(void)
{
    /* PRF-07: FindFirstFreeAce + SetAclInformation + SaferGetPolicyInformation */
    BYTE acl_buf[64];
    ACL *acl = (ACL *)acl_buf;
    CHECK(InitializeAcl(acl, sizeof(acl_buf), ACL_REVISION), "InitializeAcl");
    void *free_ace = NULL;
    BOOL ok = FALSE;
    XMM_CHECK("FindFirstFreeAce", ok = FindFirstFreeAce(acl, &free_ace));
    CHECK(ok && free_ace == (BYTE *)acl + sizeof(ACL), "FindFirstFreeAce ok=%d ptr=%p", ok, free_ace);

    ACL_REVISION_INFORMATION rev_info;
    rev_info.AclRevision = ACL_REVISION_DS;
    XMM_CHECK("SetAclInformation", ok = SetAclInformation(acl, &rev_info, sizeof(rev_info), AclRevisionInformation));
    CHECK(ok && acl->AclRevision == ACL_REVISION_DS, "SetAclInformation ok=%d rev=%u", ok, acl->AclRevision);

    HMODULE hadv = GetModuleHandleA("advapi32.dll");
    if (!hadv) hadv = LoadLibraryA("advapi32.dll");
    CHECK(hadv != NULL, "advapi32 loaded");
    if (hadv) {
        typedef BOOL (WINAPI *safer_get_pol_fn)(DWORD, DWORD, DWORD, void *, DWORD *, void *);
        safer_get_pol_fn pSaferGetPol = (safer_get_pol_fn)GetProcAddress(hadv, "SaferGetPolicyInformation");
        CHECK(pSaferGetPol != NULL, "SaferGetPolicyInformation present");
        if (pSaferGetPol) {
            DWORD lvls[8] = {0}, req = 0;
            XMM_CHECK("SaferGetPolicyInformation(size)", ok = pSaferGetPol(1, 1, 0, NULL, &req, NULL));
            CHECK(!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER && req == 20, "SaferGetPolicyInformation size req=%lu", (unsigned long)req);
            XMM_CHECK("SaferGetPolicyInformation(data)", ok = pSaferGetPol(1, 1, sizeof(lvls), lvls, &req, NULL));
            CHECK(ok && req == 20, "SaferGetPolicyInformation data ok=%d req=%lu", ok, (unsigned long)req);
        }

        /* advapi32_ext cached api<F>: GetExplicitEntriesFromAclW (cold + warm) */
        for (int i = 0; i < 3; i++) {
            ULONG cnt = 99;
            EXPLICIT_ACCESSW *ea = NULL;
            DWORD err = GetExplicitEntriesFromAclW(acl, &cnt, &ea);
            CHECK(err == ERROR_SUCCESS && cnt == 0, "GetExplicitEntriesFromAclW iter=%d err=%lu", i, (unsigned long)err);
            if (ea) LocalFree(ea);
        }

        /* advapi32_sec_audit_ext cached lookup_api (incl. AuditLookupCategoryNameA via sechost!) */
        typedef BOOLEAN (WINAPI *audit_guid_fn)(ULONG, GUID *);
        typedef BOOLEAN (WINAPI *audit_name_a_fn)(const GUID *, char **);
        typedef VOID (WINAPI *audit_free_fn)(void *);
        typedef BOOL (WINAPI *valid_rel_sd_fn)(PSECURITY_DESCRIPTOR, ULONG, PULONG);
        audit_guid_fn pGuid = (audit_guid_fn)GetProcAddress(hadv, "AuditLookupCategoryGuidFromCategoryId");
        audit_name_a_fn pNameA = (audit_name_a_fn)GetProcAddress(hadv, "AuditLookupCategoryNameA");
        audit_free_fn pAuditFree = (audit_free_fn)GetProcAddress(hadv, "AuditFree");
        valid_rel_sd_fn pValidRel = (valid_rel_sd_fn)GetProcAddress(hadv, "IsValidRelativeSecurityDescriptor");
        if (pGuid && pNameA) {
            GUID cg = {0};
            CHECK(pGuid(0, &cg), "AuditLookupCategoryGuidFromCategoryId(0)");
            for (int i = 0; i < 3; i++) {
                char *nm = NULL;
                BOOLEAN r = pNameA(&cg, &nm);
                CHECK(r && nm && nm[0] != 0, "AuditLookupCategoryNameA iter=%d r=%d", i, r);
                if (nm) {
                    if (pAuditFree) pAuditFree(nm);
                    else HeapFree(GetProcessHeap(), 0, nm);
                }
            }
        }
        if (pValidRel) {
            ULONG err = 0;
            for (int i = 0; i < 2; i++) {
                BOOL r = pValidRel(NULL, 0, &err);
                CHECK(!r, "IsValidRelativeSecurityDescriptor(NULL) iter=%d", i);
            }
        }

        /* advapi32_lsa_efs_safer cached lookup_api: CreateCodeAuthzLevel / CloseCodeAuthzLevel */
        typedef BOOL (WINAPI *create_ca_fn)(DWORD, DWORD, DWORD, void **, void *);
        typedef BOOL (WINAPI *close_ca_fn)(void *);
        create_ca_fn pCreateCA = (create_ca_fn)GetProcAddress(hadv, "CreateCodeAuthzLevel");
        close_ca_fn pCloseCA = (close_ca_fn)GetProcAddress(hadv, "CloseCodeAuthzLevel");
        if (pCreateCA && pCloseCA) {
            for (int i = 0; i < 2; i++) {
                void *lvl = NULL;
                CHECK(pCreateCA(1, 0x40000, 1, &lvl, NULL) && lvl != NULL, "CreateCodeAuthzLevel iter=%d", i);
                if (lvl) CHECK(pCloseCA(lvl), "CloseCodeAuthzLevel iter=%d", i);
            }
        }
    }

    /* p2_security_ext cached sec_api: ntdsapi DsMakeSpnA / DsMakeSpnW (GetComputerNameA/W) */
    HMODULE hntds = LoadLibraryA("ntdsapi.dll");
    CHECK(hntds != NULL, "LoadLibrary(ntdsapi.dll)");
    if (hntds) {
        typedef DWORD (WINAPI *make_spn_a_fn)(const char *, const char *, const char *, USHORT, const char *, DWORD *, char *);
        typedef DWORD (WINAPI *make_spn_w_fn)(const WCHAR *, const WCHAR *, const WCHAR *, USHORT, const WCHAR *, DWORD *, WCHAR *);
        make_spn_a_fn pA = (make_spn_a_fn)GetProcAddress(hntds, "DsMakeSpnA");
        make_spn_w_fn pW = (make_spn_w_fn)GetProcAddress(hntds, "DsMakeSpnW");
        if (pA) {
            for (int i = 0; i < 2; i++) {
                char buf[256]; DWORD len = 256;
                DWORD err = pA("HTTP", "host.example.com", NULL, 0, NULL, &len, buf);
                CHECK(err == ERROR_SUCCESS && strcmp(buf, "HTTP/host.example.com") == 0, "DsMakeSpnA iter=%d err=%lu", i, (unsigned long)err);
            }
        }
        if (pW) {
            for (int i = 0; i < 2; i++) {
                WCHAR buf[256]; DWORD len = 256;
                DWORD err = pW(L"HTTP", L"host.example.com", NULL, 0, NULL, &len, buf);
                CHECK(err == ERROR_SUCCESS && wcscmp(buf, L"HTTP/host.example.com") == 0, "DsMakeSpnW iter=%d err=%lu", i, (unsigned long)err);
            }
        }
        FreeLibrary(hntds);
    }

    /* p2_security_ext cached sec_api: authz AuthzInitializeResourceManager + ContextFromToken */
    HMODULE hauthz = LoadLibraryA("authz.dll");
    CHECK(hauthz != NULL, "LoadLibrary(authz.dll)");
    if (hauthz) {
        typedef BOOL (WINAPI *init_rm_fn)(DWORD, void *, void *, void *, const WCHAR *, HANDLE *);
        typedef BOOL (WINAPI *free_rm_fn)(HANDLE);
        typedef BOOL (WINAPI *ctx_tok_fn)(DWORD, HANDLE, HANDLE, PLARGE_INTEGER, LUID, void *, HANDLE *);
        typedef BOOL (WINAPI *free_ctx_fn)(HANDLE);
        init_rm_fn pInitRM = (init_rm_fn)GetProcAddress(hauthz, "AuthzInitializeResourceManager");
        free_rm_fn pFreeRM = (free_rm_fn)GetProcAddress(hauthz, "AuthzFreeResourceManager");
        ctx_tok_fn pCtxTok = (ctx_tok_fn)GetProcAddress(hauthz, "AuthzInitializeContextFromToken");
        free_ctx_fn pFreeCtx = (free_ctx_fn)GetProcAddress(hauthz, "AuthzFreeContext");
        if (pInitRM && pFreeRM && pCtxTok && pFreeCtx) {
            HANDLE rm = NULL;
            CHECK(pInitRM(1 /* AUTHZ_RM_FLAG_NO_AUDIT */, NULL, NULL, NULL, L"h75", &rm) && rm, "AuthzInitializeResourceManager");
            HANDLE tok = NULL;
            if (rm && OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
                for (int i = 0; i < 2; i++) {
                    HANDLE ctx = NULL;
                    LUID id = { 1, 0 };
                    CHECK(pCtxTok(0, tok, rm, NULL, id, NULL, &ctx) && ctx, "AuthzInitializeContextFromToken iter=%d", i);
                    if (ctx) pFreeCtx(ctx);
                }
                CloseHandle(tok);
            }
            if (rm) pFreeRM(rm);
        }
        FreeLibrary(hauthz);
    }
}

/* ---- 4. oleaut32_ext (PRF-08) + ole32_comcat + ole32_ole ---- */
static const GUID kCLSID_StdComponentCategoriesMgr = { 0x0002E005, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_ICatRegister                = { 0x0002E012, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kTestTypeGuid                    = { 0x75751440, 0x1111, 0x2222, { 0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA } };
static const GUID kTestCatGuid                     = { 0x75751441, 0x1111, 0x2222, { 0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xBB } };

typedef struct { GUID catid; DWORD lcid; WCHAR desc[128]; } CATINFO_t;

static void test_oleaut_and_ole32(void)
{
    /* oleaut32_ext PRF-08: CreateTypeLibView::{GetTypeInfo,GetTypeInfoOfGuid}, CreateTypeInfoView::GetContainingTypeLib */
    ICreateTypeLib2 *ctl2 = NULL;
    HRESULT hr = CreateTypeLib2(SYS_WIN32, L"Z:\\tmp\\h75_p2_perf2_dummy.tlb", &ctl2);
    CHECK(hr == S_OK && ctl2 != NULL, "CreateTypeLib2 hr=0x%lx", (unsigned long)hr);
    if (ctl2) {
        ICreateTypeInfo *cti = NULL;
        hr = ICreateTypeLib2_CreateTypeInfo(ctl2, L"H75Iface", TKIND_INTERFACE, &cti);
        CHECK(hr == S_OK && cti != NULL, "CreateTypeInfo hr=0x%lx", (unsigned long)hr);
        if (cti) {
            hr = ICreateTypeInfo_SetGuid(cti, &kTestTypeGuid);
            CHECK(hr == S_OK, "SetGuid hr=0x%lx", (unsigned long)hr);
            ICreateTypeInfo_Release(cti);
        }

        ITypeLib *tl = NULL;
        hr = ICreateTypeLib2_QueryInterface(ctl2, &IID_ITypeLib, (void **)&tl);
        CHECK(hr == S_OK && tl != NULL, "QI ITypeLib hr=0x%lx", (unsigned long)hr);
        if (tl) {
            ITypeInfo *ti = NULL, *ti2 = NULL;
            XMM_CHECK("CreateTypeLibView::GetTypeInfo", hr = ITypeLib_GetTypeInfo(tl, 0, &ti));
            CHECK(hr == S_OK && ti != NULL, "CreateTypeLibView::GetTypeInfo hr=0x%lx", (unsigned long)hr);
            XMM_CHECK("CreateTypeLibView::GetTypeInfoOfGuid", hr = ITypeLib_GetTypeInfoOfGuid(tl, &kTestTypeGuid, &ti2));
            CHECK(hr == S_OK && ti2 != NULL, "CreateTypeLibView::GetTypeInfoOfGuid hr=0x%lx", (unsigned long)hr);
            if (ti) {
                ITypeLib *owner = NULL;
                UINT idx = 99;
                XMM_CHECK("CreateTypeInfoView::GetContainingTypeLib", hr = ITypeInfo_GetContainingTypeLib(ti, &owner, &idx));
                CHECK(hr == S_OK && owner != NULL && idx == 0, "GetContainingTypeLib hr=0x%lx idx=%u", (unsigned long)hr, idx);
                if (owner) ITypeLib_Release(owner);
                ITypeInfo_Release(ti);
            }
            if (ti2) ITypeInfo_Release(ti2);
            ITypeLib_Release(tl);
        }
        ICreateTypeLib2_Release(ctl2);
    }

    /* ole32_comcat: RegisterCategories (exercises TT_ADV("RegSetValueExW")) */
    IUnknown *cr = NULL;
    hr = CoCreateInstance(&kCLSID_StdComponentCategoriesMgr, NULL, CLSCTX_INPROC_SERVER, &kIID_ICatRegister, (void **)&cr);
    CHECK(hr == S_OK && cr != NULL, "CoCreateInstance(CatMgr) hr=0x%lx", (unsigned long)hr);
    if (cr) {
        typedef HRESULT (WINAPI *reg_cat_fn)(IUnknown *, ULONG, CATINFO_t *);
        typedef HRESULT (WINAPI *unreg_cat_fn)(IUnknown *, ULONG, GUID *);
        void **vt = *(void ***)cr;
        CATINFO_t ci;
        memset(&ci, 0, sizeof(ci));
        ci.catid = kTestCatGuid;
        ci.lcid = 0x0409;
        wcscpy(ci.desc, L"H75Perf2Cat");
        for (int i = 0; i < 2; i++) {
            hr = ((reg_cat_fn)vt[3])(cr, 1, &ci);
            CHECK(hr == S_OK, "RegisterCategories iter=%d hr=0x%lx", i, (unsigned long)hr);
        }
        GUID g = kTestCatGuid;
        hr = ((unreg_cat_fn)vt[4])(cr, 1, &g);
        CHECK(hr == S_OK, "UnRegisterCategories hr=0x%lx", (unsigned long)hr);
        IUnknown_Release(cr);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    test_mshtml();
    test_media_xml_richedit();
    test_advapi32_and_sec_cached();
    test_oleaut_and_ole32();

    CoUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H75_P2_PERF2_1440 FAILED: %ld/%ld checks failed\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H75_P2_PERF2_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
