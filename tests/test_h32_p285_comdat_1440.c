/*
 * Hunt 31-32 COMDAT + Unify + D3D10 regression test (w1440-h32-p285-comdat):
 *   1. src/p2_launcher_ui_classes.cpp (H32-AV-05 + H32-UNIFY-02):
 *      - Non-COMDAT probe/poke fault recovery across UIAnimationVariable/Storyboard
 *        (GetTag, AddKeyframeAfterTransition), ACLMulti::Expand (p2_peek_wlen),
 *        ActiveIMM EnumInputContext::Next, LocalThumbnailCache::GetThumbnail,
 *        FileOperation::Advise, and WinRT AnalyticsVersionInfo::get_DeviceFamilyVersion.
 *      - ComBox (tt::ComBoxNode<tt::IUnknown>) refcount balance across SetTag/GetTag
 *        normal & RO-fault paths.
 *   2. src/d3d10.cpp (H31-GFX-09):
 *      - EffectImpl::GetConstantBufferByName, GetVariableByName, GetVariableBySemantic,
 *        and GetTechniqueByName return invalid sentinels on PAGE_NOACCESS strings and
 *        valid objects on matching strings.
 *   3. src/d3drm.cpp (H32-UNIFY-02):
 *      - ComHolder (tt::ComBoxNode) refcount balance via Frame::SetTexture/GetTexture
 *        (valid + RO fault + clear).
 *   4. src/mfformat.cpp (H32-UNIFY-02):
 *      - EvrComBox (tt::ComBoxNode) refcount balance via MFVideoMixer9
 *        ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER) and SetInputType/GetInputCurrentType.
 *   5. src/mfplay.cpp (H32-UNIFY-02):
 *      - ComBox (tt::ComBoxNode) refcount balance via MFPCreateMediaPlayer callback
 *        retention and clean release on Shutdown + Release.
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <shlguid.h>
#include <shobjidl.h>
#include <uianimation.h>
#include <dimm.h>
#include <thumbcache.h>
#include <d3drm.h>
#define D3DCOLORVALUE_DEFINED
#include <d3d10_1.h>
#include <d3d10effect.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

static void *g_noaccess = NULL;
static void *g_ro = NULL;

/* ---- Reusable refcount-tracking guest IUnknown ---- */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
} TrackUnk;

static HRESULT WINAPI tunk_qi(IUnknown *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IFileOperationProgressSink)) {
        IUnknown_AddRef(iface);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tunk_addref(IUnknown *iface) { return (ULONG)InterlockedIncrement(&((TrackUnk *)iface)->refs); }
static ULONG WINAPI tunk_release(IUnknown *iface) { return (ULONG)InterlockedDecrement(&((TrackUnk *)iface)->refs); }
static const IUnknownVtbl g_tunk_vtbl = { tunk_qi, tunk_addref, tunk_release };

static HRESULT WINAPI tsink_noop(void *iface) { (void)iface; return S_OK; }
static void *g_tsink_vtbl[17] = {
    (void *)tunk_qi, (void *)tunk_addref, (void *)tunk_release,
    (void *)tsink_noop, (void *)tsink_noop, (void *)tsink_noop, (void *)tsink_noop,
    (void *)tsink_noop, (void *)tsink_noop, (void *)tsink_noop, (void *)tsink_noop,
    (void *)tsink_noop, (void *)tsink_noop, (void *)tsink_noop, (void *)tsink_noop,
    (void *)tsink_noop, (void *)tsink_noop
};

/* ---- Reusable IMFPMediaPlayerCallback ---- */
typedef struct {
    void **lpVtbl;
    LONG refs;
    LONG events;
} TrackMfpCb;

static HRESULT WINAPI mfp_cb_qi(void *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&((TrackMfpCb *)iface)->refs);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mfp_cb_addref(void *iface) { return (ULONG)InterlockedIncrement(&((TrackMfpCb *)iface)->refs); }
static ULONG WINAPI mfp_cb_release(void *iface) { return (ULONG)InterlockedDecrement(&((TrackMfpCb *)iface)->refs); }
static void WINAPI mfp_cb_event(void *iface, void *hdr) { (void)hdr; InterlockedIncrement(&((TrackMfpCb *)iface)->events); }
static void *g_mfp_cb_vtbl[4] = { (void *)mfp_cb_qi, (void *)mfp_cb_addref, (void *)mfp_cb_release, (void *)mfp_cb_event };

/* =========================================================================
 * 1. p2_launcher_ui_classes.cpp (H32-AV-05 + H32-UNIFY-02)
 * ========================================================================= */
static const GUID kClsid_UIAnimationManager           = { 0x4c1fc63a, 0x695c, 0x47e8, { 0xa3, 0x39, 0x1a, 0x19, 0x4b, 0xe3, 0xd0, 0xb8 } };
static const GUID kClsid_UIAnimationTransitionLibrary = { 0x1d6322ad, 0xaa85, 0x4ef5, { 0xa8, 0x28, 0x86, 0xd7, 0x10, 0x67, 0xd1, 0x45 } };
static const GUID kClsid_ACLMulti                     = { 0x00bb2765, 0x6a77, 0x11d0, { 0xa5, 0x35, 0x00, 0xc0, 0x4f, 0xd7, 0xd0, 0x62 } };
static const GUID kClsid_CActiveIMM                   = { 0x4955dd33, 0xb159, 0x11d0, { 0x8f, 0xcf, 0x00, 0xaa, 0x00, 0x6b, 0xcc, 0x59 } };
static const GUID kClsid_LocalThumbnailCache          = { 0x50ef4544, 0xac9f, 0x4a8e, { 0xb2, 0x1b, 0x8a, 0x26, 0x18, 0x0d, 0xb1, 0x3f } };
static const GUID kClsid_FileOperation                = { 0x3ad05575, 0x8857, 0x4850, { 0x92, 0x77, 0x11, 0xb8, 0x5b, 0xdb, 0x8e, 0x09 } };
static const GUID kClsid_ShellItem                    = { 0x9ac9fbe1, 0xe0a2, 0x4ad6, { 0xb4, 0xee, 0xe2, 0x12, 0x01, 0x3e, 0xa9, 0x17 } };

static void test_p2_launcher_ui_classes(void)
{
    /* 1a. UIAnimationVariable & UIAnimationStoryboard: ComBox + p2_poke fault recovery */
    IUIAnimationManager *mgr = NULL;
    HRESULT hr = CoCreateInstance(&kClsid_UIAnimationManager, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IUIAnimationManager, (void **)&mgr);
    CHECK(hr == S_OK && mgr != NULL, "CoCreateInstance(UIAnimationManager) hr=%#lx", (unsigned long)hr);
    if (mgr) {
        IUIAnimationVariable *var = NULL;
        hr = IUIAnimationManager_CreateAnimationVariable(mgr, 1.0, &var);
        CHECK(hr == S_OK && var != NULL, "CreateAnimationVariable hr=%#lx", (unsigned long)hr);
        if (var) {
            TrackUnk tag = { &g_tunk_vtbl, 1 };
            hr = IUIAnimationVariable_SetTag(var, (IUnknown *)&tag, 0x1440u);
            CHECK(hr == S_OK && tag.refs == 2, "Var::SetTag hr=%#lx refs=%ld", (unsigned long)hr, (long)tag.refs);

            hr = IUIAnimationVariable_GetTag(var, (IUnknown **)g_ro, (UINT32 *)g_ro);
            CHECK(hr == E_POINTER && tag.refs == 2, "Var::GetTag(RO,RO) hr=%#lx refs=%ld", (unsigned long)hr, (long)tag.refs);

            UINT32 id = 0;
            hr = IUIAnimationVariable_GetTag(var, (IUnknown **)g_ro, &id);
            CHECK(hr == E_POINTER && tag.refs == 2, "Var::GetTag(RO,&id) hr=%#lx refs=%ld", (unsigned long)hr, (long)tag.refs);

            IUnknown *got = NULL;
            id = 0;
            hr = IUIAnimationVariable_GetTag(var, &got, &id);
            CHECK(hr == S_OK && got == (IUnknown *)&tag && id == 0x1440u && tag.refs == 3,
                  "Var::GetTag(valid) hr=%#lx id=%#x refs=%ld", (unsigned long)hr, (unsigned)id, (long)tag.refs);
            if (got) IUnknown_Release(got);
            CHECK(tag.refs == 2, "Var tag refs after release=%ld", (long)tag.refs);

            hr = IUIAnimationVariable_SetTag(var, NULL, 0);
            CHECK(hr == S_OK && tag.refs == 1, "Var::SetTag(NULL) hr=%#lx refs=%ld", (unsigned long)hr, (long)tag.refs);
            IUIAnimationVariable_Release(var);
        }

        IUIAnimationStoryboard *sb = NULL;
        TrackUnk stag = { &g_tunk_vtbl, 1 };
        hr = IUIAnimationManager_CreateStoryboard(mgr, &sb);
        CHECK(hr == S_OK && sb != NULL, "CreateStoryboard hr=%#lx", (unsigned long)hr);
        if (sb) {
            hr = IUIAnimationStoryboard_SetTag(sb, (IUnknown *)&stag, 0x285u);
            CHECK(hr == S_OK && stag.refs == 2, "SB::SetTag hr=%#lx refs=%ld", (unsigned long)hr, (long)stag.refs);
            hr = IUIAnimationStoryboard_GetTag(sb, (IUnknown **)g_ro, NULL);
            CHECK(hr == E_POINTER && stag.refs == 2, "SB::GetTag(RO) hr=%#lx refs=%ld", (unsigned long)hr, (long)stag.refs);

            IUIAnimationTransitionLibrary *lib = NULL;
            hr = CoCreateInstance(&kClsid_UIAnimationTransitionLibrary, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IUIAnimationTransitionLibrary, (void **)&lib);
            if (hr == S_OK && lib) {
                IUIAnimationTransition *tr = NULL;
                hr = IUIAnimationTransitionLibrary_CreateInstantaneousTransition(lib, 2.0, &tr);
                if (hr == S_OK && tr) {
                    hr = IUIAnimationStoryboard_AddKeyframeAfterTransition(sb, tr, (UI_ANIMATION_KEYFRAME *)g_ro);
                    CHECK(hr == E_POINTER, "SB::AddKeyframeAfterTransition(RO) hr=%#lx", (unsigned long)hr);
                    UI_ANIMATION_KEYFRAME kf = NULL;
                    hr = IUIAnimationStoryboard_AddKeyframeAfterTransition(sb, tr, &kf);
                    CHECK(hr == S_OK && kf != NULL, "SB::AddKeyframeAfterTransition(valid) hr=%#lx", (unsigned long)hr);
                    IUIAnimationTransition_Release(tr);
                }
                IUIAnimationTransitionLibrary_Release(lib);
            }
            IUIAnimationStoryboard_Release(sb);
        }
        IUIAnimationManager_Release(mgr);
        CHECK(stag.refs == 1, "SB+Mgr dtor dropped ComBox refs=%ld", (long)stag.refs);
    }

    /* 1b. ACLMulti::Expand (p2_peek_wlen fault recovery; slot 3 on IACList) */
    void **acl = NULL;
    hr = CoCreateInstance(&kClsid_ACLMulti, NULL, CLSCTX_INPROC_SERVER, &IID_IACList, (void **)&acl);
    CHECK(hr == S_OK && acl != NULL, "CoCreateInstance(ACLMulti) hr=%#lx", (unsigned long)hr);
    if (acl) {
        typedef HRESULT (WINAPI *expand_fn)(void *, LPCWSTR);
        expand_fn pExpand = (expand_fn)(*(void ***)acl)[3];
        hr = pExpand(acl, (LPCWSTR)g_noaccess);
        CHECK(hr == E_INVALIDARG, "ACLMulti::Expand(noaccess) hr=%#lx", (unsigned long)hr);
        hr = pExpand(acl, L"C:\\");
        CHECK(hr == S_OK, "ACLMulti::Expand(valid) hr=%#lx", (unsigned long)hr);
        IUnknown_Release((IUnknown *)acl);
    }

    /* 1c. ActiveIMM EnumInputContext::Next (tt_probe_poke_copy fault recovery) */
    IActiveIMMApp *imm = NULL;
    hr = CoCreateInstance(&kClsid_CActiveIMM, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveIMMApp, (void **)&imm);
    CHECK(hr == S_OK && imm != NULL, "CoCreateInstance(CActiveIMM) hr=%#lx", (unsigned long)hr);
    if (imm) {
        HIMC hc = NULL;
        hr = IActiveIMMApp_CreateContext(imm, &hc);
        CHECK(hr == S_OK && hc != NULL, "ActiveIMM::CreateContext hr=%#lx", (unsigned long)hr);
        IEnumInputContext *en = NULL;
        hr = IActiveIMMApp_EnumInputContext(imm, 0, &en);
        CHECK(hr == S_OK && en != NULL, "ActiveIMM::EnumInputContext hr=%#lx", (unsigned long)hr);
        if (en) {
            hr = IEnumInputContext_Next(en, 1, (HIMC *)g_ro, NULL);
            CHECK(hr == E_POINTER, "EnumInputContext::Next(RO) hr=%#lx", (unsigned long)hr);
            HIMC out_h = NULL;
            ULONG got = 0;
            hr = IEnumInputContext_Next(en, 1, &out_h, &got);
            CHECK(SUCCEEDED(hr) && got == 1 && out_h != NULL, "EnumInputContext::Next(valid) hr=%#lx got=%lu", (unsigned long)hr, (unsigned long)got);
            IEnumInputContext_Release(en);
        }
        if (hc) IActiveIMMApp_DestroyContext(imm, hc);
        IActiveIMMApp_Release(imm);
    }

    /* 1d. LocalThumbnailCache::GetThumbnail (p2_poke / tt_probe_poke_copy fault recovery) */
    IThumbnailCache *tc = NULL;
    hr = CoCreateInstance(&kClsid_LocalThumbnailCache, NULL, CLSCTX_INPROC_SERVER, &IID_IThumbnailCache, (void **)&tc);
    CHECK(hr == S_OK && tc != NULL, "CoCreateInstance(LocalThumbnailCache) hr=%#lx", (unsigned long)hr);
    if (tc) {
        IShellItem *item = NULL;
        hr = CoCreateInstance(&kClsid_ShellItem, NULL, CLSCTX_INPROC_SERVER, &IID_IShellItem, (void **)&item);
        if (hr == S_OK && item) {
            hr = IThumbnailCache_GetThumbnail(tc, item, 64, 0, (ISharedBitmap **)g_ro, (WTS_CACHEFLAGS *)g_ro, (WTS_THUMBNAILID *)g_ro);
            CHECK(hr == E_POINTER, "LocalThumbnailCache::GetThumbnail(RO) hr=%#lx", (unsigned long)hr);
            ISharedBitmap *sbmp = NULL;
            WTS_CACHEFLAGS flags = 99;
            WTS_THUMBNAILID tid;
            memset(&tid, 0, sizeof(tid));
            hr = IThumbnailCache_GetThumbnail(tc, item, 64, 0, &sbmp, &flags, &tid);
            CHECK(hr == S_OK && sbmp != NULL && flags == 0, "LocalThumbnailCache::GetThumbnail(valid) hr=%#lx flags=%u", (unsigned long)hr, (unsigned)flags);
            if (sbmp) ISharedBitmap_Release(sbmp);
            IShellItem_Release(item);
        }
        IThumbnailCache_Release(tc);
    }

    /* 1e. FileOperation::Advise (p2_poke fault recovery + sink cleanup) */
    IFileOperation *fop = NULL;
    hr = CoCreateInstance(&kClsid_FileOperation, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOperation, (void **)&fop);
    CHECK(hr == S_OK && fop != NULL, "CoCreateInstance(FileOperation) hr=%#lx", (unsigned long)hr);
    if (fop) {
        TrackUnk sink = { (const IUnknownVtbl *)g_tsink_vtbl, 1 };
        hr = IFileOperation_Advise(fop, (IFileOperationProgressSink *)&sink, (DWORD *)g_ro);
        CHECK(hr == E_POINTER && sink.refs == 1, "FileOperation::Advise(RO) hr=%#lx refs=%ld", (unsigned long)hr, (long)sink.refs);
        DWORD cookie = 0;
        hr = IFileOperation_Advise(fop, (IFileOperationProgressSink *)&sink, &cookie);
        CHECK(hr == S_OK && cookie != 0 && sink.refs == 2, "FileOperation::Advise(valid) hr=%#lx cookie=%lu refs=%ld",
              (unsigned long)hr, (unsigned long)cookie, (long)sink.refs);
        if (cookie) IFileOperation_Unadvise(fop, cookie);
        CHECK(sink.refs == 1, "FileOperation::Unadvise refs=%ld", (long)sink.refs);
        IFileOperation_Release(fop);
    }

    /* 1f. WinRT AnalyticsVersionInfo::get_DeviceFamilyVersion (PEB tt_probe_peek_copy) */
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (hcb) {
        typedef HRESULT (WINAPI *win_create_str_fn)(LPCWSTR, UINT32, void **);
        typedef HRESULT (WINAPI *win_del_str_fn)(void *);
        typedef LPCWSTR (WINAPI *win_raw_buf_fn)(void *, UINT32 *);
        typedef HRESULT (WINAPI *ro_get_af_fn)(void *, REFIID, void **);
        win_create_str_fn pCreateStr = (win_create_str_fn)(void *)GetProcAddress(hcb, "WindowsCreateString");
        win_del_str_fn pDelStr = (win_del_str_fn)(void *)GetProcAddress(hcb, "WindowsDeleteString");
        win_raw_buf_fn pRawBuf = (win_raw_buf_fn)(void *)GetProcAddress(hcb, "WindowsGetStringRawBuffer");
        ro_get_af_fn pRoGetAF = (ro_get_af_fn)(void *)GetProcAddress(hcb, "RoGetActivationFactory");
        if (pCreateStr && pDelStr && pRawBuf && pRoGetAF) {
            static const GUID kIID_IAnalyticsInfoStatics = { 0x1d5ee066, 0x188d, 0x5ba9, { 0x43, 0x87, 0xac, 0xae, 0xb0, 0xe7, 0xe3, 0x05 } };
            const WCHAR cls[] = L"Windows.System.Profile.AnalyticsInfo";
            void *hcls = NULL;
            if (pCreateStr(cls, (UINT32)(sizeof(cls) / sizeof(WCHAR) - 1), &hcls) == S_OK && hcls) {
                void **statics = NULL;
                hr = pRoGetAF(hcls, &kIID_IAnalyticsInfoStatics, (void **)&statics);
                CHECK(hr == S_OK && statics != NULL, "RoGetActivationFactory(AnalyticsInfo) hr=%#lx", (unsigned long)hr);
                if (hr == S_OK && statics) {
                    /* IInspectable (6 slots) + slot 6: get_VersionInfo */
                    typedef HRESULT (WINAPI *get_vi_fn)(void *, void **);
                    void **vi = NULL;
                    hr = ((get_vi_fn)(*(void ***)statics)[6])(statics, (void **)&vi);
                    CHECK(hr == S_OK && vi != NULL, "AnalyticsInfo::get_VersionInfo hr=%#lx", (unsigned long)hr);
                    if (hr == S_OK && vi) {
                        /* slot 7: get_DeviceFamilyVersion */
                        typedef HRESULT (WINAPI *get_ver_fn)(void *, void **);
                        hr = ((get_ver_fn)(*(void ***)vi)[7])(vi, (void **)g_ro);
                        CHECK(FAILED(hr), "get_DeviceFamilyVersion(RO) hr=%#lx", (unsigned long)hr);
                        void *hver = NULL;
                        hr = ((get_ver_fn)(*(void ***)vi)[7])(vi, &hver);
                        UINT32 vlen = 0;
                        LPCWSTR vbuf = hver ? pRawBuf(hver, &vlen) : NULL;
                        CHECK(hr == S_OK && hver != NULL && vbuf && vlen > 0, "get_DeviceFamilyVersion(valid) hr=%#lx len=%u",
                              (unsigned long)hr, (unsigned)vlen);
                        if (hver) pDelStr(hver);
                        IUnknown_Release((IUnknown *)vi);
                    }
                    IUnknown_Release((IUnknown *)statics);
                }
                pDelStr(hcls);
            }
        }
    }
}

/* =========================================================================
 * 2. d3d10.cpp (H31-GFX-09): EffectImpl::Get*ByName/GetVariableBySemantic
 * ========================================================================= */
typedef struct { unsigned char buf[1024]; UINT len; } FxBuf;
static void fx_bytes(FxBuf *b, const void *p, UINT n) { memcpy(b->buf + b->len, p, n); b->len += n; }
static void fx_u32(FxBuf *b, UINT v) { fx_bytes(b, &v, 4); }
static UINT fx_str(FxBuf *b, const char *s) { UINT off = b->len; fx_bytes(b, s, (UINT)strlen(s) + 1); return off; }

static size_t build_min_fx10(unsigned char *out)
{
    FxBuf u = {{0}, 0}, s = {{0}, 0}, fx10 = {{0}, 0};
    fx_u32(&u, 0);
    UINT n_glob = fx_str(&u, "$Globals");
    UINT n_float = fx_str(&u, "float");
    UINT n_val = fx_str(&u, "gVal");
    UINT n_sem = fx_str(&u, "WORLD");
    UINT n_t0 = fx_str(&u, "Tech0");
    UINT n_p0 = fx_str(&u, "Pass0");

    UINT ty_f = u.len;
    fx_u32(&u, n_float); fx_u32(&u, 1); fx_u32(&u, 0); fx_u32(&u, 4); fx_u32(&u, 16); fx_u32(&u, 4);
    fx_u32(&u, 1u | (1u << 3) | (1u << 8) | (1u << 11));

    /* cbuffer $Globals (1 var: gVal : WORLD) */
    fx_u32(&s, n_glob); fx_u32(&s, 16); fx_u32(&s, 0); fx_u32(&s, 1); fx_u32(&s, 0xffffffffu); fx_u32(&s, 0);
    fx_u32(&s, n_val); fx_u32(&s, ty_f); fx_u32(&s, n_sem); fx_u32(&s, 0); fx_u32(&s, 0); fx_u32(&s, 0); fx_u32(&s, 0);

    /* Technique Tech0 -> 1 empty pass Pass0 */
    fx_u32(&s, n_t0); fx_u32(&s, 1); fx_u32(&s, 0);
    fx_u32(&s, n_p0); fx_u32(&s, 0); fx_u32(&s, 0);

    UINT hdr[19];
    memset(hdr, 0, sizeof(hdr));
    hdr[0] = 0xfeff1001u; hdr[1] = 1; hdr[2] = 1; hdr[3] = 0; hdr[7] = 1; hdr[8] = u.len;
    fx_bytes(&fx10, hdr, sizeof(hdr));
    fx_bytes(&fx10, u.buf, u.len);
    fx_bytes(&fx10, s.buf, s.len);

    memset(out, 0, 36);
    memcpy(out, "DXBC", 4);
    UINT total = 36u + 8u + fx10.len, one = 1u, off = 36u, tag = 0x30315846u;
    memcpy(out + 20, &one, 4);
    memcpy(out + 24, &total, 4);
    memcpy(out + 28, &one, 4);
    memcpy(out + 32, &off, 4);
    memcpy(out + 36, &tag, 4);
    memcpy(out + 40, &fx10.len, 4);
    memcpy(out + 44, fx10.buf, fx10.len);
    return total;
}

static void test_d3d10(void)
{
    HMODULE mod = LoadLibraryA("d3d10.dll");
    CHECK(mod != NULL, "load d3d10.dll");
    if (!mod) return;
    typedef HRESULT (WINAPI *create_fx_fn)(void *, SIZE_T, UINT, ID3D10Device *, ID3D10EffectPool *, ID3D10Effect **);
    create_fx_fn pCreateFx = (create_fx_fn)(void *)GetProcAddress(mod, "D3D10CreateEffectFromMemory");
    CHECK(pCreateFx != NULL, "D3D10CreateEffectFromMemory export");
    if (!pCreateFx) return;

    unsigned char blob[1536];
    size_t sz = build_min_fx10(blob);
    TrackUnk dev = { &g_tunk_vtbl, 1 };
    ID3D10Effect *fx = NULL;
    HRESULT hr = pCreateFx(blob, sz, 0, (ID3D10Device *)&dev, NULL, &fx);
    CHECK(hr == S_OK && fx != NULL, "D3D10CreateEffectFromMemory hr=%#lx", (unsigned long)hr);
    if (!fx) return;

    ID3D10EffectConstantBuffer *cb_bad = ID3D10Effect_GetConstantBufferByName(fx, (LPCSTR)g_noaccess);
    CHECK(cb_bad != NULL && !ID3D10EffectConstantBuffer_IsValid(cb_bad), "GetConstantBufferByName(noaccess) invalid");
    ID3D10EffectVariable *v_bad = ID3D10Effect_GetVariableByName(fx, (LPCSTR)g_noaccess);
    CHECK(v_bad != NULL && !ID3D10EffectVariable_IsValid(v_bad), "GetVariableByName(noaccess) invalid");
    ID3D10EffectVariable *s_bad = ID3D10Effect_GetVariableBySemantic(fx, (LPCSTR)g_noaccess);
    CHECK(s_bad != NULL && !ID3D10EffectVariable_IsValid(s_bad), "GetVariableBySemantic(noaccess) invalid");
    ID3D10EffectTechnique *t_bad = ID3D10Effect_GetTechniqueByName(fx, (LPCSTR)g_noaccess);
    CHECK(t_bad != NULL && !ID3D10EffectTechnique_IsValid(t_bad), "GetTechniqueByName(noaccess) invalid");

    ID3D10EffectConstantBuffer *cb_ok = ID3D10Effect_GetConstantBufferByName(fx, "$Globals");
    CHECK(cb_ok != NULL && ID3D10EffectConstantBuffer_IsValid(cb_ok), "GetConstantBufferByName($Globals) valid");
    ID3D10EffectVariable *v_ok = ID3D10Effect_GetVariableByName(fx, "gVal");
    CHECK(v_ok != NULL && ID3D10EffectVariable_IsValid(v_ok), "GetVariableByName(gVal) valid");
    ID3D10EffectVariable *s_ok = ID3D10Effect_GetVariableBySemantic(fx, "world");
    CHECK(s_ok != NULL && ID3D10EffectVariable_IsValid(s_ok), "GetVariableBySemantic(world) valid");
    ID3D10EffectTechnique *t_ok = ID3D10Effect_GetTechniqueByName(fx, "Tech0");
    CHECK(t_ok != NULL && ID3D10EffectTechnique_IsValid(t_ok), "GetTechniqueByName(Tech0) valid");

    ID3D10Effect_Release(fx);
    CHECK(dev.refs == 1, "D3D10Effect release balanced dev refs=%ld", (long)dev.refs);
}

/* =========================================================================
 * 3. d3drm.cpp (H32-UNIFY-02): ComHolder (tt::ComBoxNode) refcount balance
 * ========================================================================= */
static void test_d3drm(void)
{
    HMODULE mod = LoadLibraryA("d3drm.dll");
    CHECK(mod != NULL, "load d3drm.dll");
    if (!mod) return;
    typedef HRESULT (WINAPI *create_fn)(IDirect3DRM **);
    create_fn pCreate = (create_fn)(void *)GetProcAddress(mod, "Direct3DRMCreate");
    CHECK(pCreate != NULL, "Direct3DRMCreate export");
    if (!pCreate) return;

    IDirect3DRM *rm = NULL;
    HRESULT hr = pCreate(&rm);
    CHECK(hr == S_OK && rm != NULL, "Direct3DRMCreate hr=%#lx", (unsigned long)hr);
    if (!rm) return;

    IDirect3DRMFrame *frame = NULL;
    hr = IDirect3DRM_CreateFrame(rm, NULL, &frame);
    CHECK(hr == S_OK && frame != NULL, "CreateFrame hr=%#lx", (unsigned long)hr);
    if (frame) {
        TrackUnk tex = { &g_tunk_vtbl, 1 };
        hr = IDirect3DRMFrame_SetTexture(frame, (IDirect3DRMTexture *)&tex);
        CHECK(hr == S_OK && tex.refs == 2, "Frame::SetTexture hr=%#lx refs=%ld", (unsigned long)hr, (long)tex.refs);
        hr = IDirect3DRMFrame_GetTexture(frame, (IDirect3DRMTexture **)g_ro);
        CHECK(FAILED(hr) && tex.refs == 2, "Frame::GetTexture(RO) hr=%#lx refs=%ld", (unsigned long)hr, (long)tex.refs);
        IDirect3DRMTexture *got = NULL;
        hr = IDirect3DRMFrame_GetTexture(frame, &got);
        CHECK(hr == S_OK && got == (IDirect3DRMTexture *)&tex && tex.refs == 3,
              "Frame::GetTexture(valid) hr=%#lx refs=%ld", (unsigned long)hr, (long)tex.refs);
        if (got) IUnknown_Release((IUnknown *)got);
        hr = IDirect3DRMFrame_SetTexture(frame, NULL);
        CHECK(hr == S_OK && tex.refs == 1, "Frame::SetTexture(NULL) hr=%#lx refs=%ld", (unsigned long)hr, (long)tex.refs);
        IDirect3DRMFrame_Release(frame);
    }
    IDirect3DRM_Release(rm);
}

/* =========================================================================
 * 4. mfformat.cpp (H32-UNIFY-02): EvrComBox (tt::ComBoxNode) refcount balance
 * ========================================================================= */
static const GUID kCLSID_MFVideoMixer9 = { 0xe474e05a, 0xab65, 0x4f6a, { 0x82, 0x7c, 0x21, 0x8b, 0x1b, 0xaa, 0xf3, 0x1f } };

static void test_mfformat(void)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "load mfplat.dll");
    if (!hmf) return;
    typedef HRESULT (WINAPI *mf_startup_fn)(ULONG, DWORD);
    typedef HRESULT (WINAPI *mf_shutdown_fn)(void);
    typedef HRESULT (WINAPI *mf_create_mt_fn)(IMFMediaType **);
    mf_startup_fn pStartup = (mf_startup_fn)(void *)GetProcAddress(hmf, "MFStartup");
    mf_shutdown_fn pShutdown = (mf_shutdown_fn)(void *)GetProcAddress(hmf, "MFShutdown");
    mf_create_mt_fn pCreateMT = (mf_create_mt_fn)(void *)GetProcAddress(hmf, "MFCreateMediaType");
    CHECK(pStartup && pShutdown && pCreateMT, "mfplat exports");
    if (!pStartup || !pShutdown || !pCreateMT) return;

    HRESULT hr = pStartup(MF_VERSION, MFSTARTUP_NOSOCKET);
    CHECK(hr == S_OK, "MFStartup hr=%#lx", (unsigned long)hr);

    IMFTransform *mixer = NULL;
    hr = CoCreateInstance(&kCLSID_MFVideoMixer9, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mixer);
    CHECK(hr == S_OK && mixer != NULL, "CoCreateInstance(MFVideoMixer9) hr=%#lx", (unsigned long)hr);
    if (mixer) {
        TrackUnk dm = { &g_tunk_vtbl, 1 };
        hr = IMFTransform_ProcessMessage(mixer, MFT_MESSAGE_SET_D3D_MANAGER, (ULONG_PTR)&dm);
        CHECK(hr == S_OK && dm.refs == 2, "EVR SET_D3D_MANAGER(dm) hr=%#lx refs=%ld", (unsigned long)hr, (long)dm.refs);
        hr = IMFTransform_ProcessMessage(mixer, MFT_MESSAGE_SET_D3D_MANAGER, 0);
        CHECK(hr == S_OK && dm.refs == 1, "EVR SET_D3D_MANAGER(NULL) hr=%#lx refs=%ld", (unsigned long)hr, (long)dm.refs);

        IMFAttributes *sattrs = NULL;
        hr = IMFTransform_GetInputStreamAttributes(mixer, 0, &sattrs);
        CHECK(hr == S_OK && sattrs != NULL, "EVR GetInputStreamAttributes(0) hr=%#lx", (unsigned long)hr);
        if (sattrs) IMFAttributes_Release(sattrs);

        /* Also exercise SetInputType(NULL, 0) clearing path */
        hr = IMFTransform_SetInputType(mixer, 0, NULL, 0);
        CHECK(hr == S_OK, "EVR SetInputType(NULL) hr=%#lx", (unsigned long)hr);

        IMFTransform_Release(mixer);
    }
    pShutdown();
}

/* =========================================================================
 * 5. mfplay.cpp (H32-UNIFY-02): ComBox (tt::ComBoxNode) refcount balance
 * ========================================================================= */
static void test_mfplay(void)
{
    HMODULE hmfp = LoadLibraryA("mfplay.dll");
    CHECK(hmfp != NULL, "load mfplay.dll");
    if (!hmfp) return;
    typedef HRESULT (WINAPI *mfp_create_fn)(LPCWSTR, BOOL, DWORD, void *, HWND, void **);
    mfp_create_fn pCreate = (mfp_create_fn)(void *)GetProcAddress(hmfp, "MFPCreateMediaPlayer");
    CHECK(pCreate != NULL, "MFPCreateMediaPlayer export");
    if (!pCreate) return;

    TrackMfpCb cb = { g_mfp_cb_vtbl, 1, 0 };
    void **player = NULL;
    HRESULT hr = pCreate(NULL, FALSE, 0, &cb, NULL, (void **)&player);
    CHECK(hr == S_OK && player != NULL, "MFPCreateMediaPlayer hr=%#lx", (unsigned long)hr);
    if (player) {
        CHECK(cb.refs >= 2, "MFPCreateMediaPlayer retained cb refs=%ld", (long)cb.refs);
        typedef HRESULT (WINAPI *shutdown_fn)(void *);
        hr = ((shutdown_fn)(*(void ***)player)[38])(player);
        CHECK(hr == S_OK, "IMFPMediaPlayer::Shutdown hr=%#lx", (unsigned long)hr);
        IUnknown_Release((IUnknown *)player);
        for (int i = 0; i < 100 && cb.refs != 1; i++) Sleep(5);
        CHECK(cb.refs == 1, "MFPlay Shutdown+Release balanced cb refs=%ld", (long)cb.refs);
    }
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_noaccess != NULL && g_ro != NULL, "alloc guard pages");
    if (!g_noaccess || !g_ro) return 1;

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_p2_launcher_ui_classes();
    test_d3d10();
    test_d3drm();
    test_mfformat();
    test_mfplay();

    CoUninitialize();
    VirtualFree(g_ro, 0, MEM_RELEASE);
    VirtualFree(g_noaccess, 0, MEM_RELEASE);

    printf("TEST_H32_P285_COMDAT_1440: pass=%d fail=%d\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H32_P285_COMDAT_1440 OK\n");
    return g_fail ? 1 : 0;
}
