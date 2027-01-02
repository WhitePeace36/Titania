/*
 * P1-4 Video Playback & Cutscenes (Part 1): Media Foundation / EVR / WMASF COM classes and exports.
 *
 * Registers all 16 Media Foundation / EVR COM classes via TT_COM_CLASS and DllGetClassObject:
 *   - evr.dll:        MFVideoMixer9, MFVideoPresenter9 (+ DllGetClassObject for EnhancedVideoRenderer)
 *   - mf.dll:         FileSchemePlugin, HttpSchemePlugin, SecureHttpSchemePlugin, UrlmonSchemePlugin
 *   - mfasfsrcsnk:    AsfByteStreamPlugin
 *   - mfh264enc:      CMSH264EncoderMFT
 *   - mfmp4srcsnk:    MFMP3SinkClassFactory, MFMPEG4SinkClassFactory, MPEG4ByteStreamHandlerPlugin
 *   - mfreadwrite:    MFReadWriteClassFactory (IMFReadWriteClassFactory)
 *   - mfsrcsnk:       AVIByteStreamPlugin, MFWAVESinkClassFactory, MP3ByteStreamPlugin, WAVByteStreamPlugin
 *
 * Also provides standalone decoder DLL entry points (msmpeg2vdec.dll, mp3dmod.dll), missing exports
 * for mf.dll, mfplat.dll, evr.dll, mfplay.dll, and the complete wmasf.dll export table.
 *
 * All COM interfaces and implementation classes live in named namespace tt_mf_video (never anonymous
 * namespace) to avoid GCC IPA devirtualization hazards on guest-visible COM objects.
 */
#include "mf.h"
#include "com.h"
#include "mf_ffmpeg.h"
#include "mf_d3d.h"
#include "util/box_vec.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/call_refs.h"
#include "util/guest_copy.h"
#include "util/poke_rollback.h"
#include "util/guest_probe.h"
#include "util/file_save.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include "mf_ext.h"
#include "com_server.h"
#include <ctype.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include <stdlib.h>

#define TT_CACHED_BUILTIN(dll, name) \
    ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })
#include <string.h>
#include <deque>
#include <new>
#include <string>
#include <vector>

namespace tt_mf_video {

using tt::StackGuid;
template <class Fn>
static inline HRESULT with_sg(const GUID &src, Fn &&fn)
{
    StackGuid sg(src);
    if (!sg) return E_OUTOFMEMORY;
    return fn(static_cast<const GUID &>(sg));
}

/* ================================================================== GUIDs & constants */

/* COM Class CLSIDs (16 MF/EVR classes + existing EVR/decoder classes served by DllGetClassObject) */
TT_GUID(CLSID_MFVideoMixer9,               0xe474e05a, 0xab65, 0x4f6a, 0x82, 0x7c, 0x21, 0x8b, 0x1b, 0xaa, 0xf3, 0x1f);
TT_GUID(CLSID_MFVideoPresenter9,           0x98455561, 0x5136, 0x4d28, 0xab, 0x08, 0x4c, 0xee, 0x40, 0xea, 0x27, 0x81);
TT_GUID(CLSID_EnhancedVideoRenderer_evr,   0xfa10746c, 0x9b63, 0x4b6c, 0xbc, 0x49, 0xfc, 0x30, 0x0e, 0xa5, 0xf2, 0x56);

TT_GUID(CLSID_FileSchemePlugin,            0x477ec299, 0x1421, 0x4bdd, 0x97, 0x1f, 0x7c, 0xcb, 0x93, 0x3f, 0x21, 0xad);
TT_GUID(CLSID_HttpSchemePlugin,            0x44cb442b, 0x9da9, 0x49df, 0xb3, 0xfd, 0x02, 0x37, 0x77, 0xb1, 0x6e, 0x50);
TT_GUID(CLSID_SecureHttpSchemePlugin,      0x37a61c8b, 0x7f8e, 0x4d08, 0xb1, 0x2b, 0x24, 0x8d, 0x73, 0xe9, 0xab, 0x4f);
TT_GUID(CLSID_UrlmonSchemePlugin,          0x9ec4b4f9, 0x3029, 0x45ad, 0x94, 0x7b, 0x34, 0x4d, 0xe2, 0xa2, 0x49, 0xe2);

TT_GUID(CLSID_AsfByteStreamPlugin,         0x41457294, 0x644c, 0x4298, 0xa2, 0x8a, 0xbd, 0x69, 0xf2, 0xc0, 0xcf, 0x3b);
TT_GUID(CLSID_CMSH264EncoderMFT,           0x6ca50344, 0x051a, 0x4ded, 0x97, 0x79, 0xa4, 0x33, 0x05, 0x16, 0x5e, 0x35);

TT_GUID(CLSID_MFMP3SinkClassFactory,       0x11275a82, 0x5e5a, 0x47fd, 0xa0, 0x1c, 0x36, 0x83, 0xc1, 0x2f, 0xb1, 0x96);
TT_GUID(CLSID_MFMPEG4SinkClassFactory,     0xa22c4fc7, 0x6e91, 0x4e1d, 0x89, 0xe9, 0x53, 0xb2, 0x66, 0x7b, 0x72, 0xba);
TT_GUID(CLSID_MPEG4ByteStreamHandlerPlugin,0x271c3902, 0x6095, 0x4c45, 0xa2, 0x2f, 0x20, 0x09, 0x18, 0x16, 0xee, 0x9e);

TT_GUID(CLSID_MFReadWriteClassFactory,     0x48e2ed0f, 0x98c2, 0x4a37, 0xbe, 0xd5, 0x16, 0x63, 0x12, 0xdd, 0xd8, 0x3f);

TT_GUID(CLSID_AVIByteStreamPlugin,         0x7afa253e, 0xf823, 0x42f6, 0xa5, 0xd9, 0x71, 0x4b, 0xde, 0x46, 0x74, 0x12);
TT_GUID(CLSID_MFWAVESinkClassFactory,      0x36f99745, 0x23c9, 0x4c9c, 0x8d, 0xd5, 0xcc, 0x31, 0xce, 0x96, 0x43, 0x90);
TT_GUID(CLSID_MP3ByteStreamPlugin,         0xa82e50ba, 0x8e92, 0x41eb, 0x9d, 0xf2, 0x43, 0x3f, 0x50, 0xec, 0x29, 0x93);
TT_GUID(CLSID_WAVByteStreamPlugin,         0x42c9b9f5, 0x16fc, 0x47ef, 0xaf, 0x22, 0xda, 0x05, 0xf7, 0xc8, 0x42, 0xe3);

/* Existing decoder CLSIDs registered in src/mftransform.cpp, exposed via DllGetClassObject */
TT_GUID(CLSID_MSH264DecoderMFT_v,          0x62ce7e72, 0x4c71, 0x4d20, 0xb1, 0x5d, 0x45, 0x28, 0x31, 0xa8, 0x7d, 0x9d);
TT_GUID(CLSID_CMP3DecMediaObject_v,        0xbbeea841, 0x0a63, 0x4f52, 0xa7, 0xab, 0xa9, 0xb3, 0xa8, 0x4e, 0xd3, 0x8a);
TT_GUID(CLSID_MSAACDecMFT_v,               0x32d186a7, 0x218f, 0x4c75, 0x88, 0x76, 0xdd, 0x77, 0x27, 0x3a, 0x89, 0x99);

/* ReadWrite / SinkFactory / RemoteDesktop / D3D9 IIDs & CLSIDs */
TT_GUID(IID_IMFReadWriteClassFactory_,     0xe7fe2e12, 0x661c, 0x40da, 0x92, 0xf9, 0x4f, 0x00, 0x2a, 0xb6, 0x76, 0x27);
TT_GUID(CLSID_MFSourceReader_,             0x1777133c, 0x0881, 0x411b, 0xa5, 0x77, 0xad, 0x54, 0x5f, 0x07, 0x14, 0xc4);
TT_GUID(CLSID_MFSinkWriter_,               0xa3bbfb17, 0x8273, 0x4e52, 0x9e, 0x0e, 0x97, 0x39, 0xdc, 0x88, 0x79, 0x90);
TT_GUID(IID_IMFSinkClassFactory_,          0x37aa1c3b, 0x620f, 0x477e, 0xbe, 0xf9, 0xac, 0x4a, 0xa8, 0x5b, 0xe9, 0x5d);
TT_GUID(IID_IMFRemoteDesktopPlugin_,       0x1cde6309, 0xcae0, 0x4940, 0x90, 0x7e, 0xc1, 0xec, 0x9c, 0x3d, 0x1d, 0x4a);
TT_GUID(IID_IMFASFProfile_v,               0xd267bf6a, 0x028b, 0x4e0d, 0x90, 0x3d, 0x43, 0xf0, 0xef, 0x82, 0xd0, 0xd4);
TT_GUID(IID_IDirect3DDevice9_v,            0xd0223b96, 0xbf7a, 0x43fd, 0x92, 0xbd, 0xa4, 0x3b, 0x0d, 0x82, 0xb9, 0xeb);

/* ASF binary header GUIDs (ASF Specification) */
TT_GUID(ASF_Header_Object_GUID,            0x75b22630, 0x668e, 0x11cf, 0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62, 0xce, 0x6c);
TT_GUID(ASF_Stream_Properties_Object_GUID, 0xb7dc0791, 0xa9b7, 0x11cf, 0x8e, 0xe6, 0x00, 0xc0, 0x0c, 0x20, 0x53, 0x65);
TT_GUID(ASF_Data_Object_GUID,              0x75b22636, 0x668e, 0x11cf, 0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62, 0xce, 0x6c);

/* ASF media / codec subtype GUIDs for ASFGUIDFromCodecID / ASFGUIDToCodecID */
TT_GUID(WMMEDIASUBTYPE_Base_v,             0x00000000, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);

constexpr HRESULT CLASS_E_CLASSNOTAVAILABLE_v = (HRESULT)0x80040111;
constexpr DWORD MF_RESOLUTION_DISABLE_LOCAL_PLUGINS_v = 0x40u;

/* Safe pointer / GUID probing helpers */
inline bool probe_guid(const GUID *g) { return tt_probe_read_guid(g); }
inline bool probe_out_ptr(void **p) { return tt::com_clear(p); }
inline bool probe_obj(const void *p, size_t slots = 3) { return tt_probe_com_iface(p, slots, true); }

/* Safe COM QueryInterface helper with strict pointer probing */
inline HRESULT safe_qi_match(tt::IUnknown *self, const GUID &iid, void **out,
                             std::initializer_list<const GUID *> iids)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
    bool match = (g == IID_IUnknown);
    for (const GUID *x : iids) {
        if (g == *x) { match = true; break; }
    }
    if (!match) return E_NOINTERFACE;
    return tt::com_publish(out, self, self);
}

/* Shared DllGetClassObject helper: validates CLSID against a DLL's allowlist, then delegates to CoGetClassObject */
inline HRESULT dll_gco_allowlist(const GUID *clsid, const GUID *iid, void **out,
                                 std::initializer_list<const GUID *> allowed)
{
    if (!probe_out_ptr(out)) return E_POINTER;
    GUID c{}, g{};
    if (!tt_probe_read_guid(clsid, &c) || !tt_probe_read_guid(iid, &g)) return E_INVALIDARG;
    bool ok = false;
    for (const GUID *x : allowed) {
        if (c == *x) { ok = true; break; }
    }
    if (!ok) return CLASS_E_CLASSNOTAVAILABLE_v;
    return tt_dll_get_class_object(&c, &g, out);
}

/* ================================================================== COM Interface Definitions */

struct IMFReadWriteClassFactory_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstanceFromURL(const GUID &clsid, const WCHAR *url,
                                                 IMFAttributes_ *attrs, const GUID &riid, void **out) = 0;
    virtual HRESULT WINAPI CreateInstanceFromObject(const GUID &clsid, tt::IUnknown *unk,
                                                    IMFAttributes_ *attrs, const GUID &riid, void **out) = 0;
};

struct IMFSinkClassFactory_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateMediaSink(IMFByteStream_ *bs, IMFMediaType_ *video,
                                           IMFMediaType_ *audio, IMFMediaSink_ **out) = 0;
};

struct IMFRemoteDesktopPlugin_ : tt::IUnknown {
    virtual HRESULT WINAPI UpdateTopology(IMFTopology_ *pTopology) = 0;
};

/* ================================================================== 1. EVR COM Classes (evr.dll) */

static HRESULT create_mf_video_mixer9(tt::IUnknown *outer, const GUID &iid, void **out)
{
    if (!probe_out_ptr(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
    if (outer && !(g == IID_IUnknown)) return E_NOINTERFACE;
    typedef HRESULT (WINAPI *fn_t)(tt::IUnknown *, const GUID *, const GUID *, void **);
    fn_t fn = (fn_t)TT_CACHED_BUILTIN("evr", "MFCreateVideoMixer");
    if (!fn) return E_NOTIMPL;
    return fn(outer, &IID_IDirect3DDevice9_v, &g, out);
}

static HRESULT create_mf_video_presenter9(tt::IUnknown *outer, const GUID &iid, void **out)
{
    if (!probe_out_ptr(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
    if (outer && !(g == IID_IUnknown)) return E_NOINTERFACE;
    typedef HRESULT (WINAPI *fn_t)(tt::IUnknown *, const GUID *, const GUID *, void **);
    fn_t fn = (fn_t)TT_CACHED_BUILTIN("evr", "MFCreateVideoPresenter");
    if (!fn) return E_NOTIMPL;
    return fn(outer, &IID_IDirect3DDevice9_v, &g, out);
}

/* ================================================================== 2. MF Scheme Handlers (mf.dll) */

enum SchemeKind : DWORD {
    SCHEME_FILE = 0,
    SCHEME_HTTP = 1,
    SCHEME_HTTPS = 2,
    SCHEME_URLMON = 3,
    SCHEME_NET = 4,
    SCHEME_DRMNET = 5,
};

static bool scheme_matches_url(SchemeKind kind, const std::u16string &url)
{
    size_t len = url.size();
    if (len == 0) return false;
    /* Find scheme before ':' (stop at path separators so local/UNC paths with ':' aren't misclassified) */
    size_t colon = 0;
    while (colon < len && url[colon] != u':' && url[colon] != u'/' && url[colon] != u'\\') colon++;
    bool has_scheme = (colon > 1 && colon < len && url[colon] == u':');
    char scheme[32] = {};
    if (has_scheme) {
        size_t n = colon < sizeof(scheme) - 1 ? colon : sizeof(scheme) - 1;
        for (size_t i = 0; i < n; i++) {
            char16_t c = url[i];
            scheme[i] = (c < 128) ? (char)tolower((unsigned char)c) : '?';
        }
    }
    switch (kind) {
    case SCHEME_FILE:
        if (!has_scheme) return true; /* local file path */
        return strcmp(scheme, "file") == 0;
    case SCHEME_HTTP:
        return has_scheme && strcmp(scheme, "http") == 0;
    case SCHEME_HTTPS:
        return has_scheme && strcmp(scheme, "https") == 0;
    case SCHEME_NET:
        return has_scheme && (strcmp(scheme, "http") == 0 || strcmp(scheme, "https") == 0 ||
                              strcmp(scheme, "mms") == 0 || strcmp(scheme, "rtsp") == 0 ||
                              strcmp(scheme, "rtmp") == 0);
    case SCHEME_DRMNET:
        return has_scheme && (strcmp(scheme, "http") == 0 || strcmp(scheme, "https") == 0 ||
                              strcmp(scheme, "mms") == 0 || strcmp(scheme, "rtsp") == 0 ||
                              strcmp(scheme, "drm") == 0);
    case SCHEME_URLMON:
        return true;
    }
    return false;
}

class SchemeHandler final : public tt::Com<SchemeHandler, IMFSchemeHandler_> {
    SchemeKind kind_;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    IMFSourceResolver_ *resolver_ = nullptr;

    IMFSourceResolver_ *get_resolver()
    {
        IMFSourceResolver_ *r = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            r = resolver_;   /* write-once until ~SchemeHandler */
        }
        if (r) { r->AddRef(); return r; }
        typedef HRESULT (WINAPI *fn_t)(IMFSourceResolver_ **);
        fn_t create_sr = (fn_t)TT_CACHED_BUILTIN("mfplat", "MFCreateSourceResolver");
        if (!create_sr) return nullptr;
        IMFSourceResolver_ *fresh = nullptr;
        if (create_sr(&fresh) < 0 || !fresh) return nullptr;
        IMFSourceResolver_ *drop = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (!resolver_) {
                resolver_ = fresh;
                r = resolver_;
            } else {
                r = resolver_;
                drop = fresh;
            }
        }
        if (drop) drop->Release();
        r->AddRef();
        return r;
    }

public:
    explicit SchemeHandler(SchemeKind k) : kind_(k) {}
    ~SchemeHandler()
    {
        if (resolver_) resolver_->Release();
        pthread_mutex_destroy(&lock_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_match(this, iid, out, { &IID_IMFSchemeHandler });
    }

    HRESULT WINAPI BeginCreateObject(const WCHAR *url, DWORD flags, tt::IUnknown *props,
                                     tt::IUnknown **cancel, IMFAsyncCallback_ *cb,
                                     tt::IUnknown *state) override
    {
        if (cancel && !tt::com_clear(cancel)) return E_POINTER;
        if (!url || !cb) return E_POINTER;
        if (!probe_obj(cb, 5)) return E_POINTER;
        if (props && !probe_obj(props, 3)) return E_INVALIDARG;
        if (state && !probe_obj(state, 3)) return E_INVALIDARG;
        tt::Box<std::u16string> url_box;
        if (!url_box) return E_OUTOFMEMORY;
        bool oom = false;
        if (!tt_peek_guest_wstr(url, *url_box, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (url_box->empty()) return E_INVALIDARG;
        if (!scheme_matches_url(kind_, *url_box)) return MF_E_UNSUPPORTED_SCHEME;
        if ((flags & 0x1u) && (flags & 0x2u)) return MF_E_SOURCERESOLVER_MUTUALLY_EXCLUSIVE_FLAGS;
        if (!(flags & 0x3u)) return E_INVALIDARG;

        IMFSourceResolver_ *sr = get_resolver();
        if (!sr) return E_FAIL;
        tt::IUnknown *cc = nullptr;
        /* Pass MF_RESOLUTION_DISABLE_LOCAL_PLUGINS to prevent recursion if registered locally */
        HRESULT hr = sr->BeginCreateObjectFromURL(reinterpret_cast<const WCHAR *>(url_box->c_str()),
                                                  flags | MF_RESOLUTION_DISABLE_LOCAL_PLUGINS_v,
                                                  props, cancel ? &cc : nullptr, cb, state);
        if (hr >= 0 && cancel && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(cancel), cc)) {
            if (cc) { sr->CancelObjectCreation(cc); tt::com_release_safe(cc); }
            hr = E_POINTER;
        }
        sr->Release();
        return hr;
    }

    HRESULT WINAPI EndCreateObject(IMFAsyncResult_ *result, DWORD *obj_type, tt::IUnknown **object) override
    {
        if (!result || !obj_type || !object) return E_POINTER;
        if (!probe_obj(result, 7) || !tt_mem_writable(obj_type, sizeof(*obj_type)) ||
            !tt::com_clear(object) || !tt::com_poke_u32_ms(obj_type, 2u /* MF_OBJECT_INVALID */))
            return E_POINTER;
        IMFSourceResolver_ *sr = get_resolver();
        if (!sr) return E_FAIL;
        DWORD ot = 2u;
        tt::IUnknown *obj = nullptr;
        HRESULT hr = sr->EndCreateObjectFromURL(result, &ot, &obj);
        sr->Release();
        if (hr >= 0) {
            if (!tt::com_poke_u32_ms(obj_type, ot) ||
                !tt::com_poke_ptr_ms(reinterpret_cast<void **>(object), obj)) {
                (void)tt::com_poke_u32_ms(obj_type, 2u);
                (void)tt::com_clear(object);
                if (obj) tt::com_release_safe(obj);
                return E_POINTER;
            }
        }
        return hr;
    }

    HRESULT WINAPI CancelObjectCreation(tt::IUnknown *cancel) override
    {
        if (!cancel || !probe_obj(cancel)) return E_POINTER;
        IMFSourceResolver_ *sr = get_resolver();
        if (!sr) return E_FAIL;
        HRESULT hr = sr->CancelObjectCreation(cancel);
        sr->Release();
        return hr;
    }
};

template <SchemeKind K>
static HRESULT create_scheme_plugin(const GUID &iid, void **out)
{
    if (!probe_out_ptr(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
    SchemeHandler *h = new (std::nothrow) SchemeHandler(K);
    if (!h) return E_OUTOFMEMORY;
    HRESULT hr = h->QueryInterface(g, out);
    h->Release();
    return hr;
}

/* ================================================================== 3. MF ByteStream Handlers */

enum ByteStreamKind : DWORD {
    BSH_ASF = 0,
    BSH_MPEG4 = 1,
    BSH_AVI = 2,
    BSH_MP3 = 3,
    BSH_WAV = 4,
    BSH_LPCM = 5,
    BSH_NSC = 6,
    BSH_SAMI = 7,
};

class ByteStreamHandler final : public tt::Com<ByteStreamHandler, IMFByteStreamHandler_> {
    ByteStreamKind kind_;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    IMFSourceResolver_ *resolver_ = nullptr;

    IMFSourceResolver_ *get_resolver()
    {
        IMFSourceResolver_ *r = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            r = resolver_;   /* write-once until ~SchemeHandler */
        }
        if (r) { r->AddRef(); return r; }
        typedef HRESULT (WINAPI *fn_t)(IMFSourceResolver_ **);
        fn_t create_sr = (fn_t)TT_CACHED_BUILTIN("mfplat", "MFCreateSourceResolver");
        if (!create_sr) return nullptr;
        IMFSourceResolver_ *fresh = nullptr;
        if (create_sr(&fresh) < 0 || !fresh) return nullptr;
        IMFSourceResolver_ *drop = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            if (!resolver_) {
                resolver_ = fresh;
                r = resolver_;
            } else {
                r = resolver_;
                drop = fresh;
            }
        }
        if (drop) drop->Release();
        r->AddRef();
        return r;
    }

public:
    explicit ByteStreamHandler(ByteStreamKind k) : kind_(k) {}
    ~ByteStreamHandler()
    {
        if (resolver_) resolver_->Release();
        pthread_mutex_destroy(&lock_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_match(this, iid, out, { &IID_IMFByteStreamHandler });
    }

    HRESULT WINAPI BeginCreateObject(IMFByteStream_ *stream, const WCHAR *url, DWORD flags,
                                     tt::IUnknown *props, tt::IUnknown **cancel,
                                     IMFAsyncCallback_ *cb, tt::IUnknown *state) override
    {
        if (cancel && !tt::com_clear(cancel)) return E_POINTER;
        if (!stream || !cb) return E_POINTER;
        if (!probe_obj(stream, 17) || !probe_obj(cb, 5)) return E_POINTER;
        if (props && !probe_obj(props, 3)) return E_INVALIDARG;
        if (state && !probe_obj(state, 3)) return E_INVALIDARG;
        tt::Box<std::u16string> url_box;
        if (url) {
            if (!url_box) return E_OUTOFMEMORY;
            bool oom = false;
            if (!tt_peek_guest_wstr(url, *url_box, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        }
        if ((flags & 0x1u) && (flags & 0x2u)) return MF_E_SOURCERESOLVER_MUTUALLY_EXCLUSIVE_FLAGS;
        if (!(flags & 0x1u)) return E_INVALIDARG;

        IMFSourceResolver_ *sr = get_resolver();
        if (!sr) return E_FAIL;
        tt::IUnknown *cc = nullptr;
        HRESULT hr = sr->BeginCreateObjectFromByteStream(stream, url ? reinterpret_cast<const WCHAR *>(url_box->c_str()) : nullptr,
                                                         flags | MF_RESOLUTION_DISABLE_LOCAL_PLUGINS_v,
                                                         props, cancel ? &cc : nullptr, cb, state);
        if (hr >= 0 && cancel && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(cancel), cc)) {
            if (cc) { sr->CancelObjectCreation(cc); tt::com_release_safe(cc); }
            hr = E_POINTER;
        }
        sr->Release();
        return hr;
    }

    HRESULT WINAPI EndCreateObject(IMFAsyncResult_ *result, DWORD *obj_type, tt::IUnknown **object) override
    {
        if (!result || !obj_type || !object) return E_POINTER;
        if (!probe_obj(result, 7) || !tt_mem_writable(obj_type, sizeof(*obj_type)) ||
            !tt::com_clear(object) || !tt::com_poke_u32_ms(obj_type, 2u /* MF_OBJECT_INVALID */))
            return E_POINTER;
        IMFSourceResolver_ *sr = get_resolver();
        if (!sr) return E_FAIL;
        DWORD ot = 2u;
        tt::IUnknown *obj = nullptr;
        HRESULT hr = sr->EndCreateObjectFromByteStream(result, &ot, &obj);
        sr->Release();
        if (hr >= 0) {
            if (!tt::com_poke_u32_ms(obj_type, ot) ||
                !tt::com_poke_ptr_ms(reinterpret_cast<void **>(object), obj)) {
                (void)tt::com_poke_u32_ms(obj_type, 2u);
                (void)tt::com_clear(object);
                if (obj) tt::com_release_safe(obj);
                return E_POINTER;
            }
        }
        return hr;
    }

    HRESULT WINAPI CancelObjectCreation(tt::IUnknown *cancel) override
    {
        if (!cancel || !probe_obj(cancel)) return E_POINTER;
        IMFSourceResolver_ *sr = get_resolver();
        if (!sr) return E_FAIL;
        HRESULT hr = sr->CancelObjectCreation(cancel);
        sr->Release();
        return hr;
    }

    HRESULT WINAPI TT_NOSP GetMaxNumberOfBytesRequiredForResolution(QWORD *bytes) override
    {
        if (!bytes || !tt_mem_writable(bytes, sizeof(*bytes))) return E_POINTER;
        QWORD val = 4096;
        switch (kind_) {
        case BSH_ASF:
        case BSH_MPEG4:
        case BSH_AVI:   val = 65536; break;
        case BSH_MP3:   val = 16384; break;
        case BSH_WAV:
        case BSH_LPCM:
        case BSH_NSC:
        case BSH_SAMI:  val = 4096;  break;
        }
        return tt_probe_poke_copy(bytes, &val, sizeof(val)) ? S_OK : E_POINTER;
    }
};

template <ByteStreamKind K>
static HRESULT create_bsh_plugin(const GUID &iid, void **out)
{
    if (!probe_out_ptr(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
    ByteStreamHandler *h = new (std::nothrow) ByteStreamHandler(K);
    if (!h) return E_OUTOFMEMORY;
    HRESULT hr = h->QueryInterface(g, out);
    h->Release();
    return hr;
}

/* ================================================================== 4. Sink Class Factories */

enum SinkFactoryKind : DWORD {
    SINK_MP3 = 0,
    SINK_MPEG4 = 1,
    SINK_WAVE = 2,
};

class SinkClassFactory final : public tt::Com<SinkClassFactory, IMFSinkClassFactory_> {
    SinkFactoryKind kind_;
public:
    explicit SinkClassFactory(SinkFactoryKind k) : kind_(k) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_match(this, iid, out, { &IID_IMFSinkClassFactory_ });
    }

    HRESULT WINAPI CreateMediaSink(IMFByteStream_ *bs, IMFMediaType_ *video,
                                   IMFMediaType_ *audio, IMFMediaSink_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (!bs || !probe_obj(bs, 17)) return E_INVALIDARG;
        if (video && !probe_obj(video, 11)) return E_INVALIDARG;
        if (audio && !probe_obj(audio, 11)) return E_INVALIDARG;

        if (kind_ == SINK_MP3) {
            typedef HRESULT (WINAPI *fn_t)(IMFByteStream_ *, IMFMediaSink_ **);
            fn_t fn = (fn_t)TT_CACHED_BUILTIN("mf", "MFCreateMP3MediaSink");
            return fn ? fn(bs, out) : E_NOTIMPL;
        }
        if (kind_ == SINK_MPEG4) return tt_mfx_create_av_sink(ARCHIVE_MPEG4, bs, video, audio, false, out);
        if (kind_ == SINK_WAVE) {
            typedef HRESULT (WINAPI *fn_t)(IMFByteStream_ *, IMFMediaType_ *, IMFMediaSink_ **);
            fn_t fn = (fn_t)TT_CACHED_BUILTIN("mfsrcsnk", "MFCreateWAVEMediaSink");
            return fn ? fn(bs, audio, out) : E_NOTIMPL;
        }
        return (HRESULT)0x8000FFFFu; /* E_UNEXPECTED */
    }
};

template <SinkFactoryKind K>
static HRESULT create_sink_factory(const GUID &iid, void **out)
{
    if (!probe_out_ptr(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
    SinkClassFactory *f = new (std::nothrow) SinkClassFactory(K);
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->QueryInterface(g, out);
    f->Release();
    return hr;
}

/* ================================================================== 5. MFReadWriteClassFactory */

class ReadWriteClassFactory final : public tt::Com<ReadWriteClassFactory, IMFReadWriteClassFactory_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_match(this, iid, out, { &IID_IMFReadWriteClassFactory_ });
    }

    HRESULT WINAPI CreateInstanceFromURL(const GUID &clsid, const WCHAR *url,
                                         IMFAttributes_ *attrs, const GUID &riid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID clsid_g{}, iid_g{};
        if (!tt_probe_guid_ref(clsid, &clsid_g) || !tt_probe_guid_ref(riid, &iid_g))
            return E_INVALIDARG;
        if (!url) return E_POINTER;
        tt::Box<std::u16string> url_box;
        if (!url_box) return E_OUTOFMEMORY;
        bool oom = false;
        if (!tt_peek_guest_wstr(url, *url_box, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (url_box->empty()) return E_INVALIDARG;
        if (attrs && !probe_obj(attrs)) return E_INVALIDARG;

        if (clsid_g == CLSID_MFSourceReader_) {
            typedef HRESULT (WINAPI *fn_t)(const WCHAR *, IMFAttributes_ *, IMFSourceReader_ **);
            fn_t fn = (fn_t)TT_CACHED_BUILTIN("mfreadwrite", "MFCreateSourceReaderFromURL");
            if (!fn) return E_NOTIMPL;
            IMFSourceReader_ *sr = nullptr;
            HRESULT hr = fn(reinterpret_cast<const WCHAR *>(url_box->c_str()), attrs, &sr);
            if (hr < 0 || !sr) return hr < 0 ? hr : E_FAIL;
            tt::CallRefs refs;
            refs.hold(sr, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); });
            void *res = nullptr;
            hr = with_sg(iid_g, [&](const GUID &g) { tt::AppCall app; return sr->QueryInterface(g, &res); });
            if (hr < 0) return hr;
            return tt::com_publish_guest_owned(out, res);
        }
        if (clsid_g == CLSID_MFSinkWriter_) {
            typedef HRESULT (WINAPI *fn_t)(const WCHAR *, IMFByteStream_ *, IMFAttributes_ *, tt::IUnknown **);
            fn_t fn = (fn_t)TT_CACHED_BUILTIN("mfreadwrite", "MFCreateSinkWriterFromURL");
            if (!fn) return E_NOTIMPL;
            tt::IUnknown *sw = nullptr;
            HRESULT hr = fn(reinterpret_cast<const WCHAR *>(url_box->c_str()), nullptr, attrs, &sw);
            if (hr < 0 || !sw) return hr < 0 ? hr : E_FAIL;
            tt::CallRefs refs;
            refs.hold(sw, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); });
            void *res = nullptr;
            hr = with_sg(iid_g, [&](const GUID &g) { tt::AppCall app; return sw->QueryInterface(g, &res); });
            if (hr < 0) return hr;
            return tt::com_publish_guest_owned(out, res);
        }
        return CLASS_E_CLASSNOTAVAILABLE_v;
    }

    HRESULT WINAPI CreateInstanceFromObject(const GUID &clsid, tt::IUnknown *unk,
                                            IMFAttributes_ *attrs, const GUID &riid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID clsid_g{}, iid_g{};
        if (!tt_probe_guid_ref(clsid, &clsid_g) || !tt_probe_guid_ref(riid, &iid_g))
            return E_INVALIDARG;
        if (!unk || !probe_obj(unk)) return E_POINTER;
        if (attrs && !probe_obj(attrs)) return E_INVALIDARG;

        if (clsid_g == CLSID_MFSourceReader_) {
            tt::CallRefs refs;
            auto hold_c = [&](void *p) { if (p) refs.hold(p, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); }); };
            IMFByteStream_ *bs = nullptr;
            IMFMediaSource_ *ms = nullptr;
            HRESULT hr = with_sg(IID_IMFByteStream, [&](const GUID &g) { tt::AppCall app; return unk->QueryInterface(g, (void **)&bs); });
            if (hr < 0 || !bs) { bs = nullptr; hr = with_sg(IID_IMFMediaSource, [&](const GUID &g) { tt::AppCall app; return unk->QueryInterface(g, (void **)&ms); }); }
            if (hr < 0 || (!bs && !ms)) return E_NOINTERFACE;
            if (bs) hold_c(bs);
            if (ms) hold_c(ms);

            IMFSourceReader_ *sr = nullptr;
            if (bs) {
                if (!probe_obj(bs, 17)) return E_NOINTERFACE;
                typedef HRESULT (WINAPI *fn_t)(IMFByteStream_ *, IMFAttributes_ *, IMFSourceReader_ **);
                fn_t fn = (fn_t)TT_CACHED_BUILTIN("mfreadwrite", "MFCreateSourceReaderFromByteStream");
                hr = fn ? fn(bs, attrs, &sr) : E_NOTIMPL;
            } else {
                if (!probe_obj(ms, 13)) return E_NOINTERFACE;
                typedef HRESULT (WINAPI *fn_t)(tt::IUnknown *, IMFAttributes_ *, IMFSourceReader_ **);
                fn_t fn = (fn_t)TT_CACHED_BUILTIN("mfreadwrite", "MFCreateSourceReaderFromMediaSource");
                hr = fn ? fn(ms, attrs, &sr) : E_NOTIMPL;
            }
            if (hr < 0 || !sr) return hr < 0 ? hr : E_FAIL;
            hold_c(sr);
            void *res = nullptr;
            hr = with_sg(iid_g, [&](const GUID &g) { tt::AppCall app; return sr->QueryInterface(g, &res); });
            if (hr < 0) return hr;
            return tt::com_publish_guest_owned(out, res);
        }
        if (clsid_g == CLSID_MFSinkWriter_) {
            tt::CallRefs refs;
            auto hold_c = [&](void *p) { if (p) refs.hold(p, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); }); };
            IMFByteStream_ *bs = nullptr;
            IMFMediaSink_ *sink = nullptr;
            HRESULT hr = with_sg(IID_IMFByteStream, [&](const GUID &g) { tt::AppCall app; return unk->QueryInterface(g, (void **)&bs); });
            if (hr < 0 || !bs) { bs = nullptr; hr = with_sg(IID_IMFMediaSink, [&](const GUID &g) { tt::AppCall app; return unk->QueryInterface(g, (void **)&sink); }); }
            if (hr < 0 || (!bs && !sink)) return E_NOINTERFACE;
            if (bs) hold_c(bs);
            if (sink) hold_c(sink);

            tt::IUnknown *sw = nullptr;
            if (bs) {
                if (!probe_obj(bs, 17)) return E_NOINTERFACE;
                typedef HRESULT (WINAPI *fn_t)(const WCHAR *, IMFByteStream_ *, IMFAttributes_ *, tt::IUnknown **);
                fn_t fn = (fn_t)TT_CACHED_BUILTIN("mfreadwrite", "MFCreateSinkWriterFromURL");
                hr = fn ? fn(nullptr, bs, attrs, &sw) : E_NOTIMPL;
            } else {
                if (!probe_obj(sink, 10)) return E_NOINTERFACE;
                typedef HRESULT (WINAPI *fn_t)(IMFMediaSink_ *, IMFAttributes_ *, tt::IUnknown **);
                fn_t fn = (fn_t)TT_CACHED_BUILTIN("mfreadwrite", "MFCreateSinkWriterFromMediaSink");
                hr = fn ? fn(sink, attrs, &sw) : E_NOTIMPL;
            }
            if (hr < 0 || !sw) return hr < 0 ? hr : E_FAIL;
            hold_c(sw);
            void *res = nullptr;
            hr = with_sg(iid_g, [&](const GUID &g) { tt::AppCall app; return sw->QueryInterface(g, &res); });
            if (hr < 0) return hr;
            return tt::com_publish_guest_owned(out, res);
        }
        return CLASS_E_CLASSNOTAVAILABLE_v;
    }
};

static HRESULT create_rw_class_factory(const GUID &iid, void **out)
{
    if (!probe_out_ptr(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
    ReadWriteClassFactory *f = new (std::nothrow) ReadWriteClassFactory;
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->QueryInterface(g, out);
    f->Release();
    return hr;
}

/* ================================================================== 6. CMSH264EncoderMFT (mfh264enc) */

class H264EncoderMFT final : public tt::Com<H264EncoderMFT, IMFTransform_> {
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    IMFAttributes_ *attrs_ = nullptr;
    IMFAttributes_ *in_stream_attrs_ = nullptr;
    IMFAttributes_ *out_stream_attrs_ = nullptr;
    LONGLONG out_lower_ = 0, out_upper_ = 0;
    struct MtBox {
        LONG refs = 1;
        IMFMediaType_ *p;
        explicit MtBox(IMFMediaType_ *t) : p(t) {}
        void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_RELAXED); }
        void unpin()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
                IMFMediaType_ *raw = p;
                delete this;
                tt::com_release_safe(raw);
            }
        }
    };
    MtBox *in_type_ = nullptr;
    MtBox *out_type_ = nullptr;
    IMFSample_ *pending_sample_ = nullptr;
    IMFDXGIDeviceManager_ *d3d_mgr_ = nullptr;
#ifdef TT_HAVE_FFMPEG
    AVCodecContext *enc_ = nullptr;
    SwsContext *sws_ = nullptr;
    AVFrame *sw_frame_ = nullptr;
    AVFrame *hw_frame_ = nullptr;
    AVPacket *enc_pkt_ = nullptr;
    int enc_w_ = 0, enc_h_ = 0, enc_in_fmt_ = -1;
    bool enc_vaapi_ = false;
    int64_t enc_pts_ = 0;
    struct EncTsEntry { int64_t pts; int64_t ts; int64_t dur; bool has_ts; bool has_dur; };
    std::vector<EncTsEntry> enc_ts_q_;
    size_t enc_ts_head_ = 0;
    struct EncodedPkt { tt::TryBuf data; int64_t ts; int64_t dur; bool has_ts; bool has_dur; };
    std::vector<EncodedPkt> encoded_q_;
    size_t encoded_head_ = 0;

    bool encoded_empty_locked() const { return encoded_head_ >= encoded_q_.size(); }
    bool encoded_push_back_locked(tt::TryBuf &&pkt, int64_t ts, int64_t dur, bool has_ts, bool has_dur)
    {
        if (encoded_head_ > 0 && encoded_head_ >= encoded_q_.size()) {
            encoded_q_.clear();
            encoded_head_ = 0;
        }
        if (!tt::try_vec_grow(encoded_q_, encoded_q_.size() + 1)) return false;
        encoded_q_.push_back({ std::move(pkt), ts, dur, has_ts, has_dur });
        return true;
    }
    bool encoded_push_front_locked(tt::TryBuf &&pkt, int64_t ts, int64_t dur, bool has_ts, bool has_dur)
    {
        if (encoded_head_ > 0) {
            encoded_q_[--encoded_head_] = { std::move(pkt), ts, dur, has_ts, has_dur };
            return true;
        }
        if (!tt::try_vec_grow(encoded_q_, encoded_q_.size() + 1)) return false;
        encoded_q_.insert(encoded_q_.begin(), { std::move(pkt), ts, dur, has_ts, has_dur });
        return true;
    }
    void encoded_pop_front_locked(tt::TryBuf &out, LONGLONG *ts, LONGLONG *dur, bool *has_ts = nullptr, bool *has_dur = nullptr)
    {
        auto &e = encoded_q_[encoded_head_++];
        out = std::move(e.data);
        if (ts) *ts = e.ts;
        if (dur) *dur = e.dur;
        if (has_ts) *has_ts = e.has_ts;
        if (has_dur) *has_dur = e.has_dur;
        if (encoded_head_ >= encoded_q_.size()) {
            encoded_q_.clear();
            encoded_head_ = 0;
        } else if (encoded_head_ >= 64 && encoded_head_ * 2 >= encoded_q_.size()) {
            size_t rem = encoded_q_.size() - encoded_head_;
            for (size_t i = 0; i < rem; ++i) encoded_q_[i] = std::move(encoded_q_[encoded_head_ + i]);
            encoded_q_.resize(rem);
            encoded_head_ = 0;
        }
    }
    bool enc_ts_push_locked(int64_t pts, int64_t ts, int64_t dur, bool has_ts, bool has_dur)
    {
        if (enc_ts_head_ > 0 && enc_ts_head_ >= enc_ts_q_.size()) {
            enc_ts_q_.clear();
            enc_ts_head_ = 0;
        }
        if (!tt::try_vec_grow(enc_ts_q_, enc_ts_q_.size() + 1)) return false;
        enc_ts_q_.push_back({ pts, ts, dur, has_ts, has_dur });
        return true;
    }
    void enc_ts_take_locked(int64_t pkt_pts, int64_t &ts, int64_t &dur, bool &has_ts, bool &has_dur)
    {
        ts = 0; dur = 0; has_ts = false; has_dur = false;
        if (enc_ts_head_ >= enc_ts_q_.size()) return;
        size_t idx = enc_ts_head_;
        for (size_t i = enc_ts_head_; i < enc_ts_q_.size(); i++) {
            if (enc_ts_q_[i].pts == pkt_pts) { idx = i; break; }
        }
        ts = enc_ts_q_[idx].ts;
        dur = enc_ts_q_[idx].dur;
        has_ts = enc_ts_q_[idx].has_ts;
        has_dur = enc_ts_q_[idx].has_dur;
        if (idx == enc_ts_head_) {
            enc_ts_head_++;
        } else {
            enc_ts_q_.erase(enc_ts_q_.begin() + (ptrdiff_t)idx);
        }
        if (enc_ts_head_ >= enc_ts_q_.size()) {
            enc_ts_q_.clear();
            enc_ts_head_ = 0;
        } else if (enc_ts_head_ >= 64 && enc_ts_head_ * 2 >= enc_ts_q_.size()) {
            size_t rem = enc_ts_q_.size() - enc_ts_head_;
            for (size_t k = 0; k < rem; k++) enc_ts_q_[k] = enc_ts_q_[enc_ts_head_ + k];
            enc_ts_q_.resize(rem);
            enc_ts_head_ = 0;
        }
    }

    void close_encoder_locked()
    {
        if (sws_) { av.sws_freeContext(sws_); sws_ = nullptr; }
        if (enc_) { av.avcodec_free_context(&enc_); }
        if (sw_frame_) { av.av_frame_free(&sw_frame_); }
        if (hw_frame_) { av.av_frame_free(&hw_frame_); }
        if (enc_pkt_) { av.av_packet_free(&enc_pkt_); }
        enc_w_ = enc_h_ = 0;
        enc_in_fmt_ = -1;
        enc_vaapi_ = false;
        enc_pts_ = 0;
        enc_ts_q_.clear();
        enc_ts_head_ = 0;
        encoded_q_.clear();
        encoded_head_ = 0;
    }

    bool ensure_encoder_locked(int w, int h, int fps_n, int fps_d, int bitrate)
    {
        if (w <= 0 || h <= 0) { w = 320; h = 240; }
        w &= ~1; h &= ~1;
        if (w < 16) w = 16;
        if (h < 16) h = 16;
        if (enc_ && enc_w_ == w && enc_h_ == h) return true;
        close_encoder_locked();
        if (!tt_av_load()) return false;
        if (fps_n <= 0 || fps_d <= 0) { fps_n = 30; fps_d = 1; }
        if (bitrate <= 0) bitrate = 1000000;

        bool vaapi = false;
        const AVCodec *codec = tt_av_hw_find_encoder(AV_CODEC_ID_H264, &vaapi);
        if (!codec) {
            static const char *const sw_names[] = { "libx264", "libopenh264", nullptr };
            for (const char *const *p = sw_names; *p && !codec; p++)
                codec = av.avcodec_find_encoder_by_name(*p);
            if (!codec) codec = av.avcodec_find_encoder(AV_CODEC_ID_H264);
        }
        if (!codec) return false;

        auto open_ctx = [&](const AVCodec *c_codec, bool use_vaapi) -> AVCodecContext * {
            AVCodecContext *c = av.avcodec_alloc_context3(c_codec);
            if (!c) return nullptr;
            c->width = w;
            c->height = h;
            c->time_base = AVRational{ fps_d, fps_n };
            c->framerate = AVRational{ fps_n, fps_d };
            c->bit_rate = bitrate;
            c->gop_size = 30;
            c->max_b_frames = 0;
            if (use_vaapi) {
                if (!tt_av_hw_init_vaapi_encoder(c, w, h)) { av.avcodec_free_context(&c); return nullptr; }
            } else {
                c->pix_fmt = AV_PIX_FMT_YUV420P;
                av.av_opt_set(c->priv_data, "preset", "ultrafast", 0);
                av.av_opt_set(c->priv_data, "tune", "zerolatency", 0);
            }
            if (av.avcodec_open2(c, c_codec, nullptr) < 0) { av.avcodec_free_context(&c); return nullptr; }
            return c;
        };

        AVCodecContext *c = open_ctx(codec, vaapi);
        if (!c && vaapi) {
            vaapi = false;
            const AVCodec *sw = av.avcodec_find_encoder_by_name("libx264");
            if (!sw) sw = av.avcodec_find_encoder_by_name("libopenh264");
            if (!sw) sw = av.avcodec_find_encoder(AV_CODEC_ID_H264);
            if (sw) c = open_ctx(sw, false);
        }
        if (!c) return false;

        enc_ = c;
        enc_w_ = w;
        enc_h_ = h;
        enc_vaapi_ = vaapi;
        sw_frame_ = av.av_frame_alloc();
        enc_pkt_ = av.av_packet_alloc();
        if (vaapi) hw_frame_ = av.av_frame_alloc();
        if (!sw_frame_ || !enc_pkt_ || (vaapi && !hw_frame_)) { close_encoder_locked(); return false; }
        sw_frame_->format = vaapi ? AV_PIX_FMT_NV12 : AV_PIX_FMT_YUV420P;
        sw_frame_->width = w;
        sw_frame_->height = h;
        if (av.av_frame_get_buffer(sw_frame_, 32) < 0) { close_encoder_locked(); return false; }
        return true;
    }

    static AVPixelFormat in_pix_fmt(const GUID &sub, bool *swap_uv)
    {
        if (swap_uv) *swap_uv = false;
        if (sub == MFVideoFormat_NV12) return AV_PIX_FMT_NV12;
        if (sub == MFVideoFormat_IYUV || sub == MFVideoFormat_I420) return AV_PIX_FMT_YUV420P;
        if (sub == MFVideoFormat_YV12) { if (swap_uv) *swap_uv = true; return AV_PIX_FMT_YUV420P; }
        if (sub == MFVideoFormat_YUY2) return AV_PIX_FMT_YUYV422;
        return AV_PIX_FMT_NONE;
    }

    static int (*resolve_frame_make_writable())(AVFrame *)
    {
        static pthread_once_t once = PTHREAD_ONCE_INIT;
        static int (*fn)(AVFrame *) = nullptr;
        pthread_once(&once, []() {
            Dl_info dli = {};
            if (av.av_frame_get_buffer && dladdr((const void *)av.av_frame_get_buffer, &dli) && dli.dli_fname) {
                void *h = dlopen(dli.dli_fname, RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
                if (h) {
                    fn = (int (*)(AVFrame *))dlsym(h, "av_frame_make_writable");
                    dlclose(h);
                }
            }
        });
        return fn;
    }

    enum EncResult { ENC_FALLBACK = 0, ENC_HAVE_PKT = 1, ENC_NEED_MORE = 2, ENC_OOM = 3 };

    EncResult encode_sample_locked(const BYTE *src, DWORD slen, const GUID &in_sub, int w, int h, int fps_n, int fps_d, int br, LONGLONG ts, LONGLONG dur, bool has_ts, bool has_dur)
    {
        if (!ensure_encoder_locked(w, h, fps_n, fps_d, br)) return ENC_FALLBACK;
        bool swap_uv = false;
        AVPixelFormat sfmt = in_pix_fmt(in_sub, &swap_uv);
        if (sfmt == AV_PIX_FMT_NONE) return ENC_FALLBACK;
        int need = av.av_image_get_buffer_size(sfmt, enc_w_, enc_h_, 1);
        if (need <= 0 || slen < (DWORD)need) return ENC_FALLBACK;
        uint8_t *splanes[4] = {}; int slines[4] = {};
        if (av.av_image_fill_arrays(splanes, slines, src, sfmt, enc_w_, enc_h_, 1) < 0) return ENC_FALLBACK;
        if (swap_uv) { uint8_t *tmp = splanes[1]; splanes[1] = splanes[2]; splanes[2] = tmp; }
        AVPixelFormat dfmt = enc_vaapi_ ? AV_PIX_FMT_NV12 : AV_PIX_FMT_YUV420P;
        if (!sws_ || enc_in_fmt_ != (int)sfmt) {
            if (sws_) av.sws_freeContext(sws_);
            sws_ = av.sws_getContext(enc_w_, enc_h_, sfmt, enc_w_, enc_h_, dfmt, SWS_BILINEAR, nullptr, nullptr, nullptr);
            enc_in_fmt_ = (int)sfmt;
        }
        if (!sws_) return ENC_FALLBACK;
        /* Software H.264 encoders retain references to prior AVFrames; detach before overwriting pixels. */
        if (auto make_writable = resolve_frame_make_writable()) {
            if (make_writable(sw_frame_) < 0) return ENC_FALLBACK;
        } else {
            int fmt = sw_frame_->format;
            av.av_frame_unref(sw_frame_);
            sw_frame_->format = fmt;
            sw_frame_->width = enc_w_;
            sw_frame_->height = enc_h_;
            if (av.av_frame_get_buffer(sw_frame_, 32) < 0) return ENC_FALLBACK;
        }
        av.sws_scale(sws_, splanes, slines, 0, enc_h_, sw_frame_->data, sw_frame_->linesize);
        int64_t pts = enc_pts_++;
        sw_frame_->pts = pts;
        AVFrame *send_f = sw_frame_;
        if (enc_vaapi_) {
            if (!tt_av_hw_upload_frame(enc_, sw_frame_, hw_frame_)) return ENC_FALLBACK;
            send_f = hw_frame_;
        }
        if (!enc_ts_push_locked(pts, ts, dur, has_ts, has_dur)) return ENC_OOM;
        if (av.avcodec_send_frame(enc_, send_f) < 0) {
            if (!enc_ts_q_.empty() && enc_ts_q_.back().pts == pts) enc_ts_q_.pop_back();
            return ENC_FALLBACK;
        }
        while (av.avcodec_receive_packet(enc_, enc_pkt_) == 0) {
            int64_t p_ts = 0, p_dur = 0;
            bool p_has_ts = false, p_has_dur = false;
            enc_ts_take_locked(enc_pkt_->pts, p_ts, p_dur, p_has_ts, p_has_dur);
            if (enc_pkt_->data && enc_pkt_->size > 0) {
                tt::TryBuf pkt;
                if (!pkt.append(enc_pkt_->data, (size_t)enc_pkt_->size) ||
                    !encoded_push_back_locked(std::move(pkt), p_ts, p_dur, p_has_ts, p_has_dur)) {
                    av.av_packet_unref(enc_pkt_);
                    return ENC_OOM;
                }
            }
            av.av_packet_unref(enc_pkt_);
        }
        return encoded_empty_locked() ? ENC_NEED_MORE : ENC_HAVE_PKT;
    }
#endif

    static bool is_supported_in_subtype(const GUID &sub)
    {
        return sub == MFVideoFormat_NV12 || sub == MFVideoFormat_IYUV ||
               sub == MFVideoFormat_YV12 || sub == MFVideoFormat_YUY2 ||
               sub == MFVideoFormat_I420;
    }

    static HRESULT make_video_type(const GUID &sub, IMFMediaType_ **out)
    {
        IMFMediaType_ *mt = nullptr;
        HRESULT hr = tt_mf_create_media_type(&mt);
        if (hr < 0 || !mt) return hr < 0 ? hr : E_OUTOFMEMORY;
        mt->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
        mt->SetGUID(MF_MT_SUBTYPE, sub);
        return tt::com_publish_owned(out, mt);
    }

public:
    H264EncoderMFT()
    {
        tt_mf_create_attributes(&attrs_);
        tt_mf_create_attributes(&in_stream_attrs_);
        tt_mf_create_attributes(&out_stream_attrs_);
        if (attrs_) {
            static constexpr GUID MFT_SUPPORT_DYNAMIC_FORMAT_CHANGE_ = { 0x53476a11, 0x3f13, 0x49fb, { 0xac, 0x42, 0xee, 0x27, 0x33, 0xc9, 0x67, 0x41 } };
            static constexpr GUID MF_SA_D3D11_AWARE_ = { 0x206b4fc8, 0xfcf9, 0x4c51, { 0xaf, 0xe3, 0x97, 0x64, 0x36, 0x9e, 0x33, 0xa0 } };
            attrs_->SetGUID(MFT_TRANSFORM_CLSID_Attribute, CLSID_CMSH264EncoderMFT);
            attrs_->SetUINT32(MFT_SUPPORT_DYNAMIC_FORMAT_CHANGE_, 1);
            attrs_->SetUINT32(MF_SA_D3D11_AWARE_, 1);
        }
    }
    ~H264EncoderMFT()
    {
#ifdef TT_HAVE_FFMPEG
        close_encoder_locked();
#endif
        pthread_mutex_destroy(&lock_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<H264EncoderMFT *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->d3d_mgr_ || self->pending_sample_ || self->in_type_ || self->out_type_ ||
            self->in_stream_attrs_ || self->out_stream_attrs_ || self->attrs_) {
            tt::UnwindUndo retry(self, destroy, false, true);
            auto drop_com = [](auto *&ptr) {
                if (auto *q = ptr) {
                    ptr = nullptr;
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    tt::com_release_safe(q);
                }
            };
            auto drop_box = [](auto *&ptr) {
                if (auto *q = ptr) {
                    ptr = nullptr;
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    q->unpin();
                }
            };
            drop_com(self->d3d_mgr_);
            drop_com(self->pending_sample_);
            drop_box(self->in_type_);
            drop_box(self->out_type_);
            drop_com(self->in_stream_attrs_);
            drop_com(self->out_stream_attrs_);
            drop_com(self->attrs_);
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_match(this, iid, out, { &IID_IMFTransform });
    }

    HRESULT WINAPI GetStreamLimits(DWORD *in_min, DWORD *in_max, DWORD *out_min, DWORD *out_max) override
    {
        if (!in_min || !in_max || !out_min || !out_max) return E_POINTER;
        if (!tt_mem_writable(in_min, sizeof(*in_min)) || !tt_mem_writable(in_max, sizeof(*in_max)) ||
            !tt_mem_writable(out_min, sizeof(*out_min)) || !tt_mem_writable(out_max, sizeof(*out_max)))
            return E_POINTER;
        if (!tt::com_poke_u32_ms(in_min, 1u) || !tt::com_poke_u32_ms(in_max, 1u) ||
            !tt::com_poke_u32_ms(out_min, 1u) || !tt::com_poke_u32_ms(out_max, 1u))
            return E_POINTER;
        return S_OK;
    }

    HRESULT WINAPI GetStreamCount(DWORD *in, DWORD *out) override
    {
        if (!in || !out) return E_POINTER;
        if (!tt_mem_writable(in, sizeof(*in)) || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        if (!tt::com_poke_u32_ms(in, 1u) || !tt::com_poke_u32_ms(out, 1u)) return E_POINTER;
        return S_OK;
    }

    HRESULT WINAPI GetStreamIDs(DWORD, DWORD *, DWORD, DWORD *) override { return E_NOTIMPL; }

    HRESULT WINAPI TT_NOSP GetInputStreamInfo(DWORD id, MFT_INPUT_STREAM_INFO_ *info) override
    {
        if (!info || !tt_mem_writable(info, sizeof(*info))) return E_POINTER;
        if (id != 0) return MF_E_INVALIDSTREAMNUMBER;
        MFT_INPUT_STREAM_INFO_ out{};
        out.dwFlags = 0x1u | 0x2u; /* MFT_INPUT_STREAM_WHOLE_SAMPLES | SINGLE_SAMPLE_PER_BUFFER */
        return tt_poke_copy(info, &out, sizeof(out)) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI TT_NOSP GetOutputStreamInfo(DWORD id, MFT_OUTPUT_STREAM_INFO_ *info) override
    {
        if (!info || !tt_mem_writable(info, sizeof(*info))) return E_POINTER;
        if (id != 0) return MF_E_INVALIDSTREAMNUMBER;
        MFT_OUTPUT_STREAM_INFO_ out{};
        out.dwFlags = 0x1u | 0x2u | 0x100u; /* WHOLE_SAMPLES | SINGLE_SAMPLE_PER_BUFFER | PROVIDES_SAMPLES */
        out.cbSize = 65536;
        return tt_poke_copy(info, &out, sizeof(out)) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI GetAttributes(IMFAttributes_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (!attrs_) return E_OUTOFMEMORY;
        return tt::com_publish(out, attrs_, attrs_);
    }

    HRESULT WINAPI GetInputStreamAttributes(DWORD id, IMFAttributes_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (id != 0) return MF_E_INVALIDSTREAMNUMBER;
        if (!in_stream_attrs_) return E_OUTOFMEMORY;
        return tt::com_publish(out, in_stream_attrs_, in_stream_attrs_);
    }

    HRESULT WINAPI GetOutputStreamAttributes(DWORD id, IMFAttributes_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (id != 0) return MF_E_INVALIDSTREAMNUMBER;
        if (!out_stream_attrs_) return E_OUTOFMEMORY;
        return tt::com_publish(out, out_stream_attrs_, out_stream_attrs_);
    }

    HRESULT WINAPI DeleteInputStream(DWORD) override { return E_NOTIMPL; }
    HRESULT WINAPI AddInputStreams(DWORD, DWORD *) override { return E_NOTIMPL; }

    HRESULT WINAPI GetInputAvailableType(DWORD id, DWORD idx, IMFMediaType_ **type) override
    {
        if (!tt::com_clear(type)) return E_POINTER;
        if (id != 0) return MF_E_INVALIDSTREAMNUMBER;
        static const GUID *const subs[] = {
            &MFVideoFormat_NV12, &MFVideoFormat_IYUV, &MFVideoFormat_YV12, &MFVideoFormat_YUY2
        };
        if (idx >= sizeof(subs) / sizeof(subs[0])) return MF_E_NO_MORE_TYPES;
        return make_video_type(*subs[idx], type);
    }

    HRESULT WINAPI GetOutputAvailableType(DWORD id, DWORD idx, IMFMediaType_ **type) override
    {
        if (!tt::com_clear(type)) return E_POINTER;
        if (id != 0) return MF_E_INVALIDSTREAMNUMBER;
        if (idx != 0) return MF_E_NO_MORE_TYPES;
        return make_video_type(MFVideoFormat_H264, type);
    }

    HRESULT WINAPI SetInputType(DWORD id, IMFMediaType_ *type, DWORD flags) override
    {
        if (id != 0) return MF_E_INVALIDSTREAMNUMBER;
        if (flags & ~0x1u) return E_INVALIDARG;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        IMFMediaType_ *cloned = nullptr;
        if (type) {
            if (!probe_obj(type, (flags & 0x1u) ? 11 : 33)) return E_INVALIDARG;
            GUID major{}, sub{};
            HRESULT ghr = with_sg(MF_MT_MAJOR_TYPE, [&](const GUID &g) { tt::AppCall app; return type->GetGUID(g, &major); });
            if (ghr < 0 || !(major == MFMediaType_Video))
                return MF_E_INVALIDMEDIATYPE;
            ghr = with_sg(MF_MT_SUBTYPE, [&](const GUID &g) { tt::AppCall app; return type->GetGUID(g, &sub); });
            if (ghr < 0 || !is_supported_in_subtype(sub))
                return MF_E_INVALIDMEDIATYPE;
            if (flags & 0x1u /* MFT_SET_TYPE_TEST_ONLY */) return S_OK;
            HRESULT hr = tt_mf_create_media_type(&cloned);
            if (hr < 0 || !cloned) return hr < 0 ? hr : E_OUTOFMEMORY;
            tt::CallRefs crefs;
            crefs.hold(cloned, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); });
            { tt::AppCall app; hr = type->CopyAllItems(cloned); }
            if (hr < 0) return hr;
            crefs.give(cloned);
        } else if (flags & 0x1u) {
            return S_OK;
        }
        MtBox *next = nullptr;
        if (cloned) {
            next = new (std::nothrow) MtBox(cloned);
            if (!next) { cloned->Release(); return E_OUTOFMEMORY; }
        }
        MtBox *old = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            old = in_type_;
            in_type_ = next;
        }
        if (old) old->unpin();
        return S_OK;
    }

    HRESULT WINAPI SetOutputType(DWORD id, IMFMediaType_ *type, DWORD flags) override
    {
        if (id != 0) return MF_E_INVALIDSTREAMNUMBER;
        if (flags & ~0x1u) return E_INVALIDARG;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        IMFMediaType_ *cloned = nullptr;
        if (type) {
            if (!probe_obj(type, (flags & 0x1u) ? 11 : 33)) return E_INVALIDARG;
            GUID major{}, sub{};
            HRESULT ghr = with_sg(MF_MT_MAJOR_TYPE, [&](const GUID &g) { tt::AppCall app; return type->GetGUID(g, &major); });
            if (ghr < 0 || !(major == MFMediaType_Video))
                return MF_E_INVALIDMEDIATYPE;
            ghr = with_sg(MF_MT_SUBTYPE, [&](const GUID &g) { tt::AppCall app; return type->GetGUID(g, &sub); });
            if (ghr < 0 || !(sub == MFVideoFormat_H264))
                return MF_E_INVALIDMEDIATYPE;
            if (flags & 0x1u /* MFT_SET_TYPE_TEST_ONLY */) return S_OK;
            HRESULT hr = tt_mf_create_media_type(&cloned);
            if (hr < 0 || !cloned) return hr < 0 ? hr : E_OUTOFMEMORY;
            tt::CallRefs crefs;
            crefs.hold(cloned, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); });
            { tt::AppCall app; hr = type->CopyAllItems(cloned); }
            if (hr < 0) return hr;
            crefs.give(cloned);
        } else if (flags & 0x1u) {
            return S_OK;
        }
        MtBox *next = nullptr;
        if (cloned) {
            next = new (std::nothrow) MtBox(cloned);
            if (!next) { cloned->Release(); return E_OUTOFMEMORY; }
        }
        MtBox *old = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            old = out_type_;
            out_type_ = next;
        }
        if (old) old->unpin();
        return S_OK;
    }

    HRESULT WINAPI GetInputCurrentType(DWORD id, IMFMediaType_ **type) override
    {
        if (!tt::com_clear(type)) return E_POINTER;
        if (id != 0) return MF_E_INVALIDSTREAMNUMBER;
        MtBox *cur = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            cur = in_type_;
            if (cur) cur->pin();
        }
        if (!cur) return MF_E_TRANSFORM_TYPE_NOT_SET;
        IMFMediaType_ *copy = nullptr;
        HRESULT hr = tt_mf_create_media_type(&copy);
        if (hr >= 0 && copy) {
            hr = cur->p->CopyAllItems(copy);
            if (hr >= 0) hr = tt::com_publish_owned(type, copy);
            else copy->Release();
        }
        cur->unpin();
        return hr;
    }

    HRESULT WINAPI GetOutputCurrentType(DWORD id, IMFMediaType_ **type) override
    {
        if (!tt::com_clear(type)) return E_POINTER;
        if (id != 0) return MF_E_INVALIDSTREAMNUMBER;
        MtBox *cur = nullptr;
        {
            tt::SysvScopedLock l(lock_);
            cur = out_type_;
            if (cur) cur->pin();
        }
        if (!cur) return MF_E_TRANSFORM_TYPE_NOT_SET;
        IMFMediaType_ *copy = nullptr;
        HRESULT hr = tt_mf_create_media_type(&copy);
        if (hr >= 0 && copy) {
            hr = cur->p->CopyAllItems(copy);
            if (hr >= 0) hr = tt::com_publish_owned(type, copy);
            else copy->Release();
        }
        cur->unpin();
        return hr;
    }

    HRESULT WINAPI GetInputStatus(DWORD id, DWORD *flags) override
    {
        if (!flags || !tt_mem_writable(flags, sizeof(*flags))) return E_POINTER;
        if (id != 0) return MF_E_INVALIDSTREAMNUMBER;
        DWORD f;
        {
            tt::SysvScopedLock l(lock_);
            if (!in_type_ || !out_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;
            f = pending_sample_ ? 0 : 1u /* MFT_INPUT_STATUS_ACCEPT_DATA */;
        }
        return tt::com_poke_u32_ms(flags, f) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI GetOutputStatus(DWORD *flags) override
    {
        if (!flags || !tt_mem_writable(flags, sizeof(*flags))) return E_POINTER;
        DWORD f;
        {
            tt::SysvScopedLock l(lock_);
            if (!in_type_ || !out_type_) return MF_E_TRANSFORM_TYPE_NOT_SET;
            f = (pending_sample_
#ifdef TT_HAVE_FFMPEG
                 || !encoded_empty_locked()
#endif
                 ) ? 1u /* MFT_OUTPUT_STATUS_SAMPLE_READY */ : 0;
        }
        return tt::com_poke_u32_ms(flags, f) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI SetOutputBounds(LONGLONG lower, LONGLONG upper) override
    {
        tt::ScopedLock l(lock_);
        out_lower_ = lower;
        out_upper_ = upper;
        return S_OK;
    }
    HRESULT WINAPI ProcessEvent(DWORD id, IMFMediaEvent_ *ev) override
    {
        if (id != 0) return MF_E_INVALIDSTREAMNUMBER;
        if (!ev || !probe_obj(ev)) return E_POINTER;
        return E_NOTIMPL;
    }

    HRESULT WINAPI ProcessMessage(DWORD msg, ULONG_PTR param) override
    {
        if (msg == 2 /* MFT_MESSAGE_SET_D3D_MANAGER */) {
            tt::CallRefs self_refs;
            AddRef();
            self_refs.hold(this);
            IMFDXGIDeviceManager_ *next_mgr = nullptr;
            if (param) {
                auto *u = (tt::IUnknown *)param;
                if (!tt_probe_com_iface(u, 3, true)) return E_NOINTERFACE;
                HRESULT qhr = with_sg(IID_IMFDXGIDeviceManager, [&](const GUID &g) { tt::AppCall app; return u->QueryInterface(g, (void **)&next_mgr); });
                if (qhr < 0 || !next_mgr) return E_NOINTERFACE;
            }
            IMFDXGIDeviceManager_ *old_mgr = nullptr;
            { tt::SysvScopedLock l(lock_); old_mgr = d3d_mgr_; d3d_mgr_ = next_mgr; }
            if (old_mgr) tt::com_release_safe(old_mgr);
            return S_OK;
        }
        if (msg == 0 /* MFT_MESSAGE_COMMAND_FLUSH */) {
            IMFSample_ *drop = nullptr;
            {
                tt::SysvScopedLock l(lock_);
                drop = pending_sample_;
                pending_sample_ = nullptr;
#ifdef TT_HAVE_FFMPEG
                close_encoder_locked();
#endif
            }
            tt::com_release_safe(drop);
            return S_OK;
        }
        if (msg == 1 /* MFT_MESSAGE_COMMAND_DRAIN */) {
#ifdef TT_HAVE_FFMPEG
            tt::SysvScopedLock l(lock_);
            if (enc_ && enc_pkt_) {
                av.avcodec_send_frame(enc_, nullptr);
                while (av.avcodec_receive_packet(enc_, enc_pkt_) == 0) {
                    int64_t p_ts = 0, p_dur = 0;
                    bool p_has_ts = false, p_has_dur = false;
                    enc_ts_take_locked(enc_pkt_->pts, p_ts, p_dur, p_has_ts, p_has_dur);
                    if (enc_pkt_->data && enc_pkt_->size > 0) {
                        tt::TryBuf pkt;
                        if (!pkt.append(enc_pkt_->data, (size_t)enc_pkt_->size) ||
                            !encoded_push_back_locked(std::move(pkt), p_ts, p_dur, p_has_ts, p_has_dur)) {
                            av.av_packet_unref(enc_pkt_);
                            return E_OUTOFMEMORY;
                        }
                    }
                    av.av_packet_unref(enc_pkt_);
                }
            }
#endif
            return S_OK;
        }
        return S_OK;
    }

    HRESULT WINAPI ProcessInput(DWORD id, IMFSample_ *sample, DWORD flags) override
    {
        if (id != 0) return MF_E_INVALIDSTREAMNUMBER;
        if (flags != 0) return E_INVALIDARG;
        if (!sample || !probe_obj(sample, 42)) return E_POINTER;
        tt::CallRefs self_refs;
        AddRef();
        self_refs.hold(this);
        if (!tt::com_addref_safe(sample)) return E_POINTER;
        HRESULT hr = S_OK;
        {
            tt::SysvScopedLock l(lock_);
            if (!in_type_ || !out_type_) {
                hr = MF_E_TRANSFORM_TYPE_NOT_SET;
            } else if (pending_sample_) {
                hr = MF_E_NOTACCEPTING;
            } else {
                pending_sample_ = sample;
            }
        }
        if (hr < 0) tt::com_release_safe(sample);
        return hr;
    }

    HRESULT WINAPI ProcessOutput(DWORD flags, DWORD n, MFT_OUTPUT_DATA_BUFFER_ *bufs, DWORD *status) override
    {
        if (flags != 0) return E_INVALIDARG;
        if (!bufs || !status) return E_POINTER;
        if (!tt_mem_writable(status, sizeof(*status)) || !tt_mem_writable(bufs, sizeof(*bufs)))
            return E_POINTER;
        if (!tt::com_poke_u32_ms(status, 0u)) return E_POINTER;
        if (n < 1) return E_INVALIDARG;
        MFT_OUTPUT_DATA_BUFFER_ out_buf = {};
        if (!tt_probe_peek_copy(&out_buf, bufs, sizeof(out_buf))) return E_POINTER;
        if (out_buf.dwStreamID != 0) return MF_E_INVALIDSTREAMNUMBER;
        if (out_buf.pSample && !probe_obj(out_buf.pSample, 43)) return E_INVALIDARG;

        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        auto hold_c = [&](void *p) { if (p) refs.hold(p, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); }); };
        auto hold_ul = [&](IMFMediaBuffer_ *b) { if (b) refs.hold(b, [](void *q) { tt::AppCall a; static_cast<IMFMediaBuffer_ *>(q)->Unlock(); }); };
        auto hold_box = [&](MtBox *b) { if (b) refs.hold(b, [](void *q) { static_cast<MtBox *>(q)->unpin(); }); };
        auto hold_tb = [&](tt::TryBuf *tb) { if (tb) refs.hold(tb, [](void *q) { delete static_cast<tt::TryBuf *>(q); }); };

        /* Minimal valid H.264 Annex-B AUD NAL unit (00 00 00 01 09 10) preserving timestamp/duration */
        static const BYTE aud_nal[6] = { 0x00, 0x00, 0x00, 0x01, 0x09, 0x10 };
        IMFSample_ *out_sample = out_buf.pSample;
        IMFMediaBuffer_ *caller_buf = nullptr;
        if (out_sample) {
            DWORD bc = 0;
            HRESULT bhr;
            { tt::AppCall app; bhr = out_sample->GetBufferCount(&bc); }
            if (bhr < 0) return bhr;
            if (bc > 0) {
                { tt::AppCall app; bhr = out_sample->GetBufferByIndex(0, &caller_buf); }
                if (bhr < 0 || !caller_buf) return bhr < 0 ? bhr : E_FAIL;
                hold_c(caller_buf);
                if (!probe_obj(caller_buf, 8)) return E_INVALIDARG;
                DWORD max_len = 0;
                { tt::AppCall app; bhr = caller_buf->GetMaxLength(&max_len); }
                if (bhr < 0 || max_len < sizeof(aud_nal))
                    return bhr < 0 ? bhr : MF_E_BUFFERTOOSMALL;
            }
        }

        IMFSample_ *in_sample = nullptr;
        MtBox *in_box = nullptr, *out_box = nullptr;
        auto *payload = new (std::nothrow) tt::TryBuf();
        if (!payload) return E_OUTOFMEMORY;
        hold_tb(payload);
        LONGLONG out_ts = 0, out_dur = 0;
        bool has_ts = false, has_dur = false;
        HRESULT lock_hr = S_OK;
        {
            tt::SysvScopedLock l(lock_);
            if (!in_type_ || !out_type_) {
                lock_hr = MF_E_TRANSFORM_TYPE_NOT_SET;
            } else {
#ifdef TT_HAVE_FFMPEG
                if (!encoded_empty_locked()) {
                    encoded_pop_front_locked(*payload, &out_ts, &out_dur, &has_ts, &has_dur);
                } else
#endif
                {
                    in_sample = pending_sample_;
                    pending_sample_ = nullptr;
                    if (in_sample) {
                        in_box = in_type_; in_box->pin();
                        out_box = out_type_; out_box->pin();
                    }
                }
            }
        }
        if (in_sample) hold_c(in_sample);
        if (in_box) hold_box(in_box);
        if (out_box) hold_box(out_box);
        if (lock_hr < 0) return lock_hr;
        if (!in_sample && payload->size() == 0) return MF_E_TRANSFORM_NEED_MORE_INPUT;
        if (in_sample) {
            {
                tt::AppCall app;
                has_ts = (in_sample->GetSampleTime(&out_ts) >= 0);
                has_dur = (in_sample->GetSampleDuration(&out_dur) >= 0);
            }
#ifdef TT_HAVE_FFMPEG
            GUID in_sub{};
            ULONGLONG fs = 0, fr = 0;
            UINT32 br = 1000000;
            int w = 0, h = 0, fps_n = 30, fps_d = 1;
            if (in_box && in_box->p) {
                (void)with_sg(MF_MT_SUBTYPE, [&](const GUID &g) { tt::AppCall app; return in_box->p->GetGUID(g, &in_sub); });
                if (with_sg(MF_MT_FRAME_SIZE, [&](const GUID &g) { tt::AppCall app; return in_box->p->GetUINT64(g, &fs); }) >= 0) { w = (int)(fs >> 32); h = (int)(UINT)fs; }
                if (with_sg(MF_MT_FRAME_RATE, [&](const GUID &g) { tt::AppCall app; return in_box->p->GetUINT64(g, &fr); }) >= 0 && (UINT)fr) { fps_n = (int)(fr >> 32); fps_d = (int)(UINT)fr; }
            }
            if (out_box && out_box->p) {
                if (!w && with_sg(MF_MT_FRAME_SIZE, [&](const GUID &g) { tt::AppCall app; return out_box->p->GetUINT64(g, &fs); }) >= 0) { w = (int)(fs >> 32); h = (int)(UINT)fs; }
                (void)with_sg(MF_MT_AVG_BITRATE, [&](const GUID &g) { tt::AppCall app; return out_box->p->GetUINT32(g, &br); });
            }
            IMFMediaBuffer_ *ib = nullptr;
            HRESULT chr = E_FAIL;
            if (w > 0 && h > 0) { tt::AppCall app; chr = in_sample->ConvertToContiguousBuffer(&ib); }
            if (chr >= 0 && ib) {
                hold_c(ib);
                auto *in_copy = new (std::nothrow) tt::TryBuf();
                if (!in_copy) return E_OUTOFMEMORY;
                hold_tb(in_copy);
                DWORD in_slen = 0;
                bool in_oom = false;
                if (probe_obj(ib, 5)) {
                    BYTE *sp = nullptr; DWORD slen = 0;
                    HRESULT lhr;
                    { tt::AppCall app; lhr = ib->Lock(&sp, nullptr, &slen); }
                    if (lhr >= 0) {
                        hold_ul(ib);
                        if (sp && slen > 0 && tt_mem_readable(sp, slen)) {
                            static const BYTE zpad[TT_OVERREAD] = {};
                            size_t need = 0;
                            if (tt::checked_add((size_t)slen, sizeof(zpad), &need) &&
                                tt::try_alloc_probe(need)) {
                                BYTE chunk[2048];
                                DWORD off = 0;
                                bool copy_ok = true;
                                while (off < slen) {
                                    DWORD take = slen - off;
                                    if (take > sizeof(chunk)) take = (DWORD)sizeof(chunk);
                                    if (!tt_peek_copy(chunk, sp + off, take)) { copy_ok = false; break; }
                                    if (!in_copy->append(chunk, take)) { in_oom = true; copy_ok = false; break; }
                                    off += take;
                                }
                                if (copy_ok) {
                                    if (in_copy->append(zpad, sizeof(zpad))) in_slen = slen;
                                    else in_oom = true;
                                }
                            } else {
                                in_oom = true;
                            }
                        }
                        refs.undo(ib);
                    }
                }
                refs.undo(ib);
                if (in_oom) return E_OUTOFMEMORY;
                if (in_slen > 0) {
                    EncResult enc_res = ENC_FALLBACK;
                    {
                        tt::SysvScopedLock l(lock_);
                        enc_res = encode_sample_locked((const BYTE *)in_copy->data(), in_slen, in_sub, w, h, fps_n, fps_d, (int)br, out_ts, out_dur, has_ts, has_dur);
                        if (enc_res == ENC_HAVE_PKT && !encoded_empty_locked())
                            encoded_pop_front_locked(*payload, &out_ts, &out_dur, &has_ts, &has_dur);
                    }
                    if (enc_res == ENC_OOM) return E_OUTOFMEMORY;
                    if (enc_res == ENC_NEED_MORE) return MF_E_TRANSFORM_NEED_MORE_INPUT;
                }
                refs.undo(in_copy);
            }
#endif
            if (out_box) { refs.undo(out_box); out_box = nullptr; }
            if (in_box) { refs.undo(in_box); in_box = nullptr; }
            refs.undo(in_sample);
            in_sample = nullptr;
        }
        if (payload->size() == 0) {
            if (!payload->append(aud_nal, sizeof(aud_nal))) return E_OUTOFMEMORY;
        }
        if (caller_buf) {
            DWORD max_len = 0;
            HRESULT bhr;
            { tt::AppCall app; bhr = caller_buf->GetMaxLength(&max_len); }
            if (bhr < 0 || max_len < payload->size()) {
#ifdef TT_HAVE_FFMPEG
                if (bhr >= 0 && max_len < payload->size()) {
                    tt::SysvScopedLock l(lock_);
                    if (!encoded_push_front_locked(std::move(*payload), (int64_t)out_ts, (int64_t)out_dur, has_ts, has_dur))
                        return E_OUTOFMEMORY;
                }
#endif
                return bhr < 0 ? bhr : MF_E_BUFFERTOOSMALL;
            }
        }

        bool created = false;
        if (!out_sample) {
            HRESULT hr = tt_mf_create_sample(&out_sample);
            if (hr < 0 || !out_sample) return hr < 0 ? hr : E_OUTOFMEMORY;
            hold_c(out_sample);
            created = true;
        }

        IMFMediaBuffer_ *buf = caller_buf;
        bool added_buf = false;
        if (!buf) {
            HRESULT hr = tt_mf_create_memory_buffer((DWORD)payload->size(), &buf);
            if (hr < 0 || !buf) return hr < 0 ? hr : E_OUTOFMEMORY;
            hold_c(buf);
            added_buf = true;
        }
        BYTE *dst = nullptr;
        DWORD lock_max = 0;
        HRESULT hr;
        { tt::AppCall app; hr = buf->Lock(&dst, &lock_max, nullptr); }
        if (hr >= 0) {
            hold_ul(buf);
            bool unlocked = false;
            if (!dst) {
                hr = E_POINTER;
            } else if (lock_max < payload->size()) {
                hr = MF_E_BUFFERTOOSMALL;
            } else {
                DWORD out_sz = (DWORD)payload->size();
                if (out_sz && !tt_probe_poke_copy(dst, payload->data(), out_sz)) {
                    hr = E_POINTER;
                } else {
                    refs.undo(payload);
                    payload = nullptr;
                    refs.undo(buf);   /* unlocks buf before SetCurrentLength */
                    unlocked = true;
                    { tt::AppCall app; hr = buf->SetCurrentLength(out_sz); }
                }
            }
            if (!unlocked) refs.undo(buf);
        }
        if (hr >= 0 && added_buf) { tt::AppCall app; hr = out_sample->AddBuffer(buf); }
        if (hr < 0) return hr;
        {
            tt::AppCall app;
            if (has_ts) out_sample->SetSampleTime(out_ts);
            if (has_dur) out_sample->SetSampleDuration(out_dur);
        }
        out_buf.dwStatus = 0;
        out_buf.pEvents = nullptr;
        if (created) out_buf.pSample = out_sample;
        DWORD prev_st = 0;
        bool have_prev_st = tt_probe_peek_copy(&prev_st, status, sizeof(prev_st));
        if (!tt::com_poke_u32_ms(status, 0u)) return E_POINTER;
        if (!tt_probe_poke_copy(bufs, &out_buf, sizeof(out_buf))) {
            if (have_prev_st) (void)tt::com_poke_u32_ms(status, prev_st);
            return E_POINTER;
        }
        if (created) refs.give(out_sample);
        return S_OK;
    }
};

static HRESULT create_h264_encoder_mft(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
    H264EncoderMFT *m = new (std::nothrow) H264EncoderMFT;
    if (!m) return E_OUTOFMEMORY;
    HRESULT hr = m->QueryInterface(g, out);
    m->Release();
    return hr;
}

/* ================================================================== 7. RemoteDesktopPlugin & MF Helpers */

class RemoteDesktopPlugin final : public tt::Com<RemoteDesktopPlugin, IMFRemoteDesktopPlugin_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_match(this, iid, out, { &IID_IMFRemoteDesktopPlugin_ });
    }

    HRESULT WINAPI UpdateTopology(IMFTopology_ *pTopology) override
    {
        if (!pTopology || !probe_obj(pTopology)) return E_POINTER;
        /* Local Wayland desktop: no Terminal Services topology redirection required */
        return S_OK;
    }
};

/* Lightweight attribute-backed COM object used by MFCreateMediaProcessor / MFCreateCacheManager /
 * MFCreateFileBlockMap / LFGetGlobalPool / ASFCreateLibrary. */
class SimpleMfObject final : public tt_mfattr::Attributes<SimpleMfObject, IMFAttributes_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return safe_qi_match(this, iid, out, { &IID_IMFAttributes });
    }
};

} /* namespace tt_mf_video */

/* ================================================================== TT_COM_CLASS Registrations (all 16) */

TT_COM_CLASS_AGG(MFVideoMixer9,               tt_mf_video::CLSID_MFVideoMixer9,               tt_mf_video::create_mf_video_mixer9)
TT_COM_CLASS_AGG(MFVideoPresenter9,           tt_mf_video::CLSID_MFVideoPresenter9,           tt_mf_video::create_mf_video_presenter9)

TT_COM_CLASS(FileSchemePlugin,            tt_mf_video::CLSID_FileSchemePlugin,            tt_mf_video::create_scheme_plugin<tt_mf_video::SCHEME_FILE>)
TT_COM_CLASS(HttpSchemePlugin,            tt_mf_video::CLSID_HttpSchemePlugin,            tt_mf_video::create_scheme_plugin<tt_mf_video::SCHEME_HTTP>)
TT_COM_CLASS(SecureHttpSchemePlugin,      tt_mf_video::CLSID_SecureHttpSchemePlugin,      tt_mf_video::create_scheme_plugin<tt_mf_video::SCHEME_HTTPS>)
TT_COM_CLASS(UrlmonSchemePlugin,          tt_mf_video::CLSID_UrlmonSchemePlugin,          tt_mf_video::create_scheme_plugin<tt_mf_video::SCHEME_URLMON>)

TT_COM_CLASS(AsfByteStreamPlugin,         tt_mf_video::CLSID_AsfByteStreamPlugin,         tt_mf_video::create_bsh_plugin<tt_mf_video::BSH_ASF>)
TT_COM_CLASS(CMSH264EncoderMFT,           tt_mf_video::CLSID_CMSH264EncoderMFT,           tt_mf_video::create_h264_encoder_mft)

TT_COM_CLASS(MFMP3SinkClassFactory,       tt_mf_video::CLSID_MFMP3SinkClassFactory,       tt_mf_video::create_sink_factory<tt_mf_video::SINK_MP3>)
TT_COM_CLASS(MFMPEG4SinkClassFactory,     tt_mf_video::CLSID_MFMPEG4SinkClassFactory,     tt_mf_video::create_sink_factory<tt_mf_video::SINK_MPEG4>)
TT_COM_CLASS(MPEG4ByteStreamHandlerPlugin,tt_mf_video::CLSID_MPEG4ByteStreamHandlerPlugin,tt_mf_video::create_bsh_plugin<tt_mf_video::BSH_MPEG4>)

TT_COM_CLASS(MFReadWriteClassFactory,     tt_mf_video::CLSID_MFReadWriteClassFactory,     tt_mf_video::create_rw_class_factory)

TT_COM_CLASS(AVIByteStreamPlugin,         tt_mf_video::CLSID_AVIByteStreamPlugin,         tt_mf_video::create_bsh_plugin<tt_mf_video::BSH_AVI>)
TT_COM_CLASS(MFWAVESinkClassFactory,      tt_mf_video::CLSID_MFWAVESinkClassFactory,      tt_mf_video::create_sink_factory<tt_mf_video::SINK_WAVE>)
TT_COM_CLASS(MP3ByteStreamPlugin,         tt_mf_video::CLSID_MP3ByteStreamPlugin,         tt_mf_video::create_bsh_plugin<tt_mf_video::BSH_MP3>)
TT_COM_CLASS(WAVByteStreamPlugin,         tt_mf_video::CLSID_WAVByteStreamPlugin,         tt_mf_video::create_bsh_plugin<tt_mf_video::BSH_WAV>)

/* ================================================================== Generic COM Server Exports */

static WINAPI HRESULT tt_mfvid_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_mfvid_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_mfvid_DllUnregisterServer(void) { return S_OK; }

/* ================================================================== evr.dll Exports */

static WINAPI HRESULT tt_evr_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    return tt_mf_video::dll_gco_allowlist(clsid, iid, out, {
        &tt_mf_video::CLSID_MFVideoMixer9,
        &tt_mf_video::CLSID_MFVideoPresenter9,
        &tt_mf_video::CLSID_EnhancedVideoRenderer_evr,
    });
}

/* evr!MFCreateVideoOTA@8: faults on Windows 11 for every call that was recorded, with an out pointer and without */
static WINAPI HRESULT tt_MFCreateVideoOTA(const GUID *, void **)
{
    const volatile HRESULT *volatile none = nullptr;
    return *none;
}

static WINAPI HRESULT tt_MFCreateVideoPresenter2(tt::IUnknown *owner, const GUID *riid_device,
                                                 const GUID *riid, void **out)
{
    if (!tt_mf_video::probe_out_ptr(out)) return E_POINTER;
    if (!tt_mf_video::probe_guid(riid_device) || !tt_mf_video::probe_guid(riid)) return E_POINTER;
    typedef HRESULT (WINAPI *fn_t)(tt::IUnknown *, const GUID *, const GUID *, void **);
    fn_t fn = (fn_t)TT_CACHED_BUILTIN("evr", "MFCreateVideoPresenter");
    return fn ? fn(owner, riid_device, riid, out) : E_NOTIMPL;
}

TT_EXPORTS("evr", evr_classes,
    { "DllCanUnloadNow", (void *)tt_mfvid_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_evr_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_mfvid_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_mfvid_DllUnregisterServer },
    TT_X(MFCreateVideoOTA),
    TT_X(MFCreateVideoPresenter2))

/* ================================================================== mf.dll Exports */

static WINAPI HRESULT tt_mf_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    return tt_mf_video::dll_gco_allowlist(clsid, iid, out, {
        &tt_mf_video::CLSID_FileSchemePlugin,
        &tt_mf_video::CLSID_HttpSchemePlugin,
        &tt_mf_video::CLSID_SecureHttpSchemePlugin,
        &tt_mf_video::CLSID_UrlmonSchemePlugin,
    });
}

static WINAPI HRESULT tt_mf_MFCreateSourceResolver(IMFSourceResolver_ **out)
{
    if (!out || !tt_probe_out_ptr((void **)out)) return E_POINTER;
    typedef HRESULT (WINAPI *fn_t)(IMFSourceResolver_ **);
    fn_t fn = (fn_t)TT_CACHED_BUILTIN("mfplat", "MFCreateSourceResolver");
    return fn ? fn(out) : E_NOTIMPL;
}

static WINAPI HRESULT tt_MFCreateFileSchemePlugin(const GUID *riid, void **ppv)
{
    if (!tt_mf_video::probe_out_ptr(ppv)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    return tt_mf_video::create_scheme_plugin<tt_mf_video::SCHEME_FILE>(g, ppv);
}

static WINAPI HRESULT tt_MFCreateHttpSchemePlugin(const GUID *riid, void **ppv)
{
    if (!tt_mf_video::probe_out_ptr(ppv)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    return tt_mf_video::create_scheme_plugin<tt_mf_video::SCHEME_HTTP>(g, ppv);
}

static WINAPI HRESULT tt_MFCreateSecureHttpSchemePlugin(const GUID *riid, void **ppv)
{
    if (!tt_mf_video::probe_out_ptr(ppv)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    return tt_mf_video::create_scheme_plugin<tt_mf_video::SCHEME_HTTPS>(g, ppv);
}

static WINAPI HRESULT tt_MFCreateUrlmonSchemePlugin(const GUID *riid, void **ppv)
{
    if (!tt_mf_video::probe_out_ptr(ppv)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    return tt_mf_video::create_scheme_plugin<tt_mf_video::SCHEME_URLMON>(g, ppv);
}

static WINAPI HRESULT tt_MFCreateNetSchemePlugin(const GUID *riid, void **ppv)
{
    if (!tt_mf_video::probe_out_ptr(ppv)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    return tt_mf_video::create_scheme_plugin<tt_mf_video::SCHEME_NET>(g, ppv);
}

static WINAPI HRESULT tt_MFCreateDrmNetNDSchemePlugin(const GUID *riid, void **ppv)
{
    if (!tt_mf_video::probe_out_ptr(ppv)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    return tt_mf_video::create_scheme_plugin<tt_mf_video::SCHEME_DRMNET>(g, ppv);
}

static WINAPI HRESULT tt_MFCreateASFByteStreamPlugin(const GUID *riid, void **ppv)
{
    if (!tt_mf_video::probe_out_ptr(ppv)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    return tt_mf_video::create_bsh_plugin<tt_mf_video::BSH_ASF>(g, ppv);
}

static WINAPI HRESULT tt_MFCreateMP3ByteStreamPlugin(const GUID *riid, void **ppv)
{
    if (!tt_mf_video::probe_out_ptr(ppv)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    return tt_mf_video::create_bsh_plugin<tt_mf_video::BSH_MP3>(g, ppv);
}

static WINAPI HRESULT tt_MFCreateLPCMByteStreamPlugin(const GUID *riid, void **ppv)
{
    if (!tt_mf_video::probe_out_ptr(ppv)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    return tt_mf_video::create_bsh_plugin<tt_mf_video::BSH_LPCM>(g, ppv);
}

static WINAPI HRESULT tt_MFCreateNSCByteStreamPlugin(const GUID *riid, void **ppv)
{
    if (!tt_mf_video::probe_out_ptr(ppv)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    return tt_mf_video::create_bsh_plugin<tt_mf_video::BSH_NSC>(g, ppv);
}

static WINAPI HRESULT tt_MFCreateSAMIByteStreamPlugin(const GUID *riid, void **ppv)
{
    if (!tt_mf_video::probe_out_ptr(ppv)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    return tt_mf_video::create_bsh_plugin<tt_mf_video::BSH_SAMI>(g, ppv);
}

static WINAPI HRESULT tt_MFCreateRemoteDesktopPlugin(tt_mf_video::IMFRemoteDesktopPlugin_ **ppPlugin)
{
    if (!ppPlugin || !tt::com_clear(ppPlugin)) return E_POINTER;
    auto *obj = new (std::nothrow) tt_mf_video::RemoteDesktopPlugin;
    return tt::com_publish_owned(ppPlugin, static_cast<tt_mf_video::IMFRemoteDesktopPlugin_ *>(obj), obj);
}

static WINAPI HRESULT tt_MFCreateMediaProcessor(tt::IUnknown **ppProcessor)
{
    if (!ppProcessor || !tt::com_clear(ppProcessor)) return E_POINTER;
    auto *obj = new (std::nothrow) tt_mf_video::SimpleMfObject;
    return tt::com_publish_owned(ppProcessor, static_cast<tt::IUnknown *>(obj), obj);
}

static WINAPI HRESULT tt_MFCreateAppSourceProxy(tt::IUnknown *src, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID g{};
    if (!src || !tt_mf_video::probe_obj(src, 3) || !tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    void *res = nullptr;
    HRESULT hr = tt_mf_video::with_sg(g, [&](const GUID &sg) { tt::AppCall app; return src->QueryInterface(sg, &res); });
    if (hr < 0) return hr;
    return tt::com_publish_guest_owned(ppv, res);
}

/* mf!MFCreateByteCacheFile@8 */
static WINAPI HRESULT tt_MFCreateByteCacheFile(const WCHAR *url, IMFByteStream_ **ppStream)
{
    if (!ppStream || !tt_probe_out_ptr((void **)ppStream)) return E_POINTER;
    if (!url) return E_INVALIDARG;
    std::u16string url_s;
    bool oom = false;
    if (!tt_peek_guest_wstr(url, url_s, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    if (url_s.empty()) return E_INVALIDARG;
    return tt_mf_create_file(1u /* MF_ACCESSMODE_READ */, 0 /* MF_OPENMODE_FAIL_IF_NOT_EXIST */,
                             reinterpret_cast<const WCHAR *>(url_s.c_str()), ppStream);
}

static WINAPI HRESULT tt_MFCreateCacheManager(const GUID *riid, void **ppv)
{
    if (!tt_mf_video::probe_out_ptr(ppv)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    tt_mf_video::SimpleMfObject *obj = new (std::nothrow) tt_mf_video::SimpleMfObject;
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(g, ppv);
    obj->Release();
    return hr;
}

/* mf!MFCreateFileBlockMap@32 (8 pointer/DWORD slots on i386 = 32 bytes) */
static WINAPI HRESULT tt_MFCreateFileBlockMap(uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4,
                                              uintptr_t a5, uintptr_t a6, uintptr_t a7, uintptr_t a8)
{
    (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8;
    return E_NOTIMPL;
}

static WINAPI HRESULT tt_MFCreateSequencerSourceRemoteStream(tt::IUnknown *src,
                                                             IMFStreamDescriptor_ *sd,
                                                             tt::IUnknown **ppStream)
{
    if (!ppStream || !tt_probe_out_ptr((void **)ppStream)) return E_POINTER;
    if (!src || !tt_mf_video::probe_obj(src)) return E_INVALIDARG;
    if (sd && !tt_mf_video::probe_obj(sd)) return E_INVALIDARG;
    return E_NOTIMPL;
}

static WINAPI HRESULT tt_MFGetMultipleServiceProviders(tt::IUnknown *obj, DWORD count,
                                                       const GUID *services, tt::IUnknown **providers)
{
    if (!obj || !tt_mf_video::probe_obj(obj)) return E_INVALIDARG;
    if (count == 0) return S_OK;
    if (!services || !providers) return E_POINTER;
    size_t guids_bytes = 0, alloc_bytes = 0, ptrs_bytes = 0;
    if (!tt::checked_mul<size_t>(count, sizeof(GUID), &guids_bytes) ||
        !tt::checked_add<size_t>(guids_bytes, sizeof(GUID), &alloc_bytes) ||
        !tt::checked_mul<size_t>(count, sizeof(tt::IUnknown *), &ptrs_bytes))
        return E_INVALIDARG;
    if (!tt_mem_readable(services, guids_bytes) || !tt_mem_writable(providers, ptrs_bytes))
        return E_POINTER;
    GUID *svc_snap = (GUID *)tt_heap_alloc(alloc_bytes, false);
    if (!svc_snap) return E_OUTOFMEMORY;
    tt::CallRefs refs;
    refs.hold(svc_snap, tt_heap_free);
    if (!tt_peek_copy(svc_snap, services, guids_bytes)) return E_POINTER;
    svc_snap[count] = IID_IUnknown;
    if (!tt_poke_zero(providers, ptrs_bytes)) return E_POINTER;
    tt::IUnknown **staged = (tt::IUnknown **)tt_heap_alloc(ptrs_bytes, true);
    if (!staged) return E_OUTOFMEMORY;
    refs.hold(staged, tt_heap_free);
    typedef HRESULT (WINAPI *get_svc_t)(tt::IUnknown *, const GUID *, const GUID *, void **);
    get_svc_t get_svc = (get_svc_t)TT_CACHED_BUILTIN("mf", "MFGetService");
    if (!get_svc) return E_NOTIMPL;
    DWORD found = 0;
    for (DWORD i = 0; i < count; i++) {
        void *p = nullptr;
        HRESULT hr = get_svc(obj, &svc_snap[i], &svc_snap[count], &p);
        if (hr >= 0 && p) {
            staged[i] = (tt::IUnknown *)p;
            refs.hold(p, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); });
            found++;
        }
    }
    if (!tt_poke_copy(providers, staged, ptrs_bytes)) {
        tt_poke_zero_rollback(providers, ptrs_bytes);
        return E_POINTER;
    }
    for (DWORD i = 0; i < count; i++) {
        if (staged[i]) refs.give(staged[i]);
    }
    return found > 0 ? S_OK : MF_E_UNSUPPORTED_SERVICE;
}

TT_EXPORTS("mf", mf_video_classes,
    { "DllCanUnloadNow", (void *)tt_mfvid_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_mf_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_mfvid_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_mfvid_DllUnregisterServer },
    { "MFCreateSourceResolver", (void *)tt_mf_MFCreateSourceResolver },
    TT_X(MFCreateFileSchemePlugin),
    TT_X(MFCreateHttpSchemePlugin),
    TT_X(MFCreateSecureHttpSchemePlugin),
    TT_X(MFCreateUrlmonSchemePlugin),
    TT_X(MFCreateNetSchemePlugin),
    TT_X(MFCreateDrmNetNDSchemePlugin),
    TT_X(MFCreateASFByteStreamPlugin),
    TT_X(MFCreateMP3ByteStreamPlugin),
    TT_X(MFCreateLPCMByteStreamPlugin),
    TT_X(MFCreateNSCByteStreamPlugin),
    TT_X(MFCreateSAMIByteStreamPlugin),
    TT_X(MFCreateRemoteDesktopPlugin),
    TT_X(MFCreateMediaProcessor),
    TT_X(MFCreateAppSourceProxy),
    TT_X(MFCreateByteCacheFile),
    TT_X(MFCreateCacheManager),
    TT_X(MFCreateFileBlockMap),
    TT_X(MFCreateSequencerSourceRemoteStream),
    TT_X(MFGetMultipleServiceProviders))

/* ================================================================== mfplat.dll Missing Export */

static WINAPI HRESULT tt_LFGetGlobalPool(const GUID *riid, void **ppv)
{
    if (!tt_mf_video::probe_out_ptr(ppv)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    tt_mf_video::SimpleMfObject *pool = new (std::nothrow) tt_mf_video::SimpleMfObject;
    if (!pool) return E_OUTOFMEMORY;
    HRESULT hr = pool->QueryInterface(g, ppv);
    pool->Release();
    return hr;
}

TT_EXPORTS("mfplat", mfplat_video_classes,
    TT_X(LFGetGlobalPool))

/* ================================================================== mfplay.dll Missing COM Exports */

static WINAPI HRESULT tt_mfplay_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    return tt_mf_video::dll_gco_allowlist(clsid, iid, out, {});
}

TT_EXPORTS("mfplay", mfplay_classes,
    { "DllCanUnloadNow", (void *)tt_mfvid_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_mfplay_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_mfvid_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_mfvid_DllUnregisterServer })

/* ================================================================== mfasfsrcsnk.dll */

static WINAPI HRESULT tt_mfasfsrcsnk_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    return tt_mf_video::dll_gco_allowlist(clsid, iid, out, {
        &tt_mf_video::CLSID_AsfByteStreamPlugin,
    });
}

TT_EXPORTS("mfasfsrcsnk", mfasfsrcsnk,
    { "DllGetClassObject", (void *)tt_mfasfsrcsnk_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_mfvid_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_mfvid_DllUnregisterServer })

/* ================================================================== mfh264enc.dll */

static WINAPI HRESULT tt_mfh264enc_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    return tt_mf_video::dll_gco_allowlist(clsid, iid, out, {
        &tt_mf_video::CLSID_CMSH264EncoderMFT,
    });
}

TT_EXPORTS("mfh264enc", mfh264enc,
    { "DllCanUnloadNow", (void *)tt_mfvid_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_mfh264enc_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_mfvid_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_mfvid_DllUnregisterServer })

/* ================================================================== mfmp4srcsnk.dll */

static WINAPI HRESULT tt_mfmp4srcsnk_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    return tt_mf_video::dll_gco_allowlist(clsid, iid, out, {
        &tt_mf_video::CLSID_MFMP3SinkClassFactory,
        &tt_mf_video::CLSID_MFMPEG4SinkClassFactory,
        &tt_mf_video::CLSID_MPEG4ByteStreamHandlerPlugin,
    });
}

TT_EXPORTS("mfmp4srcsnk", mfmp4srcsnk,
    { "DllGetClassObject", (void *)tt_mfmp4srcsnk_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_mfvid_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_mfvid_DllUnregisterServer })

/* ================================================================== mfreadwrite.dll COM Exports */

static WINAPI HRESULT tt_mfreadwrite_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    return tt_mf_video::dll_gco_allowlist(clsid, iid, out, {
        &tt_mf_video::CLSID_MFReadWriteClassFactory,
    });
}

TT_EXPORTS("mfreadwrite", mfreadwrite_classes,
    { "DllCanUnloadNow", (void *)tt_mfvid_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_mfreadwrite_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_mfvid_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_mfvid_DllUnregisterServer })

/* ================================================================== mfsrcsnk.dll COM Exports */

static WINAPI HRESULT tt_mfsrcsnk_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    return tt_mf_video::dll_gco_allowlist(clsid, iid, out, {
        &tt_mf_video::CLSID_AVIByteStreamPlugin,
        &tt_mf_video::CLSID_MFWAVESinkClassFactory,
        &tt_mf_video::CLSID_MP3ByteStreamPlugin,
        &tt_mf_video::CLSID_WAVByteStreamPlugin,
    });
}

TT_EXPORTS("mfsrcsnk", mfsrcsnk_classes,
    { "DllGetClassObject", (void *)tt_mfsrcsnk_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_mfvid_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_mfvid_DllUnregisterServer })

/* ================================================================== msmpeg2vdec.dll */

#if TT_64
#define MFV_THISCALL WINAPI
#else
#define MFV_THISCALL __attribute__((thiscall))
#endif

static WINAPI HRESULT tt_msmpeg2vdec_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    return tt_mf_video::dll_gco_allowlist(clsid, iid, out, {
        &tt_mf_video::CLSID_MSH264DecoderMFT_v,
    });
}

static WINAPI HRESULT tt_GetH264DecoderFunctionTable(void **ppTable)
{
    if (!tt_mf_video::probe_out_ptr(ppTable)) return E_POINTER;
    return E_NOTIMPL;
}

static MFV_THISCALL HRESULT tt_CVIDEOfilter_GetSurface(void *self, int32_t idx, BYTE *buf, int32_t size)
{
    (void)idx;
    if (!self || !tt_mem_readable(self, sizeof(void *))) return E_POINTER;
    if (!buf || size <= 0 || !tt_mem_writable(buf, (size_t)size)) return E_INVALIDARG;
    return E_NOTIMPL;
}

static MFV_THISCALL HRESULT tt_CVIDEOfilter_GetSurfaceSize(void *self, int32_t idx, int32_t *out_size)
{
    (void)idx;
    if (!self || !tt_mem_readable(self, sizeof(void *))) return E_POINTER;
    if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out_size), 0u)) return E_POINTER;
    return E_NOTIMPL;
}

static MFV_THISCALL HRESULT tt_CVIDEOfilter_LoadSurface(void *self, int32_t idx, BYTE *buf, uint32_t size)
{
    (void)idx;
    if (!self || !tt_mem_readable(self, sizeof(void *))) return E_POINTER;
    if (!buf || size == 0 || !tt_mem_readable(buf, (size_t)size)) return E_INVALIDARG;
    return E_NOTIMPL;
}

TT_EXPORTS("msmpeg2vdec", msmpeg2vdec,
    { "DllCanUnloadNow", (void *)tt_mfvid_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_msmpeg2vdec_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_mfvid_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_mfvid_DllUnregisterServer },
    TT_X(GetH264DecoderFunctionTable),
#if TT_64
    { "?GetSurface@CVIDEOfilter@@QEAAJHPEAEJ@Z", (void *)tt_CVIDEOfilter_GetSurface },
    { "?GetSurfaceSize@CVIDEOfilter@@QEAAJHPEAJ@Z", (void *)tt_CVIDEOfilter_GetSurfaceSize },
    { "?LoadSurface@CVIDEOfilter@@QEAAJHPEAEK@Z", (void *)tt_CVIDEOfilter_LoadSurface }
#else
    { "?GetSurface@CVIDEOfilter@@QAEJHPAEJ@Z", (void *)tt_CVIDEOfilter_GetSurface },
    { "?GetSurfaceSize@CVIDEOfilter@@QAEJHPAJ@Z", (void *)tt_CVIDEOfilter_GetSurfaceSize },
    { "?LoadSurface@CVIDEOfilter@@QAEJHPAEK@Z", (void *)tt_CVIDEOfilter_LoadSurface }
#endif
)

/* ================================================================== mp3dmod.dll */

static WINAPI HRESULT tt_mp3dmod_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    return tt_mf_video::dll_gco_allowlist(clsid, iid, out, {
        &tt_mf_video::CLSID_CMP3DecMediaObject_v,
    });
}

namespace tt_mf_video {

struct IClassFactory_mp3 : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *, const GUID &, void **) = 0;
    virtual HRESULT WINAPI LockServer(BOOL) = 0;
};
} // namespace tt_mf_video

static WINAPI HRESULT tt_mp3dmod_CreateInstance(tt::IUnknown *outer, const GUID *riid, void **out)
{
    if (!tt_mf_video::probe_out_ptr(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(riid, &g)) return E_INVALIDARG;
    if (!outer) return tt_com_create(tt_mf_video::CLSID_CMP3DecMediaObject_v, g, out);
    tt_mf_video::IClassFactory_mp3 *cf = nullptr;
    HRESULT hr = tt_dll_get_class_object(&tt_mf_video::CLSID_CMP3DecMediaObject_v, &IID_IClassFactory, (void **)&cf);
    if (hr < 0 || !cf) return hr < 0 ? hr : E_FAIL;
    hr = cf->CreateInstance(outer, g, out);
    cf->Release();
    return hr;
}

TT_EXPORTS("mp3dmod", mp3dmod,
    { "CreateInstance", (void *)tt_mp3dmod_CreateInstance },
    { "DllCanUnloadNow", (void *)tt_mfvid_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_mp3dmod_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_mfvid_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_mfvid_DllUnregisterServer })

static WINAPI HRESULT tt_msauddecmft_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    return tt_mf_video::dll_gco_allowlist(clsid, iid, out, {
        &tt_mf_video::CLSID_MSAACDecMFT_v,
    });
}

static WINAPI HRESULT tt_mfaux_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    return tt_mf_video::dll_gco_allowlist(clsid, iid, out, {});
}

TT_EXPORTS("msauddecmft", msauddecmft,
    { "DllCanUnloadNow", (void *)tt_mfvid_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_msauddecmft_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_mfvid_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_mfvid_DllUnregisterServer })

TT_EXPORTS("mfksproxy", mfksproxy,
    { "DllCanUnloadNow", (void *)tt_mfvid_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_mfaux_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_mfvid_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_mfvid_DllUnregisterServer })

TT_EXPORTS("mfsensorgroup", mfsensorgroup,
    { "DllCanUnloadNow", (void *)tt_mfvid_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_mfaux_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_mfvid_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_mfvid_DllUnregisterServer })

/* ================================================================== wmasf.dll (35 exports) */

/* ASF error codes (asferr.h / nserror.h) */
constexpr HRESULT ASF_E_NOTFOUND_v       = (HRESULT)0xC00D07F0;
constexpr HRESULT ASF_E_INVALIDHEADER_v  = (HRESULT)0xC00D07E2;
constexpr HRESULT ASF_E_BUFFEROVERRUN_v  = (HRESULT)0xC00D07D0;

/* Helper: parse ASF object header (16-byte GUID + 8-byte little-endian QWORD size >= 24) */
static bool asf_read_obj_hdr(const BYTE *buf, size_t len, GUID *guid_out, uint64_t *size_out)
{
    if (!buf || len < 24) return false;
    BYTE raw[24];
    if (!tt_peek_copy(raw, buf, 24)) return false;
    memcpy(guid_out, raw, 16);
    uint64_t sz = 0;
    memcpy(&sz, raw + 16, 8);
    if (sz < 24 || sz > len) return false;
    *size_out = sz;
    return true;
}

/* Search top-level ASF objects for a target GUID */
static HRESULT asf_find_root_impl(const BYTE *buf, DWORD len, const GUID *target,
                                  const BYTE **obj_out, DWORD *size_out)
{
    if (!buf || !target || !obj_out) return E_INVALIDARG;
    BYTE **obj_out_mut = const_cast<BYTE **>(obj_out);
    if ((size_out && !tt_mem_writable(size_out, sizeof(*size_out))) || !tt::com_clear(obj_out_mut)) return E_POINTER;
    if (size_out && !tt::com_poke_u32_ms(size_out, 0u)) return E_POINTER;
    GUID tgt{};
    if (!tt_probe_read_guid(target, &tgt)) return E_INVALIDARG;
    if (len < 24 || !tt_mem_readable(buf, len)) return ASF_E_INVALIDHEADER_v;

    size_t pos = 0;
    while ((size_t)len - pos >= 24) {
        GUID g{};
        uint64_t sz = 0;
        if (!asf_read_obj_hdr(buf + pos, (size_t)len - pos, &g, &sz)) break;
        if (g == tgt) {
            DWORD out_sz = (sz > UINT32_MAX) ? UINT32_MAX : (DWORD)sz;
            if ((size_out && !tt::com_poke_u32_ms(size_out, out_sz)) ||
                !tt::com_poke_ptr_ms(reinterpret_cast<void **>(obj_out_mut), const_cast<BYTE *>(buf + pos))) {
                if (size_out) (void)tt::com_poke_u32_ms(size_out, 0u);
                (void)tt::com_clear(obj_out_mut);
                return E_POINTER;
            }
            return S_OK;
        }
        if (sz > (size_t)len - pos) break;
        pos += (size_t)sz;
    }
    return ASF_E_NOTFOUND_v;
}

/* Search sub-objects inside an ASF Header Object (starts at offset 30: 16 GUID + 8 size + 4 count + 2 reserved) */
static HRESULT asf_find_header_subobj(const BYTE *hdr, DWORD hdr_len, const GUID *target,
                                      const BYTE **obj_out, DWORD *size_out)
{
    if (!hdr || !target || !obj_out) return E_INVALIDARG;
    BYTE **obj_out_mut = const_cast<BYTE **>(obj_out);
    if ((size_out && !tt_mem_writable(size_out, sizeof(*size_out))) || !tt::com_clear(obj_out_mut)) return E_POINTER;
    if (size_out && !tt::com_poke_u32_ms(size_out, 0u)) return E_POINTER;
    GUID tgt{};
    if (!tt_probe_read_guid(target, &tgt)) return E_INVALIDARG;
    if (hdr_len < 30 || !tt_mem_readable(hdr, hdr_len)) return ASF_E_INVALIDHEADER_v;

    GUID root_g{};
    uint64_t root_sz = 0;
    if (!asf_read_obj_hdr(hdr, hdr_len, &root_g, &root_sz) || !(root_g == tt_mf_video::ASF_Header_Object_GUID))
        return ASF_E_INVALIDHEADER_v;
    if (root_sz < 30) return ASF_E_INVALIDHEADER_v;

    uint32_t obj_count = 0;
    if (!tt_peek_copy(&obj_count, hdr + 24, 4)) return ASF_E_INVALIDHEADER_v;
    size_t pos = 30;
    size_t end = (root_sz < (uint64_t)hdr_len) ? (size_t)root_sz : (size_t)hdr_len;
    for (uint32_t i = 0; i < obj_count && end - pos >= 24; i++) {
        GUID g{};
        uint64_t sz = 0;
        if (!asf_read_obj_hdr(hdr + pos, end - pos, &g, &sz)) break;
        if (g == tgt) {
            DWORD out_sz = (sz > UINT32_MAX) ? UINT32_MAX : (DWORD)sz;
            if ((size_out && !tt::com_poke_u32_ms(size_out, out_sz)) ||
                !tt::com_poke_ptr_ms(reinterpret_cast<void **>(obj_out_mut), const_cast<BYTE *>(hdr + pos))) {
                if (size_out) (void)tt::com_poke_u32_ms(size_out, 0u);
                (void)tt::com_clear(obj_out_mut);
                return E_POINTER;
            }
            return S_OK;
        }
        if (sz > end - pos) break;
        pos += (size_t)sz;
    }
    return ASF_E_NOTFOUND_v;
}

static WINAPI HRESULT tt_ASFCreateLibrary(void **ppLib)
{
    if (!tt::com_clear(ppLib)) return E_POINTER;
    auto *obj = new (std::nothrow) tt_mf_video::SimpleMfObject;
    return tt::com_publish_owned(ppLib, static_cast<void *>(obj), obj);
}

static WINAPI HRESULT tt_ASFGetRootObject(const BYTE *buf, DWORD len, const GUID *target,
                                          const BYTE **obj_out, DWORD *size_out)
{
    return asf_find_root_impl(buf, len, target, obj_out, size_out);
}

static WINAPI HRESULT tt_ASFFindRootObject(const BYTE *buf, DWORD len, const GUID *target,
                                           const BYTE **obj_out, DWORD *size_out)
{
    return asf_find_root_impl(buf, len, target, obj_out, size_out);
}

static WINAPI HRESULT tt_ASFGetHeaderObject(const BYTE *hdr, DWORD hdr_len, const GUID *target,
                                            const BYTE **obj_out, DWORD *size_out)
{
    return asf_find_header_subobj(hdr, hdr_len, target, obj_out, size_out);
}

static WINAPI HRESULT tt_ASFFindHeaderObject(const BYTE *hdr, DWORD hdr_len, const GUID *target,
                                             const BYTE **obj_out, DWORD *size_out)
{
    return asf_find_header_subobj(hdr, hdr_len, target, obj_out, size_out);
}

static WINAPI HRESULT tt_ASFGetStreamPropertiesObject(const BYTE *hdr, DWORD hdr_len, WORD stream_num,
                                                      const BYTE **obj_out, DWORD *size_out)
{
    if (!hdr || !obj_out) return E_INVALIDARG;
    BYTE **obj_out_mut = const_cast<BYTE **>(obj_out);
    if ((size_out && !tt_mem_writable(size_out, sizeof(*size_out))) || !tt::com_clear(obj_out_mut)) return E_POINTER;
    if (size_out && !tt::com_poke_u32_ms(size_out, 0u)) return E_POINTER;
    if (hdr_len < 30 || !tt_mem_readable(hdr, hdr_len)) return ASF_E_INVALIDHEADER_v;
    GUID root_g{};
    uint64_t root_sz = 0;
    if (!asf_read_obj_hdr(hdr, hdr_len, &root_g, &root_sz) || !(root_g == tt_mf_video::ASF_Header_Object_GUID))
        return ASF_E_INVALIDHEADER_v;
    if (root_sz < 30) return ASF_E_INVALIDHEADER_v;
    uint32_t obj_count = 0;
    if (!tt_peek_copy(&obj_count, hdr + 24, 4)) return ASF_E_INVALIDHEADER_v;
    size_t pos = 30;
    size_t end = (root_sz < (uint64_t)hdr_len) ? (size_t)root_sz : (size_t)hdr_len;
    for (uint32_t i = 0; i < obj_count && end - pos >= 24; i++) {
        GUID g{};
        uint64_t sz = 0;
        if (!asf_read_obj_hdr(hdr + pos, end - pos, &g, &sz)) break;
        /* Stream Properties Object: flags WORD at offset 72 (low 7 bits = stream number) */
        if (g == tt_mf_video::ASF_Stream_Properties_Object_GUID && sz >= 78) {
            uint16_t flags = 0;
            if (!tt_peek_copy(&flags, hdr + pos + 72, 2)) break;
            if ((flags & 0x7Fu) == (stream_num & 0x7Fu)) {
                DWORD out_sz = (sz > UINT32_MAX) ? UINT32_MAX : (DWORD)sz;
                if ((size_out && !tt::com_poke_u32_ms(size_out, out_sz)) ||
                    !tt::com_poke_ptr_ms(reinterpret_cast<void **>(obj_out_mut), const_cast<BYTE *>(hdr + pos))) {
                    if (size_out) (void)tt::com_poke_u32_ms(size_out, 0u);
                    (void)tt::com_clear(obj_out_mut);
                    return E_POINTER;
                }
                return S_OK;
            }
        }
        if (sz > end - pos) break;
        pos += (size_t)sz;
    }
    return ASF_E_NOTFOUND_v;
}

static WINAPI HRESULT tt_ASFFindStreamPropertiesObject(const BYTE *hdr, DWORD hdr_len, WORD stream_num,
                                                       const BYTE **obj_out, DWORD *size_out)
{
    return tt_ASFGetStreamPropertiesObject(hdr, hdr_len, stream_num, obj_out, size_out);
}

static WINAPI HRESULT tt_CreateAsfCellPoolAllocator(DWORD cell_size, DWORD pool_count, void **ppAlloc)
{
    (void)cell_size; (void)pool_count;
    if (!tt::com_clear(ppAlloc)) return E_POINTER;
    auto *obj = new (std::nothrow) tt_mf_video::SimpleMfObject;
    return tt::com_publish_owned(ppAlloc, static_cast<void *>(obj), obj);
}

static WINAPI HRESULT tt_ASFCreateIndexMaker(void **ppMaker)
{
    if (!tt::com_clear(ppMaker)) return E_POINTER;
    auto *obj = new (std::nothrow) tt_mf_video::SimpleMfObject;
    return tt::com_publish_owned(ppMaker, static_cast<void *>(obj), obj);
}

static WINAPI HRESULT tt_ASFCreateIndexMakerFileSink(void **ppSink)
{
    if (!tt::com_clear(ppSink)) return E_POINTER;
    auto *obj = new (std::nothrow) tt_mf_video::SimpleMfObject;
    return tt::com_publish_owned(ppSink, static_cast<void *>(obj), obj);
}

static WINAPI HRESULT tt_ASFCreateMediaObjectIndexMaker(void **ppMaker)
{
    if (!tt::com_clear(ppMaker)) return E_POINTER;
    auto *obj = new (std::nothrow) tt_mf_video::SimpleMfObject;
    return tt::com_publish_owned(ppMaker, static_cast<void *>(obj), obj);
}

static WINAPI HRESULT tt_ASFCreateBitrateTracker(void **ppTracker)
{
    if (!tt::com_clear(ppTracker)) return E_POINTER;
    auto *obj = new (std::nothrow) tt_mf_video::SimpleMfObject;
    return tt::com_publish_owned(ppTracker, static_cast<void *>(obj), obj);
}

static WINAPI HRESULT tt_ASFCreateIOMonitor(void **ppMonitor)
{
    if (!tt::com_clear(ppMonitor)) return E_POINTER;
    auto *obj = new (std::nothrow) tt_mf_video::SimpleMfObject;
    return tt::com_publish_owned(ppMonitor, static_cast<void *>(obj), obj);
}

static WINAPI HRESULT tt_ASFCreateStreamSelector(void *pProfile, void **ppSelector)
{
    if (!tt::com_clear(ppSelector)) return E_POINTER;
    if (pProfile) {
        if (!tt_mf_video::probe_obj(pProfile, 3)) return E_INVALIDARG;
        tt::IUnknown *asf_prof = nullptr;
        HRESULT qhr = tt_mf_video::with_sg(tt_mf_video::IID_IMFASFProfile_v, [&](const GUID &g) { tt::AppCall app; return ((tt::IUnknown *)pProfile)->QueryInterface(g, (void **)&asf_prof); });
        if (qhr >= 0 && asf_prof) {
            tt::CallRefs refs;
            refs.hold(asf_prof, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); });
            typedef HRESULT (WINAPI *fn_t)(tt::IUnknown *, void **);
            fn_t fn = (fn_t)TT_CACHED_BUILTIN("mf", "MFCreateASFStreamSelector");
            void *sel = nullptr;
            HRESULT hr = fn ? fn(asf_prof, &sel) : E_NOTIMPL;
            if (hr >= 0 && sel) refs.hold(sel, [](void *q) { tt::com_release_safe(static_cast<tt::IUnknown *>(q)); });
            refs.undo(asf_prof);
            if (hr >= 0 && sel) {
                if (!tt::com_poke_ptr_ms(ppSelector, sel)) return E_POINTER;
                refs.give(sel);
                return hr;
            }
        }
    }
    auto *obj = new (std::nothrow) tt_mf_video::SimpleMfObject;
    return tt::com_publish_owned(ppSelector, static_cast<void *>(obj), obj);
}

/* ASF Codec ID <-> WMMEDIASUBTYPE GUID conversion (standard FOURCC / WAVEFORMATEX tag base GUID) */
static WINAPI HRESULT tt_ASFGUIDFromCodecID(DWORD codec_id, GUID *guid_out)
{
    if (!guid_out || !tt_mem_writable(guid_out, sizeof(GUID))) return E_POINTER;
    GUID g = tt_mf_video::WMMEDIASUBTYPE_Base_v;
    g.d1 = codec_id;
    return tt_poke_copy(guid_out, &g, sizeof(g)) ? S_OK : E_POINTER;
}

static WINAPI HRESULT tt_ASFGUIDToCodecID(const GUID *guid, DWORD *codec_id_out)
{
    if (!tt::com_poke_u32_ms(codec_id_out, 0u)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(guid, &g)) return E_INVALIDARG;
    GUID base = tt_mf_video::WMMEDIASUBTYPE_Base_v;
    if (g.d2 != base.d2 || g.d3 != base.d3 || memcmp(g.d4, base.d4, 8) != 0)
        return E_INVALIDARG;
    return tt::com_poke_u32_ms(codec_id_out, g.d1) ? S_OK : E_POINTER;
}

/* ASF File Header Read/Write helpers */
static WINAPI HRESULT tt_ASFReadHeaderFromFileHandle(HANDLE hFile, BYTE **ppHeader, DWORD *pcbHeader)
{
    if (!ppHeader || !pcbHeader) return E_POINTER;
    if (!tt_mem_writable(ppHeader, sizeof(*ppHeader)) || !tt_mem_writable(pcbHeader, sizeof(*pcbHeader)))
        return E_POINTER;
    if (!tt::com_clear(ppHeader) || !tt::com_poke_u32_ms(pcbHeader, 0u))
        return E_POINTER;
    if (!hFile || hFile == INVALID_HANDLE_VALUE) return E_INVALIDARG;

    typedef BOOL (WINAPI *read_fn_t)(HANDLE, void *, DWORD, DWORD *, void *);
    typedef DWORD (WINAPI *seek_fn_t)(HANDLE, LONG, LONG *, DWORD);
    read_fn_t rf = (read_fn_t)TT_CACHED_BUILTIN("kernel32", "ReadFile");
    seek_fn_t sf = (seek_fn_t)TT_CACHED_BUILTIN("kernel32", "SetFilePointer");
    if (!rf || !sf) return E_FAIL;
    if (sf(hFile, 0, nullptr, 0 /* FILE_BEGIN */) == 0xFFFFFFFFu /* INVALID_SET_FILE_POINTER */)
        return ASF_E_INVALIDHEADER_v;

    BYTE prefix[30] = {};
    DWORD got_total = 0;
    while (got_total < 30) {
        DWORD got = 0;
        if (!rf(hFile, prefix + got_total, 30 - got_total, &got, nullptr) || got == 0)
            return ASF_E_INVALIDHEADER_v;
        got_total += got;
    }
    GUID g{};
    uint64_t sz = 0;
    memcpy(&g, prefix, 16);
    memcpy(&sz, prefix + 16, 8);
    if (!(g == tt_mf_video::ASF_Header_Object_GUID) || sz < 30 || sz > UINT32_MAX || sz > SIZE_MAX)
        return ASF_E_INVALIDHEADER_v;
    typedef BOOL (WINAPI *gfse_t)(HANDLE, int64_t *);
    if (auto gfse = (gfse_t)TT_CACHED_BUILTIN("kernel32", "GetFileSizeEx")) {
        int64_t fsz = 0;
        if (gfse(hFile, &fsz) && fsz >= 0 && sz > (uint64_t)fsz)
            return ASF_E_INVALIDHEADER_v;
    }
    if (!tt::can_alloc_hw((size_t)sz)) return E_OUTOFMEMORY;

    BYTE *buf = (BYTE *)tt_CoTaskMemAlloc((size_t)sz);
    if (!buf) return E_OUTOFMEMORY;
    memcpy(buf, prefix, 30);
    DWORD rem = (DWORD)(sz - 30);
    DWORD read_done = 0;
    while (read_done < rem) {
        DWORD got2 = 0;
        if (!rf(hFile, buf + 30 + read_done, rem - read_done, &got2, nullptr) || got2 == 0) {
            tt_CoTaskMemFree(buf);
            return ASF_E_INVALIDHEADER_v;
        }
        read_done += got2;
    }
    DWORD out_sz = (DWORD)sz;
    if (!tt_mem_writable(pcbHeader, sizeof(*pcbHeader)) || !tt_mem_writable(ppHeader, sizeof(*ppHeader))) {
        tt_CoTaskMemFree(buf);
        return E_POINTER;
    }
    if (!tt::com_poke_u32_ms(pcbHeader, out_sz)) {
        tt_CoTaskMemFree(buf);
        return E_POINTER;
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppHeader), buf)) {
        (void)tt::com_poke_u32_ms(pcbHeader, 0u);
        tt_CoTaskMemFree(buf);
        return E_POINTER;
    }
    return S_OK;
}

static WINAPI HRESULT tt_ASFReadHeaderFromFile(const WCHAR *filename, BYTE **ppHeader, DWORD *pcbHeader)
{
    if (!ppHeader || !pcbHeader) return E_POINTER;
    if (!tt_mem_writable(ppHeader, sizeof(*ppHeader)) || !tt_mem_writable(pcbHeader, sizeof(*pcbHeader)))
        return E_POINTER;
    if (!tt::com_clear(ppHeader) || !tt::com_poke_u32_ms(pcbHeader, 0u))
        return E_POINTER;
    if (!filename) return E_INVALIDARG;
    std::u16string fn_s;
    bool oom = false;
    if (!tt_peek_guest_wstr(filename, fn_s, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    if (fn_s.empty()) return E_INVALIDARG;

    typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    cf_t cf = (cf_t)TT_CACHED_BUILTIN("kernel32", "CreateFileW");
    ch_t ch = (ch_t)TT_CACHED_BUILTIN("kernel32", "CloseHandle");
    if (!cf || !ch) return E_FAIL;

    HANDLE h = cf(reinterpret_cast<const WCHAR *>(fn_s.c_str()), 0x80000000u /* GENERIC_READ */, 1u /* FILE_SHARE_READ */,
                  nullptr, 3u /* OPEN_EXISTING */, 0x80u /* FILE_ATTRIBUTE_NORMAL */, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        typedef DWORD (WINAPI *gle_t)(void);
        gle_t gle = (gle_t)TT_CACHED_BUILTIN("kernel32", "GetLastError");
        DWORD err = gle ? gle() : 2u /* ERROR_FILE_NOT_FOUND */;
        return err ? (HRESULT)(0x80070000u | (err & 0xFFFFu)) : E_FAIL;
    }
    HRESULT hr = tt_ASFReadHeaderFromFileHandle(h, ppHeader, pcbHeader);
    ch(h);
    return hr;
}

static WINAPI HRESULT tt_ASFWriteHeaderToFile(const WCHAR *filename, const BYTE *pHeader, DWORD cbHeader)
{
    if (!filename || !pHeader) return E_INVALIDARG;
    std::u16string fn_s;
    bool oom = false;
    if (!tt_peek_guest_wstr(filename, fn_s, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    if (fn_s.empty()) return E_INVALIDARG;
    if (cbHeader < 30 || !tt_mem_readable(pHeader, cbHeader)) return ASF_E_INVALIDHEADER_v;

    return tt_save_file(reinterpret_cast<const WCHAR *>(fn_s.c_str()), pHeader, cbHeader, 0, true) ? E_FAIL : S_OK;
}

/* ASF Presentation / Send Timestamp Conversion Math (100ns QWORD <-> ms DWORD) */
static WINAPI uint64_t tt_ASFGetTimeBase(void) { return 10000000ULL; /* 100-ns units per second */ }

static WINAPI DWORD tt_ASFTimeToPresTime(uint64_t qns) { return (DWORD)(qns / 10000ULL); }
static WINAPI uint64_t tt_ASFPresTimeToTime(DWORD ms) { return (uint64_t)ms * 10000ULL; }
static WINAPI DWORD tt_ASFTimeToSendTime(uint64_t qns) { return (DWORD)(qns / 10000ULL); }
static WINAPI uint64_t tt_ASFSendTimeToTime(DWORD ms) { return (uint64_t)ms * 10000ULL; }
static WINAPI DWORD tt_ASFPresTimeToSendTime(DWORD pres_ms, uint64_t preroll_ms)
{
    return (pres_ms >= preroll_ms) ? (DWORD)(pres_ms - preroll_ms) : 0u;
}
static WINAPI DWORD tt_ASFSendTimeToPresTime(DWORD send_ms, uint64_t preroll_ms)
{
    if (preroll_ms >= UINT32_MAX || (uint64_t)send_ms > UINT32_MAX - preroll_ms)
        return UINT32_MAX;
    return (DWORD)((uint64_t)send_ms + preroll_ms);
}
static WINAPI DWORD tt_ASFAddPresDelta(DWORD pres_ms, int32_t delta_ms)
{
    int64_t v = (int64_t)pres_ms + (int64_t)delta_ms;
    if (v < 0) return 0;
    if (v > (int64_t)UINT32_MAX) return UINT32_MAX;
    return (DWORD)v;
}
static WINAPI DWORD tt_ASFAddSendDelta(DWORD send_ms, int32_t delta_ms)
{
    return tt_ASFAddPresDelta(send_ms, delta_ms);
}
static WINAPI int32_t tt_ASFCalculatePresDelta(DWORD pres_a, DWORD pres_b)
{
    int64_t d = (int64_t)pres_a - (int64_t)pres_b;
    if (d < INT32_MIN) return INT32_MIN;
    if (d > INT32_MAX) return INT32_MAX;
    return (int32_t)d;
}
static WINAPI DWORD tt_ASFPresDeltaToFull(DWORD base_ms, uint8_t delta_ms)
{
    uint64_t sum = (uint64_t)base_ms + (uint64_t)delta_ms;
    return (sum > UINT32_MAX) ? UINT32_MAX : (DWORD)sum;
}
static WINAPI uint8_t tt_ASFPresFullToDelta(DWORD full_ms, DWORD base_ms)
{
    if (full_ms <= base_ms) return 0;
    uint32_t d = full_ms - base_ms;
    return (d > 255u) ? 255u : (uint8_t)d;
}
static WINAPI uint64_t tt_ASFPresDeltaTimeToTime(uint8_t delta_ms) { return (uint64_t)delta_ms * 10000ULL; }
static WINAPI uint8_t tt_ASFTimeToPresDeltaTime(uint64_t qns)
{
    uint64_t ms = qns / 10000ULL;
    return (ms > 255ULL) ? 255u : (uint8_t)ms;
}

static WINAPI HRESULT tt_ASFGetDataUnitInfo(void *pUnit, void *pInfo, DWORD cbInfo)
{
    if (!pUnit || !tt_mem_readable(pUnit, sizeof(void *))) return E_INVALIDARG;
    if (!pInfo || cbInfo == 0 || !tt_mem_writable(pInfo, cbInfo) || !tt_poke_zero(pInfo, cbInfo)) return E_POINTER;
    return S_OK;
}

static WINAPI HRESULT tt_ASFSetDataUnitInfo(void *pUnit, const void *pInfo, DWORD cbInfo)
{
    if (!pUnit || !tt_mem_readable(pUnit, sizeof(void *))) return E_INVALIDARG;
    if (!pInfo || cbInfo == 0 || !tt_mem_readable(pInfo, cbInfo)) return E_INVALIDARG;
    return S_OK;
}

TT_EXPORTS("wmasf", wmasf,
    TT_X(ASFCreateLibrary),
    TT_X(ASFGetHeaderObject),
    TT_X(ASFGetRootObject),
    TT_X(ASFGetStreamPropertiesObject),
    TT_X(ASFFindHeaderObject),
    TT_X(ASFFindRootObject),
    TT_X(ASFFindStreamPropertiesObject),
    TT_X(CreateAsfCellPoolAllocator),
    TT_X(ASFCreateIndexMaker),
    TT_X(ASFCreateIndexMakerFileSink),
    TT_X(ASFAddPresDelta),
    TT_X(ASFAddSendDelta),
    TT_X(ASFGUIDFromCodecID),
    TT_X(ASFGUIDToCodecID),
    TT_X(ASFReadHeaderFromFile),
    TT_X(ASFCalculatePresDelta),
    TT_X(ASFCreateBitrateTracker),
    TT_X(ASFWriteHeaderToFile),
    TT_X(ASFCreateIOMonitor),
    TT_X(ASFGetDataUnitInfo),
    TT_X(ASFCreateMediaObjectIndexMaker),
    TT_X(ASFCreateStreamSelector),
    TT_X(ASFGetTimeBase),
    TT_X(ASFPresDeltaTimeToTime),
    TT_X(ASFPresDeltaToFull),
    TT_X(ASFPresFullToDelta),
    TT_X(ASFPresTimeToSendTime),
    TT_X(ASFPresTimeToTime),
    TT_X(ASFReadHeaderFromFileHandle),
    TT_X(ASFSendTimeToPresTime),
    TT_X(ASFSendTimeToTime),
    TT_X(ASFSetDataUnitInfo),
    TT_X(ASFTimeToPresDeltaTime),
    TT_X(ASFTimeToPresTime),
    TT_X(ASFTimeToSendTime))
