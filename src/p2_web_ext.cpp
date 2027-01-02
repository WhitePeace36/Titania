/*
 * p2_web_ext: Remaining 20 REAL-Wine P2-2 web/launcher exports across 6 builtin DLLs:
 *   - iertutil.dll (5): CreateUri, CreateUriWithFragment, CreateIUriBuilder,
 *                       PrivateCoInternetCombineIUri, PrivateCoInternetParseIUri
 *   - ieframe.dll  (4): IEGetWriteableHKCU, IERefreshElevationPolicy, OpenURL, SetQueryNetSessionCount
 *   - mshtml.dll   (5): NP_GetEntryPoints, PrintHTML, RNIGetCompatibleVersion,
 *                       RunHTMLApplication, ShowHTMLDialog
 *   - npmshtml.dll (3): NP_GetEntryPoints, NP_Initialize, NP_Shutdown
 *   - bcp47langs.dll(2): GetFontFallbackLanguageList, GetUserLanguages
 *   - scrrun.dll   (1): DoOpenPipeStream (real ITextStream COM object over Win32 pipe HANDLE)
 */
#include "titania.h"
#include "util/try_alloc.h"
#include "com.h"
#include "oleauto.h"
#include "com_moniker.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/fnv1a.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/host_io.h"
#include "util/io_threads.h"
#include "util/peek_len.h"
#include "util/call_refs.h"
#include "util/ascii.h"
#include "util/box_vec.h"
#include "util/file_url.h"
#include "util/oleaut_decl.h"
#include "util/str_conv.h"
#include "util/sysv_lock.h"
#include "util/unwind_undo.h"
#include <cstdlib>
#include <cstring>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <algorithm>
#include <unordered_map>
#include <unordered_set>
#include <climits>
#include <vector>

/* ================================================================== COM interfaces & ABI structs
 * (Outside anonymous namespace per CLAUDE.md.) */

struct NPP_t_ {
    void *pdata;
    void *ndata;
};

struct NPStream_ {
    void *pdata;
    void *ndata;
    const char *url;
    uint32_t end;
    uint32_t lastmodified;
    void *notifyData;
    const char *headers;
};

struct NPSavedData_ {
    int32_t len;
    void *buf;
};

struct NPPluginFuncs_ {
    uint16_t size;
    uint16_t version;
    int16_t (CDECL *newp)(char *, NPP_t_ *, uint16_t, int16_t, char **, char **, NPSavedData_ *);
    int16_t (CDECL *destroy)(NPP_t_ *, NPSavedData_ **);
    int16_t (CDECL *setwindow)(NPP_t_ *, void *);
    int16_t (CDECL *newstream)(NPP_t_ *, char *, NPStream_ *, uint8_t, uint16_t *);
    int16_t (CDECL *destroystream)(NPP_t_ *, NPStream_ *, int16_t);
    void    (CDECL *asfile)(NPP_t_ *, NPStream_ *, const char *);
    int32_t (CDECL *writeready)(NPP_t_ *, NPStream_ *);
    int32_t (CDECL *write)(NPP_t_ *, NPStream_ *, int32_t, int32_t, void *);
    void    (CDECL *print)(NPP_t_ *, void *);
    int16_t (CDECL *event)(NPP_t_ *, void *);
    void    (CDECL *urlnotify)(NPP_t_ *, const char *, int16_t, void *);
    void    *javaClass;
    int16_t (CDECL *getvalue)(NPP_t_ *, int, void *);
    int16_t (CDECL *setvalue)(NPP_t_ *, int, void *);
    uint8_t (CDECL *gotfocus)(NPP_t_ *, int);
    void    (CDECL *lostfocus)(NPP_t_ *);
};
static_assert(offsetof(NPPluginFuncs_, newp) == (TT_64 ? 8 : 4));
static_assert(sizeof(NPPluginFuncs_) == (TT_64 ? 136 : 68));

struct IDispatch_sr : tt::IUnknown {
    virtual HRESULT WINAPI GetTypeInfoCount(UINT *pctinfo) = 0;
    virtual HRESULT WINAPI GetTypeInfo(UINT iTInfo, DWORD lcid, void **ppTInfo) = 0;
    virtual HRESULT WINAPI GetIDsOfNames(const GUID &riid, WCHAR **rgszNames, UINT cNames, DWORD lcid, LONG *rgDispId) = 0;
    virtual HRESULT WINAPI Invoke(LONG dispIdMember, const GUID &riid, DWORD lcid, WORD wFlags,
                                  void *pDispParams, void *pVarResult, void *pExcepInfo, UINT *puArgErr) = 0;
};

struct ITextStream_sr : IDispatch_sr {
    virtual HRESULT WINAPI get_Line(LONG *Line) = 0;
    virtual HRESULT WINAPI get_Column(LONG *Column) = 0;
    virtual HRESULT WINAPI get_AtEndOfStream(int16_t *EOS) = 0;
    virtual HRESULT WINAPI get_AtEndOfLine(int16_t *EOL) = 0;
    virtual HRESULT WINAPI Read(LONG Characters, BSTR *Text) = 0;
    virtual HRESULT WINAPI ReadLine(BSTR *Text) = 0;
    virtual HRESULT WINAPI ReadAll(BSTR *Text) = 0;
    virtual HRESULT WINAPI Write(BSTR Text) = 0;
    virtual HRESULT WINAPI WriteLine(BSTR Text) = 0;
    virtual HRESULT WINAPI WriteBlankLines(LONG Lines) = 0;
    virtual HRESULT WINAPI Skip(LONG Characters) = 0;
    virtual HRESULT WINAPI SkipLine() = 0;
    virtual HRESULT WINAPI Close() = 0;
};

namespace {

TT_GUID(IID_IDispatch_sr,   0x00020400, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ITextStream_sr, 0x53BAD8C1, 0xE718, 0x11CF, 0x89, 0x3D, 0x00, 0xA0, 0xC9, 0x05, 0x42, 0x28);

constexpr HRESULT E_INVALIDARG_          = (HRESULT)0x80070057;
constexpr HRESULT E_OUTOFMEMORY_         = (HRESULT)0x8007000E;
constexpr HRESULT E_FAIL_                = (HRESULT)0x80004005;
constexpr HRESULT E_NOT_SUFFICIENT_BUF_  = (HRESULT)0x8007007A;
constexpr HRESULT CLASS_E_CLASSNOTAVAIL_ = (HRESULT)0x80040111;
constexpr HRESULT CTL_E_BADFILEMODE_     = (HRESULT)0x800A0036;
constexpr HRESULT CTL_E_ENDOFFILE_       = (HRESULT)0x800A003E;
inline bool SUCCEEDED(HRESULT hr) { return hr >= 0; }
inline bool FAILED(HRESULT hr) { return hr < 0; }

constexpr int16_t NPERR_NO_ERROR_             = 0;
constexpr int16_t NPERR_GENERIC_ERROR_        = 1;
constexpr int16_t NPERR_INVALID_INSTANCE_     = 2;
constexpr int16_t NPERR_INVALID_FUNCTABLE_    = 3;
constexpr int16_t NPERR_INVALID_PARAM_        = 9;

#define API_WEB(dll, name, ...) \
    ({ static void *tt_cached_slot_; (__VA_ARGS__)tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); })

bool read_guest_wstr_web(const WCHAR *p, std::u16string &out)
{
    return tt_peek_guest_wstr(p, out);
}

bool read_guest_astr_web(const char *p, std::string &out)
{
    return tt_peek_guest_astr(p, out);
}

bool acp_to_u16_web(const std::string &a, std::u16string &out)
{
    out.clear();
    if (a.empty()) return true;
    if (a.size() > (size_t)INT_MAX) return false;
    auto mb2wc = API_WEB("kernel32", "MultiByteToWideChar", int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int));
    if (!mb2wc) return false;
    int need = mb2wc(0, 0, a.c_str(), (int)a.size(), nullptr, 0);
    if (need <= 0) return false;
    if (!tt_probe_try_resize_str(out, (size_t)need)) return false;
    int got = mb2wc(0, 0, a.c_str(), (int)a.size(), (WCHAR *)out.data(), need);
    if (got <= 0) { out.clear(); return false; }
    if (got < need) out.resize((size_t)got);
    return true;
}

/* ================================================================== NPAPI callbacks for mshtml / npmshtml */

struct NpInstanceState {
    void *window = nullptr;
    std::string mime_type;
    tt::TryBuf stream_buf;
};
static pthread_mutex_t g_npp_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<NpInstanceState *, uint64_t> g_npp_states;
static uint64_t g_npp_state_gen = 0;

static int16_t CDECL npp_new(char *pluginType, NPP_t_ *instance, uint16_t mode, int16_t argc,
                             char **argn, char **argv, NPSavedData_ *saved)
{
    (void)mode; (void)argc; (void)argn; (void)argv; (void)saved;
    if (!instance || !tt_mem_writable(instance, sizeof(NPP_t_))) return NPERR_INVALID_INSTANCE_;
    auto *st = new (std::nothrow) NpInstanceState();
    if (!st) return NPERR_GENERIC_ERROR_;
    if (pluginType) read_guest_astr_web(pluginType, st->mime_type);
    uint64_t gen = 0;
    {
        tt::SysvScopedLock l(g_npp_lock);
        if (!tt::try_hash_insert_probe(g_npp_states)) {
            l.unlock();
            delete st;
            return NPERR_GENERIC_ERROR_;
        }
        gen = ++g_npp_state_gen;
        g_npp_states.emplace(st, gen);
    }
    void *pdata = st;
    if (!tt_poke_copy(&instance->pdata, &pdata, sizeof(pdata))) {
        bool owned = false;
        {
            tt::SysvScopedLock l(g_npp_lock);
            auto it = g_npp_states.find(st);
            if (it != g_npp_states.end() && it->second == gen) {
                g_npp_states.erase(it);
                owned = true;
            }
        }
        if (owned) delete st;
        return NPERR_INVALID_INSTANCE_;
    }
    return NPERR_NO_ERROR_;
}

static int16_t CDECL npp_destroy(NPP_t_ *instance, NPSavedData_ **save)
{
    if (save && tt_mem_writable(save, sizeof(NPSavedData_ *))) *save = nullptr;
    if (!instance || !tt_mem_writable(instance, sizeof(NPP_t_))) return NPERR_INVALID_INSTANCE_;
    auto *st = (NpInstanceState *)instance->pdata;
    instance->pdata = nullptr;
    bool owned = false;
    if (st) { tt::SysvScopedLock l(g_npp_lock); owned = (g_npp_states.erase(st) != 0); }
    if (owned) delete st;
    return NPERR_NO_ERROR_;
}

static int16_t CDECL npp_setwindow(NPP_t_ *instance, void *window)
{
    if (!instance || !tt_mem_readable(instance, sizeof(NPP_t_))) return NPERR_INVALID_INSTANCE_;
    auto *st = (NpInstanceState *)instance->pdata;
    if (st) {
        tt::ScopedLock l(g_npp_lock);
        if (g_npp_states.count(st)) st->window = window;
    }
    return NPERR_NO_ERROR_;
}

static int16_t CDECL npp_newstream(NPP_t_ *instance, char *type, NPStream_ *stream, uint8_t seekable, uint16_t *stype)
{
    (void)type; (void)stream; (void)seekable;
    if (!instance || !tt_mem_readable(instance, sizeof(NPP_t_))) return NPERR_INVALID_INSTANCE_;
    if (stype && tt_mem_writable(stype, sizeof(uint16_t))) {
        uint16_t normal = 1; /* NP_NORMAL */
        memcpy(stype, &normal, sizeof normal);
    }
    return NPERR_NO_ERROR_;
}

static int16_t CDECL npp_destroystream(NPP_t_ *instance, NPStream_ *stream, int16_t reason)
{
    (void)stream; (void)reason;
    if (!instance || !tt_mem_readable(instance, sizeof(NPP_t_))) return NPERR_INVALID_INSTANCE_;
    return NPERR_NO_ERROR_;
}

static void CDECL npp_asfile(NPP_t_ *instance, NPStream_ *stream, const char *fname)
{
    (void)instance; (void)stream; (void)fname;
}

static int32_t CDECL npp_writeready(NPP_t_ *instance, NPStream_ *stream)
{
    (void)stream;
    if (!instance || !tt_mem_readable(instance, sizeof(NPP_t_))) return 0;
    return 65536;
}

static int32_t CDECL npp_write(NPP_t_ *instance, NPStream_ *stream, int32_t offset, int32_t len, void *buffer)
{
    (void)stream; (void)offset;
    if (!instance || !tt_mem_readable(instance, sizeof(NPP_t_)) || len < 0) return -1;
    if (len == 0) return 0;
    if (!buffer || !tt_mem_readable(buffer, (size_t)len)) return -1;
    auto *st = (NpInstanceState *)instance->pdata;
    if (st) {
        tt::TryBuf tmp;
        char chunk[2048];
        size_t off = 0, total = (size_t)len;
        while (off < total) {
            size_t take = std::min(sizeof(chunk), total - off);
            if (!tt_peek_copy(chunk, (const char *)buffer + off, take)) return -1;
            if (!tmp.append(chunk, take)) return -1;
            off += take;
        }
        tt::SysvScopedLock l(g_npp_lock);
        if (g_npp_states.count(st)) {
            if (!st->stream_buf.append(tmp.data(), tmp.size())) return -1;
        }
    }
    return len;
}

static void CDECL npp_print(NPP_t_ *instance, void *platformPrint) { (void)instance; (void)platformPrint; }
static int16_t CDECL npp_event(NPP_t_ *instance, void *event) { (void)instance; (void)event; return 0; }
static void CDECL npp_urlnotify(NPP_t_ *instance, const char *url, int16_t reason, void *notifyData)
{
    (void)instance; (void)url; (void)reason; (void)notifyData;
}

static int16_t CDECL npp_getvalue(NPP_t_ *instance, int variable, void *value)
{
    (void)instance;
    if (!value) return NPERR_INVALID_PARAM_;
    switch (variable) {
    case 1: /* NPPVpluginNameString */
        if (!tt_mem_writable(value, sizeof(const char *))) return NPERR_INVALID_PARAM_;
        *(const char **)value = "MSHTML ActiveX Plugin";
        return NPERR_NO_ERROR_;
    case 2: /* NPPVpluginDescriptionString */
        if (!tt_mem_writable(value, sizeof(const char *))) return NPERR_INVALID_PARAM_;
        *(const char **)value = "Microsoft HTML Viewer NPAPI Plugin";
        return NPERR_NO_ERROR_;
    case 3: /* NPPVpluginWindowBool */
    case 4: /* NPPVpluginTransparentBool */
        if (!tt_mem_writable(value, sizeof(uint8_t))) return NPERR_INVALID_PARAM_;
        *(uint8_t *)value = (variable == 3) ? 1 : 0;
        return NPERR_NO_ERROR_;
    default:
        return NPERR_GENERIC_ERROR_;
    }
}

static int16_t CDECL npp_setvalue(NPP_t_ *instance, int variable, void *value)
{
    (void)instance; (void)variable; (void)value;
    return NPERR_NO_ERROR_;
}

static uint8_t CDECL npp_gotfocus(NPP_t_ *instance, int direction) { (void)instance; (void)direction; return 0; }
static void CDECL npp_lostfocus(NPP_t_ *instance) { (void)instance; }

static void *g_np_browser_funcs = nullptr;

/* ================================================================== scrrun PipeTextStream */

static LONG g_scrrun_locks = 0;

class PipeTextStreamObj final : public tt::Com<PipeTextStreamObj, ITextStream_sr> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t io_cond_ = PTHREAD_COND_INITIALIZER;
    tt_io_threads io_;
    HANDLE pipe_ = nullptr;
    LONG mode_ = 1; /* 1 = ForReading, 2 = ForWriting, 8 = ForAppending */
    LONG line_ = 1;
    LONG col_ = 1;
    bool eof_ = false;
    bool closed_ = false;
    std::string rbuf_;
    size_t rpos_ = 0;

    bool ensure_byte_locked()
    {
        if (rpos_ < rbuf_.size()) return true;
        if (eof_ || closed_ || !pipe_) return false;
        rbuf_.clear();
        rpos_ = 0;
        HANDLE h = pipe_;
        io_.enter();
        pthread_mutex_unlock(&lock_);
        char tmp[2048];
        DWORD got = 0;
        BOOL ok = tt_file_read_host(h, tmp, sizeof tmp, &got, nullptr);
        pthread_mutex_lock(&lock_);
        io_.leave(tt_current()->tid);
        if (closed_ && io_.idle()) pthread_cond_broadcast(&io_cond_);
        if (closed_) return false;
        if (!ok || got == 0) {
            eof_ = true;
            return false;
        }
        if (rpos_ >= rbuf_.size()) {
            rbuf_.clear();
            rpos_ = 0;
            if (!tt::try_str_reserve(rbuf_, got)) return false;
            rbuf_.assign(tmp, got);
        } else {
            size_t need = 0;
            if (__builtin_add_overflow(rbuf_.size(), (size_t)got, &need) ||
                !tt::try_str_reserve(rbuf_, need))
                return false;
            rbuf_.append(tmp, got);
        }
        return true;
    }

    int peek_byte_locked()
    {
        if (!ensure_byte_locked()) return -1;
        return (unsigned char)rbuf_[rpos_];
    }

    int next_byte_locked()
    {
        if (!ensure_byte_locked()) return -1;
        unsigned char c = (unsigned char)rbuf_[rpos_++];
        if (c == '\n') { line_++; col_ = 1; }
        else if (c != '\r') { col_++; }
        return c;
    }

    HRESULT write_bytes_locked(const char *data, size_t len)
    {
        if (closed_ || !pipe_) return E_FAIL_;
        if (mode_ == 1 /* ForReading */) return CTL_E_BADFILEMODE_;
        if (len == 0) return S_OK;
        HANDLE h = pipe_;
        io_.enter();
        pthread_mutex_unlock(&lock_);
        size_t off = 0;
        bool ok = true;
        while (off < len) {
            DWORD chunk = (len - off > 0x100000) ? 0x100000 : (DWORD)(len - off);
            DWORD wr = 0;
            if (!tt_file_write_host(h, data + off, chunk, &wr, nullptr) || wr == 0) {
                ok = false;
                break;
            }
            off += wr;
        }
        pthread_mutex_lock(&lock_);
        io_.leave(tt_current()->tid);
        if (closed_ && io_.idle()) pthread_cond_broadcast(&io_cond_);
        for (size_t i = 0; i < off; i++) {
            char c = data[i];
            if (c == '\n') { line_++; col_ = 1; }
            else if (c != '\r') { col_++; }
        }
        return ok ? S_OK : E_FAIL_;
    }

    static BSTR bytes_to_bstr(const char *data, size_t len)
    {
        constexpr size_t kMaxBstrChars = (UINT32_MAX - 6u) / 2u;
        if (!len) return tt_alloc_bstr(nullptr, 0);
        if (len > kMaxBstrChars) return nullptr;
        auto mb2wc = API_WEB("kernel32", "MultiByteToWideChar", int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int));
        if (mb2wc) {
            int need = mb2wc(0, 0, data, (int)len, nullptr, 0);
            if (need > 0 && (size_t)need <= kMaxBstrChars) {
                BSTR b = tt_alloc_bstr(nullptr, (size_t)need);
                if (!b) return nullptr;
                if (mb2wc(0, 0, data, (int)len, b, need) > 0) return b;
                tt_SysFreeString(b);
            }
        }
        BSTR b = tt_alloc_bstr(nullptr, len);
        if (!b) return nullptr;
        for (size_t i = 0; i < len; i++) b[i] = (WCHAR)(unsigned char)data[i];
        return b;
    }

public:
    PipeTextStreamObj(HANDLE pipe, LONG mode) : pipe_(pipe), mode_(mode)
    {
        __atomic_add_fetch(&g_scrrun_locks, 1, __ATOMIC_RELAXED);
    }
    ~PipeTextStreamObj()
    {
        Close();
        pthread_cond_destroy(&io_cond_);
        pthread_mutex_destroy(&lock_);
        __atomic_sub_fetch(&g_scrrun_locks, 1, __ATOMIC_RELAXED);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ITextStream_sr, &IID_IDispatch_sr });
    }

    HRESULT WINAPI GetTypeInfoCount(UINT *pctinfo) override
    {
        if (!pctinfo || !tt_mem_writable(pctinfo, sizeof(UINT))) return E_POINTER;
        UINT z = 0;
        memcpy(pctinfo, &z, sizeof z);
        return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT iTInfo, DWORD lcid, void **ppTInfo) override
    {
        (void)iTInfo; (void)lcid;
        if (ppTInfo && tt_mem_writable(ppTInfo, sizeof(void *))) *ppTInfo = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &riid, WCHAR **rgszNames, UINT cNames, DWORD lcid, LONG *rgDispId) override
    {
        (void)riid; (void)rgszNames; (void)cNames; (void)lcid; (void)rgDispId;
        return E_NOTIMPL;
    }
    HRESULT WINAPI Invoke(LONG dispIdMember, const GUID &riid, DWORD lcid, WORD wFlags,
                          void *pDispParams, void *pVarResult, void *pExcepInfo, UINT *puArgErr) override
    {
        (void)dispIdMember; (void)riid; (void)lcid; (void)wFlags;
        (void)pDispParams; (void)pVarResult; (void)pExcepInfo; (void)puArgErr;
        return E_NOTIMPL;
    }

    HRESULT WINAPI get_Line(LONG *Line) override
    {
        if (!Line || !tt_mem_writable(Line, sizeof(LONG))) return E_POINTER;
        pthread_mutex_lock(&lock_);
        LONG v = line_;
        pthread_mutex_unlock(&lock_);
        memcpy(Line, &v, sizeof v);
        return S_OK;
    }

    HRESULT WINAPI get_Column(LONG *Column) override
    {
        if (!Column || !tt_mem_writable(Column, sizeof(LONG))) return E_POINTER;
        pthread_mutex_lock(&lock_);
        LONG v = col_;
        pthread_mutex_unlock(&lock_);
        memcpy(Column, &v, sizeof v);
        return S_OK;
    }

    static HRESULT bstr_to_acp_bytes(BSTR Text, tt::TryBuf &out)
    {
        out.drop_front(out.size());
        if (!Text) return S_OK;
        if ((uintptr_t)Text < sizeof(UINT) || !tt_mem_readable((const uint8_t *)Text - sizeof(UINT), sizeof(UINT)))
            return E_INVALIDARG_;
        UINT byte_len = 0;
        memcpy(&byte_len, (const uint8_t *)Text - sizeof(UINT), sizeof(UINT));
        UINT len = byte_len / sizeof(WCHAR);
        if (len == 0) return S_OK;
        if (!tt_probe_read_array(Text, len, sizeof(WCHAR))) return E_INVALIDARG_;
        auto wc2mb = API_WEB("kernel32", "WideCharToMultiByte", int (WINAPI *)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *));
        if (!wc2mb) return E_FAIL_;
        constexpr size_t CHUNK_W = 32768u;
        WCHAR *wsnap = (WCHAR *)malloc((CHUNK_W + 1u) * sizeof(WCHAR));
        if (!wsnap) return E_OUTOFMEMORY_;
        size_t off = 0;
        while (off < len) {
            size_t take = std::min(CHUNK_W, (size_t)len - off);
            if (!tt_peek_copy(wsnap, Text + off, take * sizeof(WCHAR))) { free(wsnap); return E_INVALIDARG_; }
            /* Keep UTF-16 surrogate pair together across chunk boundary */
            if (off + take < len && wsnap[take - 1] >= 0xD800u && wsnap[take - 1] <= 0xDBFFu) {
                WCHAR lo = 0;
                if (tt_peek_copy(&lo, Text + off + take, sizeof(WCHAR)) && lo >= 0xDC00u && lo <= 0xDFFFu) {
                    wsnap[take++] = lo;
                }
            }
            int need = wc2mb(0, 0, wsnap, (int)take, nullptr, 0, nullptr, nullptr);
            if (need <= 0) { free(wsnap); return E_FAIL_; }
            char *mb = (char *)malloc((size_t)need);
            if (!mb) { free(wsnap); return E_OUTOFMEMORY_; }
            int got = wc2mb(0, 0, wsnap, (int)take, mb, need, nullptr, nullptr);
            if (got <= 0) { free(mb); free(wsnap); return E_FAIL_; }
            bool ok = out.append(mb, (size_t)got);
            free(mb);
            if (!ok) { free(wsnap); return E_OUTOFMEMORY_; }
            off += take;
        }
        free(wsnap);
        return S_OK;
    }

    HRESULT WINAPI get_AtEndOfStream(int16_t *EOS) override
    {
        if (!EOS || !tt_mem_writable(EOS, sizeof(int16_t))) return E_POINTER;
        pthread_mutex_lock(&lock_);
        if (closed_) { pthread_mutex_unlock(&lock_); return E_FAIL_; }
        if (mode_ != 1) { pthread_mutex_unlock(&lock_); return CTL_E_BADFILEMODE_; }
        int16_t v = (peek_byte_locked() < 0) ? (int16_t)-1 : (int16_t)0;
        pthread_mutex_unlock(&lock_);
        memcpy(EOS, &v, sizeof v);
        return S_OK;
    }

    HRESULT WINAPI get_AtEndOfLine(int16_t *EOL) override
    {
        if (!EOL || !tt_mem_writable(EOL, sizeof(int16_t))) return E_POINTER;
        pthread_mutex_lock(&lock_);
        if (closed_) { pthread_mutex_unlock(&lock_); return E_FAIL_; }
        if (mode_ != 1) { pthread_mutex_unlock(&lock_); return CTL_E_BADFILEMODE_; }
        int c = peek_byte_locked();
        int16_t v = (c < 0 || c == '\r' || c == '\n') ? (int16_t)-1 : (int16_t)0;
        pthread_mutex_unlock(&lock_);
        memcpy(EOL, &v, sizeof v);
        return S_OK;
    }

    HRESULT WINAPI Read(LONG Characters, BSTR *Text) override
    {
        if (!Text || !tt_mem_writable(Text, sizeof(BSTR)) || !tt_poke_zero(Text, sizeof(BSTR))) return E_POINTER;
        if (Characters < 0) return E_INVALIDARG_;
        pthread_mutex_lock(&lock_);
        if (closed_) { pthread_mutex_unlock(&lock_); return E_FAIL_; }
        if (mode_ != 1) { pthread_mutex_unlock(&lock_); return CTL_E_BADFILEMODE_; }
        if (Characters == 0) {
            pthread_mutex_unlock(&lock_);
            BSTR empty = tt_alloc_bstr(nullptr, 0);
            if (!empty) return E_OUTOFMEMORY_;
            if (!tt_probe_poke_copy(Text, &empty, sizeof empty)) { tt_SysFreeString(empty); return E_POINTER; }
            return S_OK;
        }
        if (peek_byte_locked() < 0) {
            pthread_mutex_unlock(&lock_);
            return CTL_E_ENDOFFILE_;
        }
        tt::TryBuf acc;
        char chunk[2048];
        size_t cn = 0;
        for (LONG i = 0; i < Characters; i++) {
            int c = next_byte_locked();
            if (c < 0) break;
            chunk[cn++] = (char)c;
            if (cn == sizeof(chunk)) {
                if (!acc.append(chunk, cn)) { pthread_mutex_unlock(&lock_); return E_OUTOFMEMORY_; }
                cn = 0;
            }
        }
        if (cn && !acc.append(chunk, cn)) { pthread_mutex_unlock(&lock_); return E_OUTOFMEMORY_; }
        pthread_mutex_unlock(&lock_);
        BSTR out_b = bytes_to_bstr(acc.data(), acc.size());
        if (!out_b) return E_OUTOFMEMORY_;
        if (!tt_probe_poke_copy(Text, &out_b, sizeof out_b)) { tt_SysFreeString(out_b); return E_POINTER; }
        return S_OK;
    }

    HRESULT WINAPI ReadLine(BSTR *Text) override
    {
        if (!Text || !tt_mem_writable(Text, sizeof(BSTR)) || !tt_poke_zero(Text, sizeof(BSTR))) return E_POINTER;
        pthread_mutex_lock(&lock_);
        if (closed_) { pthread_mutex_unlock(&lock_); return E_FAIL_; }
        if (mode_ != 1) { pthread_mutex_unlock(&lock_); return CTL_E_BADFILEMODE_; }
        if (peek_byte_locked() < 0) {
            pthread_mutex_unlock(&lock_);
            return CTL_E_ENDOFFILE_;
        }
        tt::TryBuf line;
        char chunk[2048];
        size_t cn = 0;
        for (;;) {
            int c = next_byte_locked();
            if (c < 0) break;
            if (c == '\n') break;
            if (c == '\r') {
                if (peek_byte_locked() == '\n') next_byte_locked();
                break;
            }
            chunk[cn++] = (char)c;
            if (cn == sizeof(chunk)) {
                if (!line.append(chunk, cn)) { pthread_mutex_unlock(&lock_); return E_OUTOFMEMORY_; }
                cn = 0;
            }
        }
        if (cn && !line.append(chunk, cn)) { pthread_mutex_unlock(&lock_); return E_OUTOFMEMORY_; }
        pthread_mutex_unlock(&lock_);
        BSTR out_b = bytes_to_bstr(line.data(), line.size());
        if (!out_b) return E_OUTOFMEMORY_;
        if (!tt_probe_poke_copy(Text, &out_b, sizeof out_b)) { tt_SysFreeString(out_b); return E_POINTER; }
        return S_OK;
    }

    HRESULT WINAPI ReadAll(BSTR *Text) override
    {
        if (!Text || !tt_mem_writable(Text, sizeof(BSTR)) || !tt_poke_zero(Text, sizeof(BSTR))) return E_POINTER;
        pthread_mutex_lock(&lock_);
        if (closed_) { pthread_mutex_unlock(&lock_); return E_FAIL_; }
        if (mode_ != 1) { pthread_mutex_unlock(&lock_); return CTL_E_BADFILEMODE_; }
        if (peek_byte_locked() < 0) {
            pthread_mutex_unlock(&lock_);
            return CTL_E_ENDOFFILE_;
        }
        tt::TryBuf all;
        char chunk[2048];
        size_t cn = 0;
        for (;;) {
            int c = next_byte_locked();
            if (c < 0) break;
            chunk[cn++] = (char)c;
            if (cn == sizeof(chunk)) {
                if (!all.append(chunk, cn)) { pthread_mutex_unlock(&lock_); return E_OUTOFMEMORY_; }
                cn = 0;
            }
        }
        if (cn && !all.append(chunk, cn)) { pthread_mutex_unlock(&lock_); return E_OUTOFMEMORY_; }
        pthread_mutex_unlock(&lock_);
        BSTR out_b = bytes_to_bstr(all.data(), all.size());
        if (!out_b) return E_OUTOFMEMORY_;
        if (!tt_probe_poke_copy(Text, &out_b, sizeof out_b)) { tt_SysFreeString(out_b); return E_POINTER; }
        return S_OK;
    }

    HRESULT WINAPI Write(BSTR Text) override
    {
        tt::TryBuf out;
        HRESULT hr = bstr_to_acp_bytes(Text, out);
        if (FAILED(hr)) return hr;
        pthread_mutex_lock(&lock_);
        hr = write_bytes_locked(out.data(), out.size());
        pthread_mutex_unlock(&lock_);
        return hr;
    }

    HRESULT WINAPI WriteLine(BSTR Text) override
    {
        tt::TryBuf out;
        HRESULT hr = bstr_to_acp_bytes(Text, out);
        if (FAILED(hr)) return hr;
        if (!out.append("\r\n", 2)) return E_OUTOFMEMORY_;
        pthread_mutex_lock(&lock_);
        hr = write_bytes_locked(out.data(), out.size());
        pthread_mutex_unlock(&lock_);
        return hr;
    }

    HRESULT WINAPI WriteBlankLines(LONG Lines) override
    {
        if (Lines < 0) return E_INVALIDARG_;
        if (Lines == 0) return S_OK;
        char chunk[2048];
        for (size_t i = 0; i < sizeof(chunk); i += 2) { chunk[i] = '\r'; chunk[i + 1] = '\n'; }
        pthread_mutex_lock(&lock_);
        HRESULT hr = S_OK;
        LONG rem = Lines;
        while (rem > 0) {
            LONG take = std::min<LONG>(rem, (LONG)(sizeof(chunk) / 2));
            hr = write_bytes_locked(chunk, (size_t)take * 2u);
            if (FAILED(hr)) break;
            rem -= take;
        }
        pthread_mutex_unlock(&lock_);
        return hr;
    }

    HRESULT WINAPI Skip(LONG Characters) override
    {
        if (Characters < 0) return E_INVALIDARG_;
        pthread_mutex_lock(&lock_);
        if (closed_) { pthread_mutex_unlock(&lock_); return E_FAIL_; }
        if (mode_ != 1) { pthread_mutex_unlock(&lock_); return CTL_E_BADFILEMODE_; }
        for (LONG i = 0; i < Characters; i++) {
            if (next_byte_locked() < 0) break;
        }
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI SkipLine() override
    {
        pthread_mutex_lock(&lock_);
        if (closed_) { pthread_mutex_unlock(&lock_); return E_FAIL_; }
        if (mode_ != 1) { pthread_mutex_unlock(&lock_); return CTL_E_BADFILEMODE_; }
        for (;;) {
            int c = next_byte_locked();
            if (c < 0 || c == '\n') break;
            if (c == '\r') {
                if (peek_byte_locked() == '\n') next_byte_locked();
                break;
            }
        }
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI Close() override
    {
        HANDLE h = nullptr;
        pthread_mutex_lock(&lock_);
        if (!closed_) {
            closed_ = true;
            h = pipe_;
            pipe_ = nullptr;
        }
        pthread_mutex_unlock(&lock_);
        if (h) {
            auto cio = API_WEB("kernel32", "CancelIoEx", BOOL (WINAPI *)(HANDLE, void *));
            auto ch = API_WEB("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE));
            pthread_mutex_lock(&lock_);
            for (;;) {
                io_.drop_ended([](pid_t) {});
                if (io_.idle()) break;
                pthread_mutex_unlock(&lock_);
                if (cio) cio(h, nullptr);
                pthread_mutex_lock(&lock_);
                io_.drop_ended([](pid_t) {});
                if (io_.idle()) break;
                tt_cond_wait_look(&io_cond_, &lock_);
            }
            pthread_mutex_unlock(&lock_);
            if (ch) ch(h);
        }
        return S_OK;
    }
};

/* ================================================================== BCP-47 tag validation */

bool is_ascii_alpha_bcp(char16_t c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); }
bool is_ascii_digit_bcp(char16_t c) { return c >= '0' && c <= '9'; }
bool is_ascii_alnum_bcp(char16_t c) { return is_ascii_alpha_bcp(c) || is_ascii_digit_bcp(c); }

bool normalize_and_validate_bcp47(const std::u16string &raw, std::u16string &norm)
{
    if (raw.empty() || raw.size() > 85) return false;
    std::vector<std::u16string> parts;
    size_t start = 0;
    while (start <= raw.size()) {
        size_t sep = raw.find_first_of(u"-_", start);
        size_t end = (sep == std::u16string::npos) ? raw.size() : sep;
        if (end == start) return false; /* empty subtag */
        parts.push_back(raw.substr(start, end - start));
        if (sep == std::u16string::npos) break;
        start = sep + 1;
    }
    if (parts.empty()) return false;

    auto all_alpha = [](const std::u16string &s) {
        if (s.empty()) return false;
        for (char16_t c : s) if (!is_ascii_alpha_bcp(c)) return false;
        return true;
    };
    auto all_digit = [](const std::u16string &s) {
        if (s.empty()) return false;
        for (char16_t c : s) if (!is_ascii_digit_bcp(c)) return false;
        return true;
    };
    auto lower_copy = [](const std::u16string &s) {
        std::u16string o = s;
        for (char16_t &c : o) if (c >= 'A' && c <= 'Z') c = (char16_t)(c + 32);
        return o;
    };

    /* Every subtag must be 1..8 ASCII alphanumerics. */
    for (const auto &p : parts) {
        if (p.empty() || p.size() > 8) return false;
        for (char16_t c : p) if (!is_ascii_alnum_bcp(c)) return false;
    }

    /* RFC 5646 Section 2.1 subtag-position grammar */
    size_t script_idx = std::u16string::npos;
    size_t region_idx = std::u16string::npos;
    if (parts[0].size() == 1 && (parts[0][0] == 'x' || parts[0][0] == 'X')) {
        /* Privateuse-only tag: "x" 1*("-" 1*8alphanum) */
        if (parts.size() < 2) return false;
    } else {
        /* Primary language: 2*3ALPHA [*3("-" 3ALPHA)] (Win11 rejects >3-letter primary subtags e.g. "deadbeef") */
        const auto &lang = parts[0];
        if (!all_alpha(lang) || lang.size() < 2 || lang.size() > 3) return false;
        size_t i = 1;
        {
            size_t ext = 0;
            while (i < parts.size() && ext < 3 && parts[i].size() == 3 && all_alpha(parts[i])) {
                i++; ext++;
            }
        }
        /* Optional script: 4ALPHA */
        if (i < parts.size() && parts[i].size() == 4 && all_alpha(parts[i])) {
            script_idx = i++;
        }
        /* Optional region: 2ALPHA / 3DIGIT */
        if (i < parts.size() && ((parts[i].size() == 2 && all_alpha(parts[i])) ||
                                 (parts[i].size() == 3 && all_digit(parts[i])))) {
            region_idx = i++;
        }
        /* Zero or more variants: 5*8alphanum / (DIGIT 3alphanum), no duplicates */
        std::vector<std::u16string> seen_vars;
        while (i < parts.size()) {
            const auto &p = parts[i];
            if (p.size() >= 5 || (p.size() == 4 && is_ascii_digit_bcp(p[0]))) {
                std::u16string lp = lower_copy(p);
                for (const auto &v : seen_vars) if (v == lp) return false;
                seen_vars.push_back(std::move(lp));
                i++;
            } else {
                break;
            }
        }
        /* Zero or more extensions: singleton (!= 'x') 1*("-" 2*8alphanum), no duplicate singletons */
        std::u16string seen_singletons;
        while (i < parts.size() && parts[i].size() == 1 && parts[i][0] != 'x' && parts[i][0] != 'X') {
            char16_t sg = parts[i][0];
            if (sg >= 'A' && sg <= 'Z') sg = (char16_t)(sg + 32);
            if (seen_singletons.find(sg) != std::u16string::npos) return false;
            seen_singletons.push_back(sg);
            i++;
            size_t cnt = 0;
            while (i < parts.size() && parts[i].size() >= 2) { i++; cnt++; }
            if (cnt == 0) return false;
        }
        /* Optional privateuse: "x" 1*("-" 1*8alphanum) */
        if (i < parts.size() && parts[i].size() == 1 && (parts[i][0] == 'x' || parts[i][0] == 'X')) {
            i++;
            if (i >= parts.size()) return false;
            i = parts.size();
        }
        if (i != parts.size()) return false;
    }

    norm.clear();
    for (size_t i = 0; i < parts.size(); i++) {
        if (i > 0) norm.push_back('-');
        std::u16string p = parts[i];
        if (i == 0) {
            p = lower_copy(p);
        } else if (i == script_idx) {
            if (p[0] >= 'a' && p[0] <= 'z') p[0] = (char16_t)(p[0] - 32);
            for (size_t k = 1; k < 4; k++) if (p[k] >= 'A' && p[k] <= 'Z') p[k] = (char16_t)(p[k] + 32);
        } else if (i == region_idx) {
            for (char16_t &c : p) if (c >= 'a' && c <= 'z') c = (char16_t)(c - 32);
        }
        norm.append(p);
    }
    return true;
}

static LONG g_ie_session_count = 0;
static LONG g_ie_elev_epoch = 0;

} /* anonymous namespace */

/* ================================================================== iertutil.dll exports (5) */

static WINAPI HRESULT tt_iertutil_CreateUri(const WCHAR *pwzURI, DWORD dwFlags, ULONG_PTR dwReserved, void **ppURI)
{
    auto fn = API_WEB("urlmon", "CreateUri", HRESULT (WINAPI *)(const WCHAR *, DWORD, ULONG_PTR, void **));
    return fn ? fn(pwzURI, dwFlags, dwReserved, ppURI) : E_FAIL_;
}

static WINAPI HRESULT tt_iertutil_CreateUriWithFragment(const WCHAR *pwzURI, const WCHAR *pwzFragment,
                                                        DWORD dwFlags, ULONG_PTR dwReserved, void **ppURI)
{
    auto fn = API_WEB("urlmon", "CreateUriWithFragment", HRESULT (WINAPI *)(const WCHAR *, const WCHAR *, DWORD, ULONG_PTR, void **));
    return fn ? fn(pwzURI, pwzFragment, dwFlags, dwReserved, ppURI) : E_FAIL_;
}

static WINAPI HRESULT tt_iertutil_CreateIUriBuilder(void *pIUri, DWORD dwFlags, ULONG_PTR dwReserved, void **ppIUriBuilder)
{
    auto fn = API_WEB("urlmon", "CreateIUriBuilder", HRESULT (WINAPI *)(void *, DWORD, ULONG_PTR, void **));
    return fn ? fn(pIUri, dwFlags, dwReserved, ppIUriBuilder) : E_FAIL_;
}

static WINAPI HRESULT tt_iertutil_PrivateCoInternetCombineIUri(void *pBaseUri, void *pRelativeUri, DWORD dwCombineFlags,
                                                               void **ppCombinedUri, ULONG_PTR dwReserved)
{
    auto fn = API_WEB("urlmon", "CoInternetCombineIUri", HRESULT (WINAPI *)(void *, void *, DWORD, void **, ULONG_PTR));
    return fn ? fn(pBaseUri, pRelativeUri, dwCombineFlags, ppCombinedUri, dwReserved) : E_FAIL_;
}

static WINAPI HRESULT tt_iertutil_PrivateCoInternetParseIUri(void *pIUri, DWORD ParseAction, DWORD dwFlags,
                                                             WCHAR *pwzResult, DWORD cchResult, DWORD *pcchResult,
                                                             ULONG_PTR dwReserved)
{
    auto fn = API_WEB("urlmon", "CoInternetParseIUri", HRESULT (WINAPI *)(void *, DWORD, DWORD, WCHAR *, DWORD, DWORD *, ULONG_PTR));
    return fn ? fn(pIUri, ParseAction, dwFlags, pwzResult, cchResult, pcchResult, dwReserved) : E_FAIL_;
}

static WINAPI HRESULT tt_web_DllCanUnloadNow_ok() { return S_OK; }

static WINAPI HRESULT tt_web_DllGetClassObject_none(const GUID *rclsid, const GUID *riid, void **ppv)
{
    (void)rclsid; (void)riid;
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_INVALIDARG_;
    *ppv = nullptr;
    return CLASS_E_CLASSNOTAVAIL_;
}

/* Cross-TU DllGetClassObject hooks implemented in src/p2_web_mshtml_classes.cpp & src/ieframe_webbrowser.cpp */
HRESULT tt_p2_mshtml_dll_get_class_object(const GUID *rclsid, const GUID *riid, void **ppv);
HRESULT tt_p2_ieframe_dll_get_class_object(const GUID *rclsid, const GUID *riid, void **ppv);
HRESULT tt_ieframe_dll_get_class_object_ext(const GUID *rclsid, const GUID *riid, void **ppv);
HRESULT tt_p2_iertutil_dll_get_class_object(const GUID *rclsid, const GUID *riid, void **ppv);

static WINAPI HRESULT tt_iertutil_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    return tt_p2_iertutil_dll_get_class_object(rclsid, riid, ppv);
}

static WINAPI HRESULT tt_ieframe_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    HRESULT hr = tt_ieframe_dll_get_class_object_ext(rclsid, riid, ppv);
    if (hr != CLASS_E_CLASSNOTAVAIL_) return hr;
    return tt_p2_ieframe_dll_get_class_object(rclsid, riid, ppv);
}

static WINAPI HRESULT tt_mshtml_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    return tt_p2_mshtml_dll_get_class_object(rclsid, riid, ppv);
}

/* ---- Additional Win26100 iertutil.dll named exports (33) ---- */

static WINAPI HRESULT tt_iertutil_CreateUriFromMultiByteString(
    const char *uri, DWORD enc_flags, DWORD cp, DWORD flags, DWORD_PTR res, void **out)
{
    (void)enc_flags; (void)cp;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG_;
    *out = nullptr;
    if (!uri) return E_INVALIDARG_;
    std::string raw;
    if (!read_guest_astr_web(uri, raw)) return E_INVALIDARG_;
    std::u16string w;
    if (!acp_to_u16_web(raw, w)) return E_OUTOFMEMORY_;
    return tt_iertutil_CreateUri((const WCHAR *)w.c_str(), flags, res, out);
}
static WINAPI HRESULT tt_iertutil_CreateUriPriv(
    const WCHAR *uri, const WCHAR *frag, DWORD flags, DWORD ext_flags, DWORD_PTR res, DWORD cp, DWORD_PTR ctx, void **out)
{
    (void)ext_flags; (void)cp; (void)ctx;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    if (frag) return tt_iertutil_CreateUriWithFragment(uri, frag, flags, res, out);
    return tt_iertutil_CreateUri(uri, flags, res, out);
}
static WINAPI HRESULT tt_iertutil_DllGetActivationFactory(void *cls, void **factory)
{
    (void)cls;
    if (!factory || !tt_mem_writable(factory, sizeof(*factory))) return E_POINTER;
    *factory = nullptr;
    return (HRESULT)0x80040111u /* CLASS_E_CLASSNOTAVAILABLE */;
}
static WINAPI DWORD tt_iertutil_CreateStringHashN(const WCHAR *s, DWORD len)
{
    if (!s || !len || (size_t)len > SIZE_MAX / sizeof(WCHAR) || !tt_mem_readable(s, (size_t)len * sizeof(WCHAR))) return 0;
    DWORD h = TT_FNV1A_32_OFFSET;
    for (DWORD i = 0; i < len; i++) { h ^= (DWORD)s[i]; h *= TT_FNV1A_32_PRIME; }
    return h;
}
static WINAPI HRESULT tt_iertutil_GetPortFromUrlScheme(DWORD scheme, DWORD *port)
{
    if (!port || !tt_mem_writable(port, sizeof(*port))) return E_POINTER;
    *port = 0;
    switch (scheme) {
    case 1 /* URL_SCHEME_FTP */:    *port = 21;  return S_OK;
    case 2 /* URL_SCHEME_HTTP */:   *port = 80;  return S_OK;
    case 3 /* URL_SCHEME_GOPHER */: *port = 70;  return S_OK;
    case 5 /* URL_SCHEME_NEWS */:
    case 6 /* URL_SCHEME_NNTP */:   *port = 119; return S_OK;
    case 7 /* URL_SCHEME_TELNET */: *port = 23;  return S_OK;
    case 8 /* URL_SCHEME_WAIS */:   *port = 210; return S_OK;
    case 11 /* URL_SCHEME_HTTPS */: *port = 443; return S_OK;
    default: return S_FALSE;
    }
}
static WINAPI BOOL tt_iertutil_IsDWORDProperty(DWORD prop)
{
    return (prop >= 15 && prop <= 18) ? TRUE : FALSE; /* Uri_PROPERTY_DWORD_START..END */
}
static WINAPI BOOL tt_iertutil_IsStringProperty(DWORD prop)
{
    return (prop <= 14) ? TRUE : FALSE; /* Uri_PROPERTY_STRING_START..END */
}
static WINAPI BOOL tt_iertutil_IsDriveAndNotIPv6(const WCHAR *s, DWORD len)
{
    if (!s || len < 2 || !tt_mem_readable(s, 2 * sizeof(WCHAR))) return FALSE;
    WCHAR c = s[0];
    return (((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) && s[1] == ':') ? TRUE : FALSE;
}
static WINAPI const WCHAR *tt_iertutil_GetPropertyName(DWORD prop)
{
    using fn_t = const WCHAR *(WINAPI *)(DWORD);
    static void *slot_;
    auto fn = (fn_t)tt_cached_builtin(&slot_, "urlmon", "GetPropertyName");
    return fn ? fn(prop) : nullptr;
}
static WINAPI BOOL tt_iertutil_GetPropertyFromName(const WCHAR *name, DWORD *prop)
{
    using fn_t = BOOL (WINAPI *)(const WCHAR *, DWORD *);
    static void *slot_;
    auto fn = (fn_t)tt_cached_builtin(&slot_, "urlmon", "GetPropertyFromName");
    if (fn) return fn(name, prop);
    if (prop && tt_mem_writable(prop, sizeof(*prop))) *prop = 0;
    return FALSE;
}
static WINAPI HRESULT tt_iertutil_GetIUriPriv(void *uri, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG_;
    *out = nullptr;
    return uri ? E_NOINTERFACE : E_INVALIDARG_;
}
static WINAPI HRESULT tt_iertutil_GetIUriPriv2(void *uri, void **out) { return tt_iertutil_GetIUriPriv(uri, out); }
static WINAPI HRESULT tt_iertutil_PrivateCoInternetCanonicalizeIUri(void *uri, DWORD flags, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG_;
    *out = nullptr;
    void *fn18 = nullptr, *fn7 = nullptr;
    if (!uri || !tt_peek_com_slot(uri, 18, &fn18) || !tt_peek_com_slot(uri, 7, &fn7, false)) return E_INVALIDARG_;
    using fn_get_bstr = HRESULT (WINAPI *)(void *, BSTR *);
    BSTR raw = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = reinterpret_cast<fn_get_bstr>(fn18)(uri, &raw); } /* GetRawUri */
    if ((hr < 0 || !raw) && fn7) {
        if (raw) { tt_SysFreeString(raw); raw = nullptr; }
        { tt::AppCall app; hr = reinterpret_cast<fn_get_bstr>(fn7)(uri, &raw); } /* GetAbsoluteUri */
    }
    if (hr < 0 || !raw) { if (raw) tt_SysFreeString(raw); return hr < 0 ? hr : E_FAIL_; }
    using fn_cu = HRESULT (WINAPI *)(const WCHAR *, DWORD, ULONG_PTR, void **);
    auto pCU = API_WEB("urlmon", "CreateUri", fn_cu);
    hr = pCU ? pCU(reinterpret_cast<const WCHAR *>(raw), flags ? flags : 0x00000100u /* Uri_CREATE_CANONICALIZE */, 0, out) : E_NOTIMPL;
    tt_SysFreeString(raw);
    return hr;
}
static WINAPI HRESULT tt_iertutil_UriFromHostAndScheme(const WCHAR *pszHost, DWORD cchHost,
                                                       DWORD a3, DWORD dwScheme,
                                                       const WCHAR *pszScheme, DWORD cchScheme,
                                                       DWORD dwFlags, void **ppUri)
{
    (void)a3;
    if (!ppUri || !tt_mem_writable(ppUri, sizeof(*ppUri))) return E_INVALIDARG_;
    *ppUri = nullptr;
    if (!pszHost) return E_INVALIDARG_;
    std::u16string hs;
    if (cchHost > 0) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)cchHost, sizeof(WCHAR), &bytes) || !tt_mem_readable(pszHost, bytes))
            return E_INVALIDARG_;
        if (!tt::try_str_reserve(hs, cchHost)) return E_OUTOFMEMORY_;
        hs.resize(cchHost);
        if (!tt_peek_copy(hs.data(), pszHost, bytes)) return E_INVALIDARG_;
        size_t nul = hs.find(u'\0');
        if (nul != std::u16string::npos) hs.resize(nul);
    } else {
        if (!read_guest_wstr_web(pszHost, hs)) return E_INVALIDARG_;
    }
    if (hs.empty()) return E_INVALIDARG_;

    std::u16string sc;
    if (pszScheme) {
        if (cchScheme > 0) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)cchScheme, sizeof(WCHAR), &bytes) || !tt_mem_readable(pszScheme, bytes))
                return E_INVALIDARG_;
            if (!tt::try_str_reserve(sc, cchScheme)) return E_OUTOFMEMORY_;
            sc.resize(cchScheme);
            if (!tt_peek_copy(sc.data(), pszScheme, bytes)) return E_INVALIDARG_;
            size_t nul = sc.find(u'\0');
            if (nul != std::u16string::npos) sc.resize(nul);
        } else {
            if (!read_guest_wstr_web(pszScheme, sc)) return E_INVALIDARG_;
        }
        while (!sc.empty() && sc.back() == u':') sc.pop_back();
    }
    if (sc.empty()) {
        const char16_t *known = nullptr;
        switch (dwScheme) {
        case 1:  known = u"ftp"; break;
        case 2:  known = u"http"; break;
        case 3:  known = u"gopher"; break;
        case 4:  known = u"mailto"; break;
        case 5:  known = u"news"; break;
        case 6:  known = u"nntp"; break;
        case 7:  known = u"telnet"; break;
        case 8:  known = u"wais"; break;
        case 9:  known = u"file"; break;
        case 11: known = u"https"; break;
        default: return E_INVALIDARG_;
        }
        sc = known;
    }

    size_t need = 0;
    if (!tt::checked_add(sc.size() + 3u, hs.size(), &need) || !tt::checked_add(need, 2u, &need))
        return E_OUTOFMEMORY_;
    std::u16string uri;
    if (!tt::try_str_reserve(uri, need)) return E_OUTOFMEMORY_;
    uri.append(sc);
    uri.append(u"://", 3);
    uri.append(hs);
    uri.push_back(u'/');
    using fn_cu = HRESULT (WINAPI *)(const WCHAR *, DWORD, ULONG_PTR, void **);
    auto pCU = API_WEB("urlmon", "CreateUri", fn_cu);
    return pCU ? pCU(reinterpret_cast<const WCHAR *>(uri.c_str()), dwFlags, 0, ppUri) : E_NOTIMPL;
}
static WINAPI HRESULT tt_iertutil_IUriBuilderInternalCreateDomain(void *b, DWORD, WCHAR **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG_;
    *out = nullptr;
    void *fn3 = nullptr;
    if (!b || !tt_peek_com_slot(b, 3, &fn3)) return E_INVALIDARG_;
    using fn_cus = HRESULT (WINAPI *)(void *, DWORD, ULONG_PTR, tt::IUnknown **);
    tt::IUnknown *uri = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = reinterpret_cast<fn_cus>(fn3)(b, 0, 0, &uri); } /* CreateUriSimple */
    if (hr < 0 || !uri) return hr < 0 ? hr : E_FAIL_;
    tt::CallRefs refs;
    refs.hold(uri, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    void *fn10 = nullptr;
    if (!tt_peek_com_slot(uri, 10, &fn10)) return E_FAIL_;
    using fn_gd = HRESULT (WINAPI *)(tt::IUnknown *, BSTR *);
    BSTR dom = nullptr;
    { tt::AppCall app; hr = reinterpret_cast<fn_gd>(fn10)(uri, &dom); } /* GetDomain */
    if (hr < 0 || !dom) { if (dom) tt_SysFreeString(dom); return hr < 0 ? hr : S_FALSE; }
    std::u16string ds;
    bool ok = read_guest_wstr_web(reinterpret_cast<const WCHAR *>(dom), ds);
    tt_SysFreeString(dom);
    if (!ok) return E_FAIL_;
    size_t bytes = (ds.size() + 1) * sizeof(WCHAR);
    WCHAR *buf = static_cast<WCHAR *>(tt_CoTaskMemAlloc(bytes));
    if (!buf) return E_OUTOFMEMORY_;
    memcpy(buf, ds.c_str(), bytes);
    if (!tt_poke(out, buf)) {
        tt_CoTaskMemFree(buf);
        return E_INVALIDARG_;
    }
    return S_OK;
}
static WINAPI HRESULT tt_iertutil_IntlPercentEncodeNormalize(const WCHAR *in, DWORD in_len, WCHAR *out, DWORD *out_len)
{
    typedef HRESULT (WINAPI *fn_t)(const WCHAR *, DWORD, WCHAR *, DWORD *);
    static void *slot_;
    auto fn = (fn_t)tt_cached_builtin(&slot_, "urlmon", "IntlPercentEncodeNormalize");
    if (fn) return fn(in, in_len, out, out_len);
    (void)in; (void)in_len; (void)out;
    if (out_len && tt_mem_writable(out_len, sizeof(*out_len))) *out_len = 0;
    return E_NOTIMPL;
}
static WINAPI HRESULT tt_iertutil_GetIDNSettingsForIE(DWORD *flags)
{
    if (!flags || !tt_mem_writable(flags, sizeof(*flags))) return E_INVALIDARG_;
    *flags = 0;
    return S_OK;
}
static WINAPI void tt_iertutil_ResetIDNLanguageData(void) {}
static WINAPI HRESULT tt_iertutil_ResetIEExtensibility(void) { return S_OK; }
static WINAPI HRESULT tt_iertutil_ResetIERegistrySettings(void) { return S_OK; }
static WINAPI void *tt_iertutil_IEGetFrameUtilExports(void) { return nullptr; }
static WINAPI void *tt_iertutil_IEGetTabWindowExports(void) { return nullptr; }
static WINAPI HMODULE tt_iertutil_IEGetProcessModule(void) { return nullptr; }
/* Win11 26100 iertutil 15-entry static FastMime table (application/octet-stream is intentionally absent) */
struct FastMimeEntry {
    const char *mime_a;
    const char16_t *mime_w;
    DWORD cch_mime;
    const char *ext_a;
    DWORD cb_ext_a;  /* bytes including NUL */
    DWORD cch_ext_a; /* chars excluding NUL */
};
#define TT_FASTMIME(m, e) { m, u"" m, (DWORD)(sizeof(m) - 1), e, (DWORD)sizeof(e), (DWORD)(sizeof(e) - 1) }
static const FastMimeEntry kFastMimeTable[] = {
    TT_FASTMIME("text/html",                ".htm"),
    TT_FASTMIME("text/plain",               ".txt"),
    TT_FASTMIME("text/richtext",            ".rtx"),
    TT_FASTMIME("text/xml",                 ".xml"),
    TT_FASTMIME("text/css",                 ".css"),
    TT_FASTMIME("text/javascript",          ".js"),
    TT_FASTMIME("image/gif",                ".gif"),
    TT_FASTMIME("image/jpeg",               ".jpg"),
    TT_FASTMIME("image/pjpeg",              ".jpg"),
    TT_FASTMIME("image/png",                ".png"),
    TT_FASTMIME("image/x-png",              ".png"),
    TT_FASTMIME("image/bmp",                ".bmp"),
    TT_FASTMIME("image/tiff",               ".tif"),
    TT_FASTMIME("image/x-icon",             ".ico"),
    TT_FASTMIME("application/x-javascript", ".js"),
};
#undef TT_FASTMIME
static WINAPI const WCHAR *tt_iertutil_FastMimeLookupKnownType(const WCHAR *pszMime)
{
    if (!pszMime) return nullptr;
    for (const auto &e : kFastMimeTable) {
        if (reinterpret_cast<const WCHAR *>(e.mime_w) == pszMime) return pszMime;
    }
    char16_t buf[32];
    DWORD len = 0;
    while (len < 32u) {
        char16_t ch = 0;
        if (!tt_peek_copy(&ch, &pszMime[len], sizeof(ch))) return nullptr;
        if (ch == 0 || ch == u';') break;
        buf[len++] = ch;
    }
    if (len == 0 || len >= 32u) return nullptr;
    for (const auto &e : kFastMimeTable) {
        if (e.cch_mime == len && memcmp(buf, e.mime_w, (size_t)len * sizeof(char16_t)) == 0)
            return reinterpret_cast<const WCHAR *>(e.mime_w);
    }
    return nullptr;
}
static WINAPI BOOL tt_iertutil_FastMimeGetFileExtension(const char *pszMimeA, DWORD cchMime,
                                                        char *pszExtOut, DWORD cchExtOut,
                                                        DWORD *pcchExtOut)
{
    if (!pszMimeA || cchMime == 0) return FALSE;
    char buf[32];
    DWORD len = 0;
    while (len < cchMime && len < 32u) {
        char ch = 0;
        if (!tt_peek_copy(&ch, &pszMimeA[len], sizeof(ch))) return FALSE;
        if (ch == ';') break;
        buf[len++] = ch;
    }
    if (len == 0 || len >= 32u) return FALSE;
    for (const auto &e : kFastMimeTable) {
        if (e.cch_mime == len && memcmp(buf, e.mime_a, len) == 0) {
            if (cchExtOut < e.cb_ext_a) return FALSE;
            if (!pszExtOut || !pcchExtOut) return FALSE;
            if (!tt_mem_writable(pcchExtOut, sizeof(DWORD)) || !tt_mem_writable(pszExtOut, e.cb_ext_a))
                return FALSE;
            *pcchExtOut = e.cch_ext_a;
            memcpy(pszExtOut, e.ext_a, e.cb_ext_a);
            return TRUE;
        }
    }
    return FALSE;
}
static int g_iertutil_mime_filter = 1;
static WINAPI BOOL tt_iertutil_FastMimeGetIsMimeFilterEnabled(void) { return __atomic_load_n(&g_iertutil_mime_filter, __ATOMIC_RELAXED) != 0; }
static WINAPI void tt_iertutil_FastMimeSetIsMimeFilterEnabled(BOOL en) { __atomic_store_n(&g_iertutil_mime_filter, en ? 1 : 0, __ATOMIC_RELAXED); }
static WINAPI HRESULT tt_iertutil_ImpersonateUser(HANDLE tok) { return tok ? S_OK : E_INVALIDARG_; }
static WINAPI HRESULT tt_iertutil_RevertImpersonate(void) { return S_OK; }
static WINAPI HRESULT tt_iertutil_OutOfProcessExceptionEventCallback(void *ctx, const void *info, BOOL *claim, WCHAR *evt, DWORD *cch, DWORD *sig_count)
{
    (void)ctx; (void)info; (void)evt; (void)cch;
    if (claim && tt_mem_writable(claim, sizeof(*claim))) *claim = FALSE;
    if (sig_count && tt_mem_writable(sig_count, sizeof(*sig_count))) *sig_count = 0;
    return S_OK;
}
static WINAPI HRESULT tt_iertutil_OutOfProcessExceptionEventSignatureCallback(void *ctx, const void *info, DWORD idx, WCHAR *name, DWORD *nlen, WCHAR *val, DWORD *vlen)
{
    (void)ctx; (void)info; (void)idx; (void)name; (void)nlen; (void)val; (void)vlen;
    return E_NOTIMPL;
}
static WINAPI HRESULT tt_iertutil_OutOfProcessExceptionEventDebuggerLaunchCallback(void *ctx, const void *info, BOOL *launch, WCHAR *cmd, DWORD *cch, BOOL *auto_launch)
{
    (void)ctx; (void)info; (void)cmd; (void)cch;
    if (launch && tt_mem_writable(launch, sizeof(*launch))) *launch = FALSE;
    if (auto_launch && tt_mem_writable(auto_launch, sizeof(*auto_launch))) *auto_launch = FALSE;
    return S_OK;
}
static WINAPI HRESULT tt_iertutil_RetiredOrdinal(void) { return E_NOTIMPL; }

TT_EXPORTS("iertutil", iertutil,
    { "CreateUri", (void *)tt_iertutil_CreateUri },
    { "CreateUriWithFragment", (void *)tt_iertutil_CreateUriWithFragment },
    { "CreateIUriBuilder", (void *)tt_iertutil_CreateIUriBuilder },
    { "PrivateCoInternetCombineIUri", (void *)tt_iertutil_PrivateCoInternetCombineIUri },
    { "PrivateCoInternetParseIUri", (void *)tt_iertutil_PrivateCoInternetParseIUri },
    { "DllCanUnloadNow", (void *)tt_web_DllCanUnloadNow_ok },
    { "DllGetClassObject", (void *)tt_iertutil_DllGetClassObject },
    { "CreateStringHashN", (void *)tt_iertutil_CreateStringHashN },
    { "CreateUriFromMultiByteString", (void *)tt_iertutil_CreateUriFromMultiByteString },
    { "CreateUriPriv", (void *)tt_iertutil_CreateUriPriv },
    { "DllGetActivationFactory", (void *)tt_iertutil_DllGetActivationFactory },
    { "FastMimeGetFileExtension", (void *)tt_iertutil_FastMimeGetFileExtension },
    { "FastMimeGetIsMimeFilterEnabled", (void *)tt_iertutil_FastMimeGetIsMimeFilterEnabled },
    { "FastMimeLookupKnownType", (void *)tt_iertutil_FastMimeLookupKnownType },
    { "FastMimeSetIsMimeFilterEnabled", (void *)tt_iertutil_FastMimeSetIsMimeFilterEnabled },
    { "GetIDNSettingsForIE", (void *)tt_iertutil_GetIDNSettingsForIE },
    { "GetIUriPriv", (void *)tt_iertutil_GetIUriPriv },
    { "GetIUriPriv2", (void *)tt_iertutil_GetIUriPriv2 },
    { "GetPortFromUrlScheme", (void *)tt_iertutil_GetPortFromUrlScheme },
    { "GetPropertyFromName", (void *)tt_iertutil_GetPropertyFromName },
    { "GetPropertyName", (void *)tt_iertutil_GetPropertyName },
    { "IEGetFrameUtilExports", (void *)tt_iertutil_IEGetFrameUtilExports },
    { "IEGetProcessModule", (void *)tt_iertutil_IEGetProcessModule },
    { "IEGetTabWindowExports", (void *)tt_iertutil_IEGetTabWindowExports },
    { "IUriBuilderInternalCreateDomain", (void *)tt_iertutil_IUriBuilderInternalCreateDomain },
    { "ImpersonateUser", (void *)tt_iertutil_ImpersonateUser },
    { "IntlPercentEncodeNormalize", (void *)tt_iertutil_IntlPercentEncodeNormalize },
    { "IsDWORDProperty", (void *)tt_iertutil_IsDWORDProperty },
    { "IsDriveAndNotIPv6", (void *)tt_iertutil_IsDriveAndNotIPv6 },
    { "IsStringProperty", (void *)tt_iertutil_IsStringProperty },
    { "OutOfProcessExceptionEventCallback", (void *)tt_iertutil_OutOfProcessExceptionEventCallback },
    { "OutOfProcessExceptionEventDebuggerLaunchCallback", (void *)tt_iertutil_OutOfProcessExceptionEventDebuggerLaunchCallback },
    { "OutOfProcessExceptionEventSignatureCallback", (void *)tt_iertutil_OutOfProcessExceptionEventSignatureCallback },
    { "PrivateCoInternetCanonicalizeIUri", (void *)tt_iertutil_PrivateCoInternetCanonicalizeIUri },
    { "ResetIDNLanguageData", (void *)tt_iertutil_ResetIDNLanguageData },
    { "ResetIEExtensibility", (void *)tt_iertutil_ResetIEExtensibility },
    { "ResetIERegistrySettings", (void *)tt_iertutil_ResetIERegistrySettings },
    { "RetiredOrdinal", (void *)tt_iertutil_RetiredOrdinal },
    { "RevertImpersonate", (void *)tt_iertutil_RevertImpersonate },
    { "UriFromHostAndScheme", (void *)tt_iertutil_UriFromHostAndScheme })

/* ================================================================== ieframe.dll exports (4) */

static WINAPI HRESULT tt_IEGetWriteableHKCU(HANDLE *pkey)
{
    if (!pkey || !tt_mem_writable(pkey, sizeof(HANDLE))) return E_INVALIDARG_;
    *pkey = nullptr;
    auto regopen = API_WEB("advapi32", "RegOpenKeyExW", LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *));
    if (!regopen) return E_FAIL_;
    const HANDLE hkcu = (HANDLE)(ULONG_PTR)0x80000001u;
    LONG r = regopen(hkcu, nullptr, 0, 0x02000000u /* MAXIMUM_ALLOWED */, pkey);
    return (r == 0) ? S_OK : (HRESULT)(0x80070000u | (DWORD)r);
}

static WINAPI HRESULT tt_IERefreshElevationPolicy()
{
    auto regopen = API_WEB("advapi32", "RegOpenKeyExW", LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *));
    auto regclose = API_WEB("advapi32", "RegCloseKey", LONG (WINAPI *)(HANDLE));
    if (regopen && regclose) {
        HANDLE hk = nullptr;
        const HANDLE hklm = (HANDLE)(ULONG_PTR)0x80000002u;
        static const char16_t kPol[] = u"Software\\Microsoft\\Internet Explorer\\Low Rights\\ElevationPolicy";
        if (regopen(hklm, (const WCHAR *)kPol, 0, 0x20019 /* KEY_READ */, &hk) == 0 && hk)
            regclose(hk);
    }
    __atomic_add_fetch(&g_ie_elev_epoch, 1, __ATOMIC_RELEASE);
    return S_OK;
}

static WINAPI void tt_OpenURL(HWND hWnd, HINSTANCE hInst, const char *lpcstrUrl, int nShowCmd)
{
    (void)hInst;
    if (!lpcstrUrl) return;
    std::string raw;
    if (!read_guest_astr_web(lpcstrUrl, raw) || raw.empty()) return;
    std::u16string target;
    if (!acp_to_u16_web(raw, target)) return;

    /* If lpcstrUrl names an existing .url file, extract URL= from [InternetShortcut] */
    if (target.size() >= 4) {
        size_t n = target.size();
        bool is_url_file = (target[n - 4] == '.' &&
                            (target[n - 3] == 'u' || target[n - 3] == 'U') &&
                            (target[n - 2] == 'r' || target[n - 2] == 'R') &&
                            (target[n - 1] == 'l' || target[n - 1] == 'L'));
        if (is_url_file) {
            auto cf = API_WEB("kernel32", "CreateFileW", HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
            auto rf = API_WEB("kernel32", "ReadFile", BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *));
            auto ch = API_WEB("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE));
            if (cf && rf && ch) {
                HANDLE hf = cf((const WCHAR *)target.c_str(), 0x80000000u, 1, nullptr, 3, 0x80, nullptr);
                if (hf != (HANDLE)(LONG_PTR)-1) {
                    tt::TryBuf raw;
                    char chunk[2048];
                    DWORD got = 0;
                    bool ok = true;
                    while (rf(hf, chunk, sizeof(chunk), &got, nullptr) && got > 0) {
                        if (got > sizeof(chunk) || !raw.append(chunk, got)) { ok = false; break; }
                    }
                    ch(hf);
                    if (ok && raw.size() > 0 && tt::try_alloc_probe(raw.size())) {
                        std::string s(raw.data(), raw.size());
                        size_t pos = 0;
                        bool in_sec = false;
                        while (pos < s.size()) {
                            size_t nl = s.find('\n', pos);
                            std::string line = (nl == std::string::npos) ? s.substr(pos) : s.substr(pos, nl - pos);
                            if (!line.empty() && line.back() == '\r') line.pop_back();
                            if (line == "[InternetShortcut]") in_sec = true;
                            else if (!line.empty() && line[0] == '[') in_sec = false;
                            else if (in_sec && line.size() > 4 &&
                                     (line[0] == 'U' || line[0] == 'u') &&
                                     (line[1] == 'R' || line[1] == 'r') &&
                                     (line[2] == 'L' || line[2] == 'l') && line[3] == '=') {
                                std::u16string extracted;
                                if (acp_to_u16_web(line.substr(4), extracted) && !extracted.empty())
                                    target = std::move(extracted);
                                break;
                            }
                            if (nl == std::string::npos) break;
                            pos = nl + 1;
                        }
                    }
                }
            }
        }
    }

    auto shellex = API_WEB("shell32", "ShellExecuteW", HINSTANCE (WINAPI *)(HWND, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, int));
    if (shellex) {
        static const char16_t kOpen[] = u"open";
        shellex(hWnd, (const WCHAR *)kOpen, (const WCHAR *)target.c_str(), nullptr, nullptr, nShowCmd ? nShowCmd : 1);
    }
}

LONG tt_ieframe_net_session_count(DWORD session_op)
{
    switch (session_op) {
    case 0: /* SESSION_QUERY */
        return __atomic_load_n(&g_ie_session_count, __ATOMIC_ACQUIRE);
    case 1: /* SESSION_INCREMENT */
        return __atomic_add_fetch(&g_ie_session_count, 1, __ATOMIC_ACQ_REL);
    case 2: /* SESSION_DECREMENT */
        return __atomic_sub_fetch(&g_ie_session_count, 1, __ATOMIC_ACQ_REL);
    default:
        return 0;
    }
}

static WINAPI LONG tt_SetQueryNetSessionCount(DWORD session_op)
{
    return tt_ieframe_net_session_count(session_op);
}

TT_EXPORTS("ieframe", ieframe,
    TT_X(IEGetWriteableHKCU),
    TT_X(IERefreshElevationPolicy),
    TT_X(OpenURL),
    TT_X(SetQueryNetSessionCount),
    { "DllCanUnloadNow", (void *)tt_web_DllCanUnloadNow_ok },
    { "DllGetClassObject", (void *)tt_ieframe_DllGetClassObject })

/* ================================================================== mshtml.dll (5) & npmshtml.dll (3) */

static WINAPI int16_t tt_mshtml_NP_GetEntryPoints(NPPluginFuncs_ *funcs)
{
    if (!funcs || !tt_mem_writable(funcs, sizeof(uint16_t) * 2)) return NPERR_INVALID_FUNCTABLE_;
    uint16_t sz = 0;
    memcpy(&sz, &funcs->size, sizeof sz);
    size_t write_sz = (sz == 0 || sz >= sizeof(NPPluginFuncs_)) ? sizeof(NPPluginFuncs_) : (size_t)sz;
    if (write_sz < sizeof(uint16_t) * 2 || !tt_mem_writable(funcs, write_sz)) return NPERR_INVALID_FUNCTABLE_;

    NPPluginFuncs_ full = {};
    full.size = (uint16_t)write_sz;
    full.version = (0 << 8) | 25; /* NP_VERSION_MAJOR=0, NP_VERSION_MINOR=25 */
    full.newp = npp_new;
    full.destroy = npp_destroy;
    full.setwindow = npp_setwindow;
    full.newstream = npp_newstream;
    full.destroystream = npp_destroystream;
    full.asfile = npp_asfile;
    full.writeready = npp_writeready;
    full.write = npp_write;
    full.print = npp_print;
    full.event = npp_event;
    full.urlnotify = npp_urlnotify;
    full.javaClass = nullptr;
    full.getvalue = npp_getvalue;
    full.setvalue = npp_setvalue;
    full.gotfocus = npp_gotfocus;
    full.lostfocus = npp_lostfocus;

    memcpy(funcs, &full, write_sz);
    return NPERR_NO_ERROR_;
}

static WINAPI DWORD tt_RNIGetCompatibleVersion()
{
    return 0x20000;
}

static bool read_local_html_file(const std::u16string &url_or_path, std::u16string &out_html)
{
    std::u16string path;
    if (!tt_file_url_to_win_path(url_or_path, &path) || path.empty()) path = url_or_path;
    auto cf = API_WEB("kernel32", "CreateFileW", HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
    auto rf = API_WEB("kernel32", "ReadFile", BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *));
    auto ch = API_WEB("kernel32", "CloseHandle", BOOL (WINAPI *)(HANDLE));
    if (!cf || !rf || !ch) return false;
    HANDLE h = cf(reinterpret_cast<const WCHAR *>(path.c_str()), 0x80000000u /* GENERIC_READ */, 7u, nullptr, 3u /* OPEN_EXISTING */, 0, nullptr);
    if (h == (HANDLE)(intptr_t)-1 || !h) return false;
    std::string raw;
    char buf[2048];
    DWORD got = 0;
    while (rf(h, buf, sizeof(buf), &got, nullptr) && got > 0) {
        size_t need = 0;
        if (!tt::checked_add(raw.size(), (size_t)got, &need) || !tt::try_str_reserve(raw, need)) { ch(h); return false; }
        raw.append(buf, got);
    }
    ch(h);
    if (raw.size() >= 2 && (unsigned char)raw[0] == 0xFF && (unsigned char)raw[1] == 0xFE) {
        size_t n = (raw.size() - 2) / 2;
        if (!tt::try_str_reserve(out_html, n)) return false;
        out_html.resize(n);
        if (n) memcpy(out_html.data(), raw.data() + 2, n * 2);
        return true;
    }
    size_t off = (raw.size() >= 3 && (unsigned char)raw[0] == 0xEF && (unsigned char)raw[1] == 0xBB && (unsigned char)raw[2] == 0xBF) ? 3u : 0u;
    out_html = tt_utf8_to_u16(raw.data() + off, raw.size() - off);
    return true;
}

static void mshtml_dispex_free_var(void *p)
{
    VARIANT *v = static_cast<VARIANT *>(p);
    if (!v) return;
    if (!tt_unwind_ending && v->vt != VT_EMPTY) {
        tt::UnwindUndo rearm(v, mshtml_dispex_free_var);
        VARIANT tmp = *v;
        tt_VariantInit(v);
        tt_VariantClear(&tmp);
        rearm.end();
    }
    tt_heap_free(v);
}

static void mshtml_dispex_set_prop(tt::IUnknown *win_unk, const char16_t *name, const VARIANT *val)
{
    void *qi_fn = nullptr;
    if (!win_unk || !val || !tt_peek_com_slot(win_unk, 0, &qi_fn)) return;
    static constexpr GUID kIID_DispEx = { 0xA6EF9860, 0xC720, 0x11D0, { 0x93,0x37,0x00,0xA0,0xC9,0x0D,0xCA,0xA9 } };
    GUID giid = kIID_DispEx;
    asm volatile("" : "+m"(giid));
    tt::IUnknown *dex = nullptr;
    using fn_qi = HRESULT (WINAPI *)(tt::IUnknown *, const GUID &, void **);
    HRESULT qhr;
    { tt::AppCall app; qhr = reinterpret_cast<fn_qi>(qi_fn)(win_unk, giid, reinterpret_cast<void **>(&dex)); }
    if (qhr < 0 || !dex) return;
    tt::CallRefs refs;
    refs.hold(dex, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    void *fn7 = nullptr, *fn8 = nullptr;
    if (!tt_peek_com_slot(dex, 7, &fn7) || !tt_peek_com_slot(dex, 8, &fn8, false)) return;
    using fn_gd = HRESULT (WINAPI *)(tt::IUnknown *, BSTR, DWORD, LONG *);
    using fn_inv = HRESULT (WINAPI *)(tt::IUnknown *, LONG, DWORD, WORD, DISPPARAMS *, VARIANT *, void *, void *);
    BSTR bn = tt_SysAllocString(reinterpret_cast<const WCHAR *>(name));
    if (!bn) return;
    refs.hold(bn, [](void *p) { tt_SysFreeString(static_cast<BSTR>(p)); });
    LONG id = -1;
    HRESULT hr;
    { tt::AppCall app; hr = reinterpret_cast<fn_gd>(fn7)(dex, bn, 0x00000002u /* fdexNameEnsure */, &id); }
    refs.undo(bn);
    if (hr >= 0) {
        VARIANT *arg = static_cast<VARIANT *>(tt_heap_alloc(sizeof(VARIANT), true));
        if (!arg) return;
        tt_VariantInit(arg);
        tt::UnwindUndo arg_u(arg, mshtml_dispex_free_var);
        if (tt_VariantCopy(arg, val) >= 0) {
            LONG named = -3 /* DISPID_PROPERTYPUT */;
            DISPPARAMS dp{};
            dp.rgvarg = arg;
            dp.rgdispidNamedArgs = &named;
            dp.cArgs = 1;
            dp.cNamedArgs = 1;
            { tt::AppCall app; reinterpret_cast<fn_inv>(fn8)(dex, id, 0x0409, 4 /* DISPATCH_PROPERTYPUT */, &dp, nullptr, nullptr, nullptr); }
        }
        if (arg->vt != VT_EMPTY) {
            VARIANT tmp = *arg;
            tt_VariantInit(arg);
            tt_VariantClear(&tmp);
        }
        arg_u.end();
        tt_heap_free(arg);
    }
}

static void mshtml_dispex_get_prop(tt::IUnknown *win_unk, const char16_t *name, VARIANT *out)
{
    void *qi_fn = nullptr;
    if (!win_unk || !out || !tt_peek_com_slot(win_unk, 0, &qi_fn)) return;
    static constexpr GUID kIID_DispEx = { 0xA6EF9860, 0xC720, 0x11D0, { 0x93,0x37,0x00,0xA0,0xC9,0x0D,0xCA,0xA9 } };
    GUID giid = kIID_DispEx;
    asm volatile("" : "+m"(giid));
    tt::IUnknown *dex = nullptr;
    using fn_qi = HRESULT (WINAPI *)(tt::IUnknown *, const GUID &, void **);
    HRESULT qhr;
    { tt::AppCall app; qhr = reinterpret_cast<fn_qi>(qi_fn)(win_unk, giid, reinterpret_cast<void **>(&dex)); }
    if (qhr < 0 || !dex) return;
    tt::CallRefs refs;
    refs.hold(dex, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    void *fn7 = nullptr, *fn8 = nullptr;
    if (!tt_peek_com_slot(dex, 7, &fn7) || !tt_peek_com_slot(dex, 8, &fn8, false)) return;
    using fn_gd = HRESULT (WINAPI *)(tt::IUnknown *, BSTR, DWORD, LONG *);
    using fn_inv = HRESULT (WINAPI *)(tt::IUnknown *, LONG, DWORD, WORD, DISPPARAMS *, VARIANT *, void *, void *);
    BSTR bn = tt_SysAllocString(reinterpret_cast<const WCHAR *>(name));
    if (!bn) return;
    refs.hold(bn, [](void *p) { tt_SysFreeString(static_cast<BSTR>(p)); });
    LONG id = -1;
    HRESULT hr;
    { tt::AppCall app; hr = reinterpret_cast<fn_gd>(fn7)(dex, bn, 0x00000001u /* fdexNameCaseInsensitive */, &id); }
    refs.undo(bn);
    if (hr >= 0) {
        VARIANT *res = static_cast<VARIANT *>(tt_heap_alloc(sizeof(VARIANT), true));
        if (!res) return;
        tt_VariantInit(res);
        tt::UnwindUndo res_u(res, mshtml_dispex_free_var);
        DISPPARAMS dp{};
        HRESULT ihr;
        { tt::AppCall app; ihr = reinterpret_cast<fn_inv>(fn8)(dex, id, 0x0409, 2 /* DISPATCH_PROPERTYGET */, &dp, res, nullptr, nullptr); }
        if (ihr >= 0) tt_VariantCopy(out, res);
        if (res->vt != VT_EMPTY) {
            VARIANT tmp = *res;
            tt_VariantInit(res);
            tt_VariantClear(&tmp);
        }
        res_u.end();
        tt_heap_free(res);
    }
}

static HRESULT host_html_doc_window(HWND hwndParent, const std::u16string &url,
                                    const VARIANT *arg_in, VARIANT *arg_out,
                                    bool modal, int width, int height, INT nCmdShow)
{
    static constexpr GUID kCLSID_HTMLDoc = { 0x25336920, 0x03F9, 0x11CF, { 0x8F,0xD0,0x00,0xAA,0x00,0x68,0x6F,0x13 } };
    static constexpr GUID kIID_Doc2 = { 0x332C4425, 0x26CB, 0x11D0, { 0xB4,0x83,0x00,0xC0,0x4F,0xD9,0x01,0x19 } };
    static constexpr GUID kIID_PSI  = { 0x7FD52380, 0x4E07, 0x101B, { 0xAE,0x2D,0x08,0x00,0x2B,0x2E,0xC7,0x13 } };

    auto cci = API_WEB("ole32", "CoCreateInstance", HRESULT (WINAPI *)(const GUID *, void *, DWORD, const GUID *, void **));
    if (!cci) return E_FAIL_;
    tt::IUnknown *doc = nullptr;
    HRESULT hr = cci(&kCLSID_HTMLDoc, nullptr, 1 /* CLSCTX_INPROC_SERVER */, &kIID_Doc2, reinterpret_cast<void **>(&doc));
    if (hr < 0 || !doc) return hr < 0 ? hr : E_OUTOFMEMORY_;
    tt::CallRefs refs;
    refs.hold(doc, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });

    tt::IUnknown *psi = nullptr;
    void *doc_qi = nullptr;
    if (tt_peek_com_slot(doc, 0, &doc_qi)) {
        using fn_qi = HRESULT (WINAPI *)(tt::IUnknown *, const GUID &, void **);
        HRESULT qhr;
        { tt::AppCall app; qhr = reinterpret_cast<fn_qi>(doc_qi)(doc, kIID_PSI, reinterpret_cast<void **>(&psi)); }
        if (qhr >= 0 && psi) {
            refs.hold(psi, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            void *psi_init = nullptr;
            if (tt_peek_com_slot(psi, 8, &psi_init)) {
                tt::AppCall app;
                reinterpret_cast<HRESULT (WINAPI *)(tt::IUnknown *)>(psi_init)(psi); /* InitNew */
            }
            refs.undo(psi);
        }
    }

    /* Wire dialogArguments before writing HTML so inline <script> sees it */
    tt::IUnknown *win = nullptr;
    void *doc_gpwin = nullptr;
    if (tt_peek_com_slot(doc, 108, &doc_gpwin)) {
        tt::AppCall app;
        reinterpret_cast<HRESULT (WINAPI *)(tt::IUnknown *, tt::IUnknown **)>(doc_gpwin)(doc, &win); /* get_parentWindow */
    }
    if (win) refs.hold(win, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    if (win && arg_in) mshtml_dispex_set_prop(win, u"dialogArguments", arg_in);

    /* Create Win32 host window */
    auto cw = API_WEB("user32", "CreateWindowExW", HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HANDLE, HINSTANCE, void *));
    auto dw = API_WEB("user32", "DestroyWindow", BOOL (WINAPI *)(HWND));
    auto ew = API_WEB("user32", "EnableWindow", BOOL (WINAPI *)(HWND, BOOL));
    auto sw = API_WEB("user32", "ShowWindow", BOOL (WINAPI *)(HWND, int));
    auto pm = API_WEB("user32", "PeekMessageW", BOOL (WINAPI *)(void *, HWND, UINT, UINT, UINT));
    auto tm = API_WEB("user32", "TranslateMessage", BOOL (WINAPI *)(const void *));
    auto dm = API_WEB("user32", "DispatchMessageW", LRESULT (WINAPI *)(const void *));
    auto isw = API_WEB("user32", "IsWindow", BOOL (WINAPI *)(HWND));

    HWND dlg = cw ? cw(0, reinterpret_cast<const WCHAR *>(u"STATIC"), reinterpret_cast<const WCHAR *>(u"HTML Dialog"),
                       0x10CF0000u /* WS_OVERLAPPEDWINDOW | WS_VISIBLE */,
                       100, 100, width > 0 ? width : 640, height > 0 ? height : 480,
                       hwndParent, nullptr, nullptr, nullptr) : nullptr;
    bool disabled_parent = false;
    if (modal && hwndParent && ew) { ew(hwndParent, FALSE); disabled_parent = true; }
    tt::UnwindUndo parent_u(disabled_parent ? hwndParent : nullptr, [](void *p) {
        if (!p) return;
        if (auto fn = API_WEB("user32", "EnableWindow", BOOL (WINAPI *)(HWND, BOOL))) fn(static_cast<HWND>(p), TRUE);
    });
    tt::UnwindUndo dlg_u(dlg, [](void *p) {
        if (!p) return;
        if (auto fn = API_WEB("user32", "DestroyWindow", BOOL (WINAPI *)(HWND))) fn(static_cast<HWND>(p));
    });
    if (dlg && sw && nCmdShow == 0 /* SW_HIDE */) sw(dlg, 0);

    BSTR html_bstr = nullptr;
    {
        std::u16string html;
        if (read_local_html_file(url, html) && !html.empty())
            html_bstr = tt_alloc_bstr(html);
    }
    if (html_bstr) {
        using fn_sac = SAFEARRAY *(WINAPI *)(VARTYPE, LONG, ULONG);
        using fn_sad = HRESULT (WINAPI *)(SAFEARRAY *);
        using fn_sap = HRESULT (WINAPI *)(SAFEARRAY *, LONG *, void *);
        auto sac = API_WEB("oleaut32", "SafeArrayCreateVector", fn_sac);
        auto sad = API_WEB("oleaut32", "SafeArrayDestroy", fn_sad);
        auto sap = API_WEB("oleaut32", "SafeArrayPutElement", fn_sap);
        SAFEARRAY *sa = (sac && sad && sap) ? sac(VT_VARIANT, 0, 1) : nullptr;
        if (sa) {
            tt::UnwindUndo sa_u(sa, [](void *p) {
                if (auto fn = API_WEB("oleaut32", "SafeArrayDestroy", HRESULT (WINAPI *)(SAFEARRAY *)))
                    fn(static_cast<SAFEARRAY *>(p));
            });
            VARIANT v{}; tt_VariantInit(&v);
            v.vt = VT_BSTR;
            v.bstrVal = html_bstr;
            LONG i0 = 0;
            sap(sa, &i0, &v);
            tt_VariantClear(&v);
            void *doc_write = nullptr, *doc_close = nullptr;
            if (tt_peek_com_slot(doc, 59, &doc_write)) {
                tt::AppCall app;
                reinterpret_cast<HRESULT (WINAPI *)(tt::IUnknown *, SAFEARRAY *)>(doc_write)(doc, sa); /* write */
            }
            if (tt_peek_com_slot(doc, 62, &doc_close)) {
                tt::AppCall app;
                reinterpret_cast<HRESULT (WINAPI *)(tt::IUnknown *)>(doc_close)(doc); /* close */
            }
            sa_u.end();
            sad(sa);
        } else {
            VARIANT v{}; tt_VariantInit(&v);
            v.vt = VT_BSTR;
            v.bstrVal = html_bstr;
            tt_VariantClear(&v);
        }
    }

    /* Pump queued messages; exit once window.close() sets closed_ or dialog closes (or headless non-blocking drain) */
    const char *wd = getenv("WAYLAND_DISPLAY");
    bool headless = (!wd || !*wd || strncmp(wd, "titania-none-", 13) == 0);
    auto is_closed = [&]() -> bool {
        if (!win) return true;
        void *win_closed = nullptr;
        VARIANT_BOOL cl = VARIANT_FALSE;
        /* IHTMLWindow2::get_closed is slot 60 */
        if (tt_peek_com_slot(win, 60, &win_closed)) {
            HRESULT chr;
            { tt::AppCall app; chr = reinterpret_cast<HRESULT (WINAPI *)(tt::IUnknown *, VARIANT_BOOL *)>(win_closed)(win, &cl); }
            if (chr >= 0 && cl != VARIANT_FALSE) return true;
        }
        return dlg && isw && !isw(dlg);
    };
    if (pm && tm && dm) {
        struct MsgBuf { HWND h; UINT m; WPARAM w; LPARAM l; DWORD t; LONG x; LONG y; } msg{};
        for (int spin = 0; spin < 64; spin++) {
            while (pm(&msg, nullptr, 0, 0, 1 /* PM_REMOVE */)) {
                if (msg.m == 0x0012u /* WM_QUIT */) {
                    if (auto pqm = API_WEB("user32", "PostQuitMessage", void (WINAPI *)(int)))
                        pqm((int)msg.w);
                    spin = 64;
                    break;
                }
                if (dlg && msg.h == dlg && msg.m == 0x0010u /* WM_CLOSE */) {
                    spin = 64;
                    break;
                }
                tm(&msg);
                dm(&msg);
            }
            if (is_closed() || headless || nCmdShow == 0) break;
        }
    }

    if (win && arg_out) mshtml_dispex_get_prop(win, u"returnValue", arg_out);
    dlg_u.end();
    if (dlg && dw) dw(dlg);
    parent_u.end();
    if (disabled_parent && ew) ew(hwndParent, TRUE);
    return S_OK;
}

static WINAPI HRESULT tt_ShowHTMLDialog(HWND hwndParent, ttcom::IMoniker *pMk, void *pvarArgIn,
                                        WCHAR *pchOptions, void *pvarArgOut)
{
    if (pvarArgOut) {
        if (!tt_mem_writable(pvarArgOut, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(static_cast<VARIANT *>(pvarArgOut));
    }
    if (!pMk || !tt_probe_com_slots(pMk, {20}, false)) return E_INVALIDARG_;
    int w = 640, h = 480;
    if (pchOptions) {
        std::u16string opts;
        if (!read_guest_wstr_web(pchOptions, opts)) return E_INVALIDARG_;
        std::u16string lo = tt_u16_ascii_lower(opts);
        auto parse_px = [&](const char16_t *k, int &dst) {
            size_t p = lo.find(k);
            if (p != std::u16string::npos) {
                p += std::char_traits<char16_t>::length(k);
                while (p < lo.size() && (lo[p] == u':' || lo[p] == u' ')) p++;
                int64_t val = 0;
                while (p < lo.size() && lo[p] >= u'0' && lo[p] <= u'9') {
                    if (val < 1000000) val = val * 10 + (int64_t)(lo[p] - u'0');
                    p++;
                }
                if (val > 0) dst = (int)std::min<int64_t>(val, 32767);
            }
        };
        parse_px(u"dialogwidth", w);
        parse_px(u"dialogheight", h);
    }

    auto cbc = API_WEB("ole32", "CreateBindCtx", HRESULT (WINAPI *)(DWORD, ttcom::IBindCtx **));
    ttcom::IBindCtx *bc = nullptr;
    if (cbc) cbc(0, &bc);
    tt::CallRefs refs;
    if (bc) refs.hold(bc);
    WCHAR *dn = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = pMk->GetDisplayName(bc, nullptr, &dn); }
    tt::Box<std::u16string> url;
    if (dn) {
        if (url) read_guest_wstr_web(dn, *url);
        tt_CoTaskMemFree(dn);
    }
    if (FAILED(hr)) return hr;
    if (!url) return E_OUTOFMEMORY_;

    const char *wd = getenv("WAYLAND_DISPLAY");
    bool headless = (!wd || !*wd || strncmp(wd, "titania-none-", 13) == 0);
    if (headless && !hwndParent) return E_NOTIMPL;

    VARIANT vin{};
    bool has_in = false;
    if (pvarArgIn) {
        if (!tt_mem_readable(pvarArgIn, sizeof(VARIANT)) || !tt_probe_peek_copy(&vin, pvarArgIn, sizeof(vin)))
            return E_INVALIDARG_;
        has_in = true;
    }
    return host_html_doc_window(hwndParent, *url, has_in ? &vin : nullptr,
                                static_cast<VARIANT *>(pvarArgOut), true, w, h, 5 /* SW_SHOW */);
}

static WINAPI HRESULT tt_RunHTMLApplication(HINSTANCE hinst, HINSTANCE hPrevInst, char *szCmdLine, INT nCmdShow)
{
    (void)hinst; (void)hPrevInst;
    if (!szCmdLine) return S_OK;
    tt::Box<std::u16string> wpath;
    {
        std::string cmd;
        if (!read_guest_astr_web(szCmdLine, cmd)) return E_INVALIDARG_;
        /* Trim leading whitespace and optional surrounding quotes */
        size_t i = 0;
        while (i < cmd.size() && (cmd[i] == ' ' || cmd[i] == '\t')) i++;
        if (i >= cmd.size()) return S_OK;
        std::string path;
        if (cmd[i] == '"') {
            size_t q = cmd.find('"', i + 1);
            path = (q == std::string::npos) ? cmd.substr(i + 1) : cmd.substr(i + 1, q - i - 1);
        } else {
            size_t sp = cmd.find_first_of(" \t", i);
            path = (sp == std::string::npos) ? cmd.substr(i) : cmd.substr(i, sp - i);
        }
        if (path.empty()) return S_OK;
        if (!wpath) return E_OUTOFMEMORY_;
        if (!acp_to_u16_web(path, *wpath)) return E_INVALIDARG_;
    }
    auto gfa = API_WEB("kernel32", "GetFileAttributesW", DWORD (WINAPI *)(const WCHAR *));
    if (gfa && gfa(reinterpret_cast<const WCHAR *>(wpath->c_str())) == 0xFFFFFFFFu)
        return (HRESULT)0x80070002; /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
    return host_html_doc_window(nullptr, *wpath, nullptr, nullptr, false, 800, 600, nCmdShow);
}

static WINAPI void tt_PrintHTML(HWND hwnd, HINSTANCE handle, const char *cmdline, INT show)
{
    (void)hwnd; (void)handle; (void)show;
    if (!cmdline) return;
    std::string cmd;
    read_guest_astr_web(cmdline, cmd);
}

TT_EXPORTS("mshtml", mshtml,
    { "NP_GetEntryPoints", (void *)tt_mshtml_NP_GetEntryPoints },
    TT_X(PrintHTML),
    TT_X(RNIGetCompatibleVersion),
    TT_X(RunHTMLApplication),
    TT_X(ShowHTMLDialog),
    { "DllCanUnloadNow", (void *)tt_web_DllCanUnloadNow_ok },
    { "DllGetClassObject", (void *)tt_mshtml_DllGetClassObject })

static WINAPI int16_t tt_npmshtml_NP_Initialize(void *funcs)
{
    if (funcs && !tt_mem_readable(funcs, sizeof(uint16_t))) return NPERR_INVALID_FUNCTABLE_;
    __atomic_store_n(&g_np_browser_funcs, funcs, __ATOMIC_RELEASE);
    return NPERR_NO_ERROR_;
}

static WINAPI int16_t tt_npmshtml_NP_Shutdown()
{
    __atomic_store_n(&g_np_browser_funcs, (void *)nullptr, __ATOMIC_RELEASE);
    return NPERR_NO_ERROR_;
}

TT_EXPORTS("npmshtml", npmshtml,
    { "NP_GetEntryPoints", (void *)tt_mshtml_NP_GetEntryPoints },
    { "NP_Initialize", (void *)tt_npmshtml_NP_Initialize },
    { "NP_Shutdown", (void *)tt_npmshtml_NP_Shutdown })

/* ================================================================== bcp47langs.dll exports (2) */

static WINAPI HRESULT tt_GetFontFallbackLanguageList(const WCHAR *lang, SIZE_T buffer_length,
                                                     WCHAR *buffer, SIZE_T *required_buffer_length)
{
    if (!required_buffer_length || ((buffer == nullptr) != (buffer_length == 0))) return E_INVALIDARG_;
    if (!tt_mem_writable(required_buffer_length, sizeof(SIZE_T))) return E_POINTER;
    if (buffer_length > 0) {
        size_t buf_bytes = 0;
        if (!tt::checked_mul((size_t)buffer_length, sizeof(WCHAR), &buf_bytes) || !tt_mem_writable(buffer, buf_bytes))
            return E_POINTER;
    }

    std::u16string tag, norm;
    if (!lang) {
        auto gudl = API_WEB("kernel32", "GetUserDefaultLocaleName", int (WINAPI *)(WCHAR *, int));
        WCHAR loc[128] = {};
        if (gudl && gudl(loc, 128) > 0 && loc[0] && read_guest_wstr_web(loc, tag) &&
            normalize_and_validate_bcp47(tag, norm)) {
            /* ok */
        } else {
            norm = u"en-US";
        }
    } else {
        if (!read_guest_wstr_web(lang, tag)) return E_INVALIDARG_;
        if (!normalize_and_validate_bcp47(tag, norm)) return E_INVALIDARG_;
    }

    std::u16string result = norm;
    if (!(norm.size() >= 2 && norm[0] == 'e' && norm[1] == 'n' && (norm.size() == 2 || norm[2] == '-'))) {
        result.append(u";en-US");
    }

    SIZE_T req = (SIZE_T)(result.size() + 1);
    memcpy(required_buffer_length, &req, sizeof req);
    if (buffer_length < req) return E_NOT_SUFFICIENT_BUF_;

    memcpy(buffer, result.data(), result.size() * sizeof(WCHAR));
    buffer[result.size()] = 0;
    return S_OK;
}

static WINAPI HRESULT tt_GetUserLanguages(WCHAR delim, void **langs)
{
    if (!langs || !tt_mem_writable(langs, sizeof(void *))) return E_INVALIDARG_;
    *langs = nullptr;

    WCHAR sep = delim ? delim : (WCHAR)';';
    std::u16string joined;

    auto gupul = API_WEB("kernel32", "GetUserPreferredUILanguages", BOOL (WINAPI *)(DWORD, ULONG *, WCHAR *, ULONG *));
    if (gupul) {
        ULONG num = 0, cch = 0;
        if (gupul(0x00000008 /* MUI_LANGUAGE_NAME */, &num, nullptr, &cch) && cch > 1) {
            WCHAR *buf = (WCHAR *)calloc(cch, sizeof(WCHAR));
            if (buf && gupul(0x00000008, &num, buf, &cch)) {
                size_t i = 0;
                while (i < cch && buf[i] != 0) {
                    size_t start = i;
                    while (i < cch && buf[i] != 0) i++;
                    std::u16string raw((const char16_t *)(buf + start), i - start);
                    std::u16string norm;
                    if (normalize_and_validate_bcp47(raw, norm)) {
                        if (!joined.empty()) joined.push_back((char16_t)sep);
                        joined.append(norm);
                    }
                    i++;
                }
            }
            free(buf);
        }
    }

    if (joined.empty()) {
        auto gudl = API_WEB("kernel32", "GetUserDefaultLocaleName", int (WINAPI *)(WCHAR *, int));
        WCHAR loc[128] = {};
        if (gudl && gudl(loc, 128) > 0 && loc[0]) {
            std::u16string raw, norm;
            if (read_guest_wstr_web(loc, raw) && normalize_and_validate_bcp47(raw, norm))
                joined = std::move(norm);
        }
    }
    if (joined.empty()) joined = u"en-US";

    auto wcs = API_WEB("combase", "WindowsCreateString", HRESULT (WINAPI *)(const WCHAR *, uint32_t, void **));
    if (!wcs) return E_FAIL_;
    return wcs((const WCHAR *)joined.c_str(), (uint32_t)joined.size(), langs);
}

namespace {

pthread_mutex_t g_bcp47_lock = PTHREAD_MUTEX_INITIALIZER;
std::u16string g_bcp47_app_override;
std::u16string g_bcp47_app_manifest;
std::u16string g_bcp47_user_disp_override;
std::u16string g_bcp47_starting_disp = u"en-US";
std::u16string g_bcp47_prev_disp;
std::u16string g_bcp47_input_override;
std::u16string g_bcp47_user_langs_custom;
bool g_bcp47_http_opt_out = false;
bool g_bcp47_locale_opt_out = false;

HRESULT bcp47_make_hstr(const std::u16string &s, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    auto wcs = API_WEB("combase", "WindowsCreateString", HRESULT (WINAPI *)(const WCHAR *, uint32_t, void **));
    if (!wcs) return E_FAIL_;
    return wcs((const WCHAR *)s.c_str(), (uint32_t)s.size(), out);
}

bool bcp47_read_hstr(void *h, std::u16string &out)
{
    out.clear();
    if (!h) return true;
    constexpr size_t HSTR_HDR_MIN = TT_64 ? 24u : 20u;
    if (!tt_mem_readable(h, HSTR_HDR_MIN)) return false;
    auto raw = API_WEB("combase", "WindowsGetStringRawBuffer", const WCHAR *(WINAPI *)(void *, uint32_t *));
    if (!raw) return false;
    uint32_t len = 0;
    const WCHAR *p = raw(h, &len);
    if (!len) return true;
    if (!p) return false;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)len, sizeof(WCHAR), &bytes) || !tt_mem_readable(p, bytes)) return false;
    if (!tt_probe_try_resize_str(out, (size_t)len)) return false;
    if (!tt_peek_copy(&out[0], p, bytes)) { out.clear(); return false; }
    return true;
}

std::vector<std::u16string> bcp47_split_subtags(const std::u16string &norm)
{
    std::vector<std::u16string> parts;
    size_t pos = 0;
    while (pos <= norm.size()) {
        size_t sep = norm.find(u'-', pos);
        size_t end = (sep == std::u16string::npos) ? norm.size() : sep;
        if (end > pos) parts.push_back(norm.substr(pos, end - pos));
        if (sep == std::u16string::npos) break;
        pos = sep + 1;
    }
    return parts;
}

std::u16string bcp47_default_user_lang()
{
    {
        pthread_mutex_lock(&g_bcp47_lock);
        std::u16string c = g_bcp47_user_langs_custom;
        pthread_mutex_unlock(&g_bcp47_lock);
        if (!c.empty()) return c;
    }
    auto gudl = API_WEB("kernel32", "GetUserDefaultLocaleName", int (WINAPI *)(WCHAR *, int));
    WCHAR loc[128] = {};
    if (gudl && gudl(loc, 128) > 0 && loc[0]) {
        std::u16string raw, norm;
        if (read_guest_wstr_web(loc, raw) && normalize_and_validate_bcp47(raw, norm))
            return norm;
    }
    return u"en-US";
}

bool bcp47_lcid_to_tag(DWORD lcid, std::u16string &out)
{
    auto l2n = API_WEB("kernel32", "LCIDToLocaleName", int (WINAPI *)(DWORD, WCHAR *, int, DWORD));
    if (l2n) {
        WCHAR buf[128] = {};
        if (l2n(lcid, buf, 128, 0) > 0 && buf[0]) {
            std::u16string raw, norm;
            if (read_guest_wstr_web(buf, raw) && normalize_and_validate_bcp47(raw, norm)) {
                out = std::move(norm);
                return true;
            }
        }
    }
    if (lcid == 0x0409 || lcid == 0x0400 || lcid == 0x0800) { out = u"en-US"; return true; }
    if (lcid == 0x0407) { out = u"de-DE"; return true; }
    if (lcid == 0x040C) { out = u"fr-FR"; return true; }
    if (lcid == 0x0411) { out = u"ja-JP"; return true; }
    if (lcid == 0x0804) { out = u"zh-CN"; return true; }
    if (lcid == 0x0412) { out = u"ko-KR"; return true; }
    return false;
}

double bcp47_tag_distance(const std::u16string &n1, const std::u16string &n2)
{
    if (n1 == n2) return 0.0;
    auto p1 = bcp47_split_subtags(n1);
    auto p2 = bcp47_split_subtags(n2);
    if (p1.empty() || p2.empty()) return 1.0;
    if (p1[0] != p2[0]) return 1.0;
    /* Same primary language */
    if (p1.size() >= 2 && p2.size() >= 2 && p1[1] == p2[1]) return 0.1;
    return 0.25;
}

std::u16string bcp47_extract_region(const std::u16string &norm)
{
    auto parts = bcp47_split_subtags(norm);
    for (size_t i = 1; i < parts.size(); i++) {
        if (parts[i].size() == 1) break; /* extension singleton */
        if (parts[i].size() == 2 && is_ascii_alpha_bcp(parts[i][0]) && is_ascii_alpha_bcp(parts[i][1]))
            return parts[i];
        if (parts[i].size() == 3 && is_ascii_digit_bcp(parts[i][0]) && is_ascii_digit_bcp(parts[i][1]) && is_ascii_digit_bcp(parts[i][2]))
            return parts[i];
    }
    return {};
}

std::u16string bcp47_extract_script(const std::u16string &norm)
{
    auto parts = bcp47_split_subtags(norm);
    if (parts.size() >= 2 && parts[1].size() == 4) {
        bool alpha = true;
        for (char16_t c : parts[1]) if (!is_ascii_alpha_bcp(c)) alpha = false;
        if (alpha) return parts[1];
    }
    return {};
}

} // anonymous namespace

static WINAPI HRESULT tt_Bcp47IsWellFormed(void *tag, BOOL *out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = FALSE;
    std::u16string raw, norm;
    if (!tag || !bcp47_read_hstr(tag, raw) || raw.empty()) return S_OK;
    *out = normalize_and_validate_bcp47(raw, norm) ? TRUE : FALSE;
    return S_OK;
}

static WINAPI HRESULT tt_Bcp47Normalize(void *tag, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    std::u16string raw, norm;
    if (!tag || !bcp47_read_hstr(tag, raw) || !normalize_and_validate_bcp47(raw, norm)) return E_INVALIDARG_;
    return bcp47_make_hstr(norm, out);
}

static WINAPI HRESULT tt_Bcp47FromLcid(DWORD lcid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    std::u16string tag;
    if (!bcp47_lcid_to_tag(lcid, tag)) return E_INVALIDARG_;
    return bcp47_make_hstr(tag, out);
}

static WINAPI HRESULT tt_Bcp47FromHkl(void *hkl, void **out)
{
    DWORD lcid = (DWORD)((uintptr_t)hkl & 0xFFFFu);
    if (!lcid) lcid = 0x0409;
    return tt_Bcp47FromLcid(lcid, out);
}

static void bcp47_minimize_tag(std::u16string &tag)
{
    /* Win11 Bcp47BufferFromLcid strips redundant default region for single-region languages (e.g. ja-JP -> ja). */
    static const struct { const char16_t *full; const char16_t *min; } kMin[] = {
        { u"ja-JP", u"ja" }, { u"ko-KR", u"ko" }, { u"th-TH", u"th" }, { u"vi-VN", u"vi" },
        { u"he-IL", u"he" }, { u"el-GR", u"el" }, { u"fi-FI", u"fi" }, { u"pl-PL", u"pl" },
        { u"cs-CZ", u"cs" }, { u"hu-HU", u"hu" }, { u"tr-TR", u"tr" }, { u"uk-UA", u"uk" },
        { u"bg-BG", u"bg" }, { u"sk-SK", u"sk" }, { u"sl-SI", u"sl" }, { u"et-EE", u"et" },
        { u"lv-LV", u"lv" }, { u"lt-LT", u"lt" }, { u"is-IS", u"is" }, { u"id-ID", u"id" },
        { u"da-DK", u"da" }, { u"ru-RU", u"ru" },
    };
    for (const auto &m : kMin) {
        if (tag == m.full) { tag = m.min; return; }
    }
}

static WINAPI HRESULT tt_Bcp47BufferFromLcid(DWORD lcid, WCHAR *buf, DWORD cchBuf)
{
    if (lcid == 0 || lcid == 0x7Fu || lcid == 0x1400u) return E_INVALIDARG_;
    DWORD saved_gle = tt_get_last_error();
    std::u16string tag;
    if (!bcp47_lcid_to_tag(lcid, tag)) return E_INVALIDARG_;
    tt_set_last_error(saved_gle);
    bcp47_minimize_tag(tag);
    if (cchBuf == 0 || cchBuf > 0x7FFFFFFFu /* STRSAFE_MAX_CCH */) return E_INVALIDARG_;
    DWORD to_write = (cchBuf <= (DWORD)tag.size()) ? cchBuf : (DWORD)(tag.size() + 1);
    if (!buf || !tt_mem_writable(buf, (size_t)to_write * sizeof(WCHAR))) return E_INVALIDARG_;
    size_t copy_n = (size_t)(to_write - 1);
    if (copy_n > 0) memcpy(buf, tag.data(), copy_n * sizeof(WCHAR));
    buf[copy_n] = 0;
    return (cchBuf <= (DWORD)tag.size()) ? E_NOT_SUFFICIENT_BUF_ : S_OK;
}

static WINAPI HRESULT tt_LcidFromBcp47(void *tag, DWORD *lcid)
{
    if (!lcid || !tt_mem_writable(lcid, sizeof(*lcid))) return E_POINTER;
    *lcid = 0;
    std::u16string raw, norm;
    if (!tag || !bcp47_read_hstr(tag, raw) || !normalize_and_validate_bcp47(raw, norm)) return E_INVALIDARG_;
    auto n2l = API_WEB("kernel32", "LocaleNameToLCID", DWORD (WINAPI *)(const WCHAR *, DWORD));
    if (n2l) {
        DWORD v = n2l((const WCHAR *)norm.c_str(), 0);
        if (v) { *lcid = v; return S_OK; }
    }
    if (norm == u"en-US" || norm == u"en") { *lcid = 0x0409; return S_OK; }
    if (norm == u"de-DE" || norm == u"de") { *lcid = 0x0407; return S_OK; }
    if (norm == u"fr-FR" || norm == u"fr") { *lcid = 0x040C; return S_OK; }
    if (norm == u"ja-JP" || norm == u"ja") { *lcid = 0x0411; return S_OK; }
    *lcid = 0x1000; /* LOCALE_CUSTOM_UNSPECIFIED */
    return S_OK;
}

static WINAPI BOOL tt_IsTransientLcid(DWORD lcid)
{
    return (lcid == 0x1000u || lcid == 0x0C00u || (lcid >= 0x2000u && lcid <= 0x4C00u && (lcid & 0x03FFu) == 0)) ? TRUE : FALSE;
}

static WINAPI HRESULT tt_Bcp47GetAbbreviation(void *tag, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    std::u16string raw, norm;
    if (!tag || !bcp47_read_hstr(tag, raw) || !normalize_and_validate_bcp47(raw, norm)) return E_INVALIDARG_;
    auto parts = bcp47_split_subtags(norm);
    std::u16string abbr = parts.empty() ? u"EN" : parts[0];
    for (char16_t &c : abbr) if (c >= 'a' && c <= 'z') c = (char16_t)(c - 'a' + 'A');
    return bcp47_make_hstr(abbr, out);
}

static WINAPI HRESULT tt_Bcp47GetIsoLanguageCode(void *tag, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    std::u16string raw, norm;
    if (!tag || !bcp47_read_hstr(tag, raw) || !normalize_and_validate_bcp47(raw, norm)) return E_INVALIDARG_;
    auto parts = bcp47_split_subtags(norm);
    return bcp47_make_hstr(parts.empty() ? std::u16string() : parts[0], out);
}

static WINAPI HRESULT tt_Bcp47GetIsoScriptCode(void *tag, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    std::u16string raw, norm;
    if (!tag || !bcp47_read_hstr(tag, raw) || !normalize_and_validate_bcp47(raw, norm)) return E_INVALIDARG_;
    std::u16string sc = bcp47_extract_script(norm);
    if (sc.empty()) sc = u"Latn";
    return bcp47_make_hstr(sc, out);
}

static WINAPI HRESULT tt_Bcp47GetUnIsoRegionCode(void *tag, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    std::u16string raw, norm;
    if (!tag || !bcp47_read_hstr(tag, raw) || !normalize_and_validate_bcp47(raw, norm)) return E_INVALIDARG_;
    return bcp47_make_hstr(bcp47_extract_region(norm), out);
}

static WINAPI HRESULT tt_GetUnIsoRegionCode(void *tag, void **out)
{
    return tt_Bcp47GetUnIsoRegionCode(tag, out);
}

static WINAPI HRESULT tt_Bcp47GetNeutralForm(void *tag, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    std::u16string raw, norm;
    if (!tag || !bcp47_read_hstr(tag, raw) || !normalize_and_validate_bcp47(raw, norm)) return E_INVALIDARG_;
    auto parts = bcp47_split_subtags(norm);
    std::u16string neutral = parts[0];
    std::u16string sc = bcp47_extract_script(norm);
    if (!sc.empty()) { neutral.push_back(u'-'); neutral.append(sc); }
    return bcp47_make_hstr(neutral, out);
}

static WINAPI HRESULT tt_Bcp47GetMuiForm(void *tag, void **out) { return tt_Bcp47Normalize(tag, out); }
static WINAPI HRESULT tt_Bcp47GetNlsForm(void *tag, void **out) { return tt_Bcp47Normalize(tag, out); }
static WINAPI HRESULT tt_Bcp47GetLanguageName(void *tag, void **out) { return tt_Bcp47Normalize(tag, out); }

static WINAPI HRESULT tt_Bcp47GetDirectionality(void *tag, DWORD *dir)
{
    if (!dir || !tt_mem_writable(dir, sizeof(*dir))) return E_POINTER;
    *dir = 0; /* LTR */
    std::u16string raw, norm;
    if (!tag || !bcp47_read_hstr(tag, raw) || !normalize_and_validate_bcp47(raw, norm)) return E_INVALIDARG_;
    auto parts = bcp47_split_subtags(norm);
    if (!parts.empty()) {
        const auto &l = parts[0];
        if (l == u"ar" || l == u"he" || l == u"fa" || l == u"ur" || l == u"yi" || l == u"ps" || l == u"sd" || l == u"ug" || l == u"dv" || l == u"syr")
            *dir = 1; /* RTL */
    }
    return S_OK;
}

static WINAPI HRESULT tt_Bcp47GetDistance(void *tag1, void *tag2, double *distance)
{
    if (!distance || !tt_mem_writable(distance, sizeof(*distance))) return E_POINTER;
    *distance = 1.0;
    std::u16string r1, r2, n1, n2;
    if (!tag1 || !tag2 || !bcp47_read_hstr(tag1, r1) || !bcp47_read_hstr(tag2, r2) ||
        !normalize_and_validate_bcp47(r1, n1) || !normalize_and_validate_bcp47(r2, n2))
        return E_INVALIDARG_;
    *distance = bcp47_tag_distance(n1, n2);
    return S_OK;
}

static WINAPI HRESULT tt_Bcp47FindClosestLanguage(void *target, void *candidates, WCHAR delim, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    std::u16string rt, nt, rc;
    if (!target || !candidates || !bcp47_read_hstr(target, rt) || !bcp47_read_hstr(candidates, rc) ||
        !normalize_and_validate_bcp47(rt, nt))
        return E_INVALIDARG_;
    char16_t sep = delim ? (char16_t)delim : u';';
    std::u16string best;
    double best_d = 2.0;
    size_t pos = 0;
    while (pos <= rc.size()) {
        size_t s = rc.find(sep, pos);
        size_t end = (s == std::u16string::npos) ? rc.size() : s;
        std::u16string item = rc.substr(pos, end - pos);
        std::u16string ni;
        if (normalize_and_validate_bcp47(item, ni)) {
            double d = bcp47_tag_distance(nt, ni);
            if (d < best_d) { best_d = d; best = ni; }
        }
        if (s == std::u16string::npos) break;
        pos = s + 1;
    }
    if (best.empty()) return E_INVALIDARG_;
    return bcp47_make_hstr(best, out);
}

static WINAPI HRESULT tt_Bcp47GetExtensionSingletons(void *tag, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    std::u16string raw, norm;
    if (!tag || !bcp47_read_hstr(tag, raw) || !normalize_and_validate_bcp47(raw, norm)) return E_INVALIDARG_;
    auto parts = bcp47_split_subtags(norm);
    std::u16string singletons;
    for (size_t i = 1; i < parts.size(); i++) {
        if (parts[i].size() == 1) singletons.push_back(parts[i][0]);
    }
    return bcp47_make_hstr(singletons, out);
}

static WINAPI HRESULT tt_Bcp47GetExtensionSubstring(void *tag, WCHAR singleton, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    std::u16string raw, norm;
    if (!tag || !bcp47_read_hstr(tag, raw) || !normalize_and_validate_bcp47(raw, norm)) return E_INVALIDARG_;
    char16_t key = (char16_t)singleton;
    if (key >= 'A' && key <= 'Z') key = (char16_t)(key - 'A' + 'a');
    auto parts = bcp47_split_subtags(norm);
    std::u16string res;
    bool in_ext = false;
    for (size_t i = 1; i < parts.size(); i++) {
        if (parts[i].size() == 1) {
            if (in_ext) break;
            if (parts[i][0] == key) in_ext = true;
            continue;
        }
        if (in_ext) {
            if (!res.empty()) res.push_back(u'-');
            res.append(parts[i]);
        }
    }
    return bcp47_make_hstr(res, out);
}

static WINAPI HRESULT tt_Bcp47FromCompactTagInternal(DWORD compact, void **out)
{
    return tt_Bcp47FromLcid(compact ? compact : 0x0409u, out);
}

static WINAPI HRESULT tt_CompactTagFromBcp47Internal(void *tag, DWORD *compact)
{
    return tt_LcidFromBcp47(tag, compact);
}

static WINAPI HRESULT tt_Bcp47GetSubtagMapInternal(void *tag, void **out)
{
    return tt_Bcp47Normalize(tag, out);
}

/* Override & profile state APIs */
static WINAPI HRESULT tt_ClearApplicationLanguageOverride(void)
{
    pthread_mutex_lock(&g_bcp47_lock); g_bcp47_app_override.clear(); pthread_mutex_unlock(&g_bcp47_lock);
    return S_OK;
}
static WINAPI HRESULT tt_GetApplicationLanguageOverride(void **out)
{
    pthread_mutex_lock(&g_bcp47_lock); std::u16string s = g_bcp47_app_override; pthread_mutex_unlock(&g_bcp47_lock);
    return bcp47_make_hstr(s, out);
}
static WINAPI HRESULT tt_SetApplicationLanguageOverride(void *tag)
{
    std::u16string raw, norm;
    if (!tag || !bcp47_read_hstr(tag, raw)) return E_INVALIDARG_;
    if (raw.empty()) return tt_ClearApplicationLanguageOverride();
    if (!normalize_and_validate_bcp47(raw, norm)) return E_INVALIDARG_;
    pthread_mutex_lock(&g_bcp47_lock); g_bcp47_app_override = std::move(norm); pthread_mutex_unlock(&g_bcp47_lock);
    return S_OK;
}

static WINAPI HRESULT tt_ClearApplicationManifestLanguages(void)
{
    pthread_mutex_lock(&g_bcp47_lock); g_bcp47_app_manifest.clear(); pthread_mutex_unlock(&g_bcp47_lock);
    return S_OK;
}
static WINAPI HRESULT tt_GetApplicationManifestLanguages(WCHAR delim, void **out)
{
    (void)delim;
    pthread_mutex_lock(&g_bcp47_lock); std::u16string s = g_bcp47_app_manifest; pthread_mutex_unlock(&g_bcp47_lock);
    if (s.empty()) s = u"en-US";
    return bcp47_make_hstr(s, out);
}
static WINAPI HRESULT tt_SetApplicationManifestLanguages(void *langs)
{
    std::u16string raw;
    if (!langs || !bcp47_read_hstr(langs, raw)) return E_INVALIDARG_;
    pthread_mutex_lock(&g_bcp47_lock); g_bcp47_app_manifest = std::move(raw); pthread_mutex_unlock(&g_bcp47_lock);
    return S_OK;
}

static WINAPI HRESULT tt_GetApplicationLanguages(WCHAR delim, void **out)
{
    pthread_mutex_lock(&g_bcp47_lock);
    std::u16string s = !g_bcp47_app_override.empty() ? g_bcp47_app_override : g_bcp47_app_manifest;
    pthread_mutex_unlock(&g_bcp47_lock);
    if (!s.empty()) return bcp47_make_hstr(s, out);
    return tt_GetUserLanguages(delim, out);
}

static WINAPI HRESULT tt_ClearHttpAcceptLanguageOptOut(void)
{
    pthread_mutex_lock(&g_bcp47_lock); g_bcp47_http_opt_out = false; pthread_mutex_unlock(&g_bcp47_lock);
    return S_OK;
}
static WINAPI HRESULT tt_GetHttpAcceptLanguageOptOut(BOOL *out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    pthread_mutex_lock(&g_bcp47_lock); bool v = g_bcp47_http_opt_out; pthread_mutex_unlock(&g_bcp47_lock);
    *out = v ? TRUE : FALSE;
    return S_OK;
}
static WINAPI HRESULT tt_SetHttpAcceptLanguageOptOut(BOOL val)
{
    pthread_mutex_lock(&g_bcp47_lock); g_bcp47_http_opt_out = (val != 0); pthread_mutex_unlock(&g_bcp47_lock);
    return S_OK;
}

static WINAPI HRESULT tt_ClearUserDisplayLanguageOverride(void)
{
    pthread_mutex_lock(&g_bcp47_lock); g_bcp47_user_disp_override.clear(); pthread_mutex_unlock(&g_bcp47_lock);
    return S_OK;
}
static WINAPI HRESULT tt_GetUserDisplayLanguageOverride(void **out)
{
    pthread_mutex_lock(&g_bcp47_lock); std::u16string s = g_bcp47_user_disp_override; pthread_mutex_unlock(&g_bcp47_lock);
    return bcp47_make_hstr(s, out);
}
static WINAPI HRESULT tt_SetUserDisplayLanguageOverride(void *tag)
{
    std::u16string raw, norm;
    if (!tag || !bcp47_read_hstr(tag, raw)) return E_INVALIDARG_;
    if (raw.empty()) return tt_ClearUserDisplayLanguageOverride();
    if (!normalize_and_validate_bcp47(raw, norm)) return E_INVALIDARG_;
    pthread_mutex_lock(&g_bcp47_lock); g_bcp47_user_disp_override = std::move(norm); pthread_mutex_unlock(&g_bcp47_lock);
    return S_OK;
}

static WINAPI HRESULT tt_ClearUserLocaleFromLanguageProfileOptOut(void)
{
    pthread_mutex_lock(&g_bcp47_lock); g_bcp47_locale_opt_out = false; pthread_mutex_unlock(&g_bcp47_lock);
    return S_OK;
}
static WINAPI HRESULT tt_GetUserLocaleFromLanguageProfileOptOut(BOOL *out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    pthread_mutex_lock(&g_bcp47_lock); bool v = g_bcp47_locale_opt_out; pthread_mutex_unlock(&g_bcp47_lock);
    *out = v ? TRUE : FALSE;
    return S_OK;
}
static WINAPI HRESULT tt_SetUserLocaleFromLanguageProfileOptOut(BOOL val)
{
    pthread_mutex_lock(&g_bcp47_lock); g_bcp47_locale_opt_out = (val != 0); pthread_mutex_unlock(&g_bcp47_lock);
    return S_OK;
}

static WINAPI HRESULT tt_GetStartingUserDisplayLanguage(void **out)
{
    pthread_mutex_lock(&g_bcp47_lock); std::u16string s = g_bcp47_starting_disp; pthread_mutex_unlock(&g_bcp47_lock);
    return bcp47_make_hstr(s, out);
}
static WINAPI HRESULT tt_SetStartingUserDisplayLanguage(void *tag)
{
    std::u16string raw, norm;
    if (!tag || !bcp47_read_hstr(tag, raw) || !normalize_and_validate_bcp47(raw, norm)) return E_INVALIDARG_;
    pthread_mutex_lock(&g_bcp47_lock); g_bcp47_starting_disp = std::move(norm); pthread_mutex_unlock(&g_bcp47_lock);
    return S_OK;
}
static WINAPI HRESULT tt_GetPendingUserDisplayLanguage(void **out)
{
    pthread_mutex_lock(&g_bcp47_lock);
    std::u16string s = !g_bcp47_user_disp_override.empty() ? g_bcp47_user_disp_override : g_bcp47_starting_disp;
    pthread_mutex_unlock(&g_bcp47_lock);
    return bcp47_make_hstr(s, out);
}
static WINAPI HRESULT tt_SetPreviousUserDisplayLanguages(void *langs)
{
    std::u16string raw;
    if (langs && !bcp47_read_hstr(langs, raw)) return E_INVALIDARG_;
    pthread_mutex_lock(&g_bcp47_lock); g_bcp47_prev_disp = std::move(raw); pthread_mutex_unlock(&g_bcp47_lock);
    return S_OK;
}

static WINAPI HRESULT tt_GetUserLanguagesForUser(void *user_sid, WCHAR delim, void **out)
{
    (void)user_sid;
    return tt_GetUserLanguages(delim, out);
}
static WINAPI HRESULT tt_GetUserLanguagesForAllUsers(WCHAR delim, void **out)
{
    return tt_GetUserLanguages(delim, out);
}
static WINAPI HRESULT tt_GetDisplayLanguagesForAllUsers(WCHAR delim, void **out)
{
    return tt_GetUserLanguages(delim, out);
}
static WINAPI HRESULT tt_AppendUserLanguages(void *langs)
{
    std::u16string raw;
    if (!langs || !bcp47_read_hstr(langs, raw)) return E_INVALIDARG_;
    pthread_mutex_lock(&g_bcp47_lock);
    if (g_bcp47_user_langs_custom.empty()) {
        g_bcp47_user_langs_custom = std::move(raw);
    } else {
        size_t need = 0;
        if (__builtin_add_overflow(g_bcp47_user_langs_custom.size(), (size_t)1u, &need) ||
            __builtin_add_overflow(need, raw.size(), &need) ||
            !tt::try_str_reserve(g_bcp47_user_langs_custom, need)) {
            pthread_mutex_unlock(&g_bcp47_lock);
            return E_OUTOFMEMORY_;
        }
        g_bcp47_user_langs_custom.push_back(u';');
        g_bcp47_user_langs_custom.append(raw);
    }
    pthread_mutex_unlock(&g_bcp47_lock);
    return S_OK;
}
static WINAPI HRESULT tt_AppendUserLanguageInternal(void *lang, DWORD flags)
{
    (void)flags;
    return tt_AppendUserLanguages(lang);
}
static WINAPI HRESULT tt_SetUserLanguagesInternal(void *langs, DWORD flags)
{
    (void)flags;
    std::u16string raw;
    if (langs && !bcp47_read_hstr(langs, raw)) return E_INVALIDARG_;
    pthread_mutex_lock(&g_bcp47_lock); g_bcp47_user_langs_custom = std::move(raw); pthread_mutex_unlock(&g_bcp47_lock);
    return S_OK;
}
static WINAPI HRESULT tt_SetUserLanguagesInternalCore(void *langs, DWORD flags, void *reserved)
{
    (void)reserved;
    return tt_SetUserLanguagesInternal(langs, flags);
}

static WINAPI HRESULT tt_GetAppropriateUserLocaleForUserLanguages(void **out)
{
    return bcp47_make_hstr(bcp47_default_user_lang(), out);
}
static WINAPI HRESULT tt_GetAppropriateUserPreferredAndDisplayLanguagesForUser(void *user_sid, WCHAR delim, void **out)
{
    (void)user_sid;
    return tt_GetUserLanguages(delim, out);
}
static WINAPI HRESULT tt_GetClosestMatchingUserLanguage(void *candidates, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    std::u16string rc;
    if (!candidates || !bcp47_read_hstr(candidates, rc)) return E_INVALIDARG_;

    std::vector<std::u16string> cand_tags;
    for (size_t pos = 0; pos <= rc.size(); ) {
        size_t s = rc.find(u';', pos);
        size_t end = (s == std::u16string::npos) ? rc.size() : s;
        std::u16string ni;
        if (normalize_and_validate_bcp47(rc.substr(pos, end - pos), ni))
            cand_tags.push_back(std::move(ni));
        if (s == std::u16string::npos) break;
        pos = s + 1;
    }

    std::u16string user_list;
    {
        pthread_mutex_lock(&g_bcp47_lock);
        if (!tt::try_str_reserve(user_list, g_bcp47_user_langs_custom.size())) {
            pthread_mutex_unlock(&g_bcp47_lock);
            return E_OUTOFMEMORY_;
        }
        user_list = g_bcp47_user_langs_custom;
        pthread_mutex_unlock(&g_bcp47_lock);
    }
    if (user_list.empty()) {
        void *user_h = nullptr;
        if (tt_GetUserLanguages(u';', &user_h) == S_OK && user_h) {
            bcp47_read_hstr(user_h, user_list);
            auto del = API_WEB("combase", "WindowsDeleteString", HRESULT (WINAPI *)(void *));
            if (del) del(user_h);
        }
    }

    std::u16string best;
    double best_d = 2.0;
    for (size_t pos = 0; pos <= user_list.size(); ) {
        size_t s = user_list.find(u';', pos);
        size_t end = (s == std::u16string::npos) ? user_list.size() : s;
        std::u16string nu;
        if (normalize_and_validate_bcp47(user_list.substr(pos, end - pos), nu)) {
            for (const auto &nc : cand_tags) {
                double d = bcp47_tag_distance(nu, nc);
                if (d < best_d) { best_d = d; best = nc; }
            }
        }
        if (s == std::u16string::npos) break;
        pos = s + 1;
    }

    if (best.empty()) return bcp47_make_hstr(bcp47_default_user_lang(), out);
    return bcp47_make_hstr(best, out);
}
static WINAPI HRESULT tt_GetRelevantLocalesFromLanguageTags(void *tags, WCHAR delim, void **out)
{
    (void)delim;
    std::u16string raw;
    if (!tags || !bcp47_read_hstr(tags, raw) || raw.empty()) return bcp47_make_hstr(bcp47_default_user_lang(), out);
    return bcp47_make_hstr(raw, out);
}
static WINAPI HRESULT tt_GetSerializedUserLanguageProfile(void **out)
{
    return bcp47_make_hstr(bcp47_default_user_lang(), out);
}
static WINAPI HRESULT tt_GetSerializedUserLanguagesForUser(void *user_sid, void **out)
{
    (void)user_sid;
    return bcp47_make_hstr(bcp47_default_user_lang(), out);
}
static WINAPI HRESULT tt_LanguageListAsMuiForm(void *langs, WCHAR delim, void **out)
{
    (void)delim;
    std::u16string raw;
    if (!langs || !bcp47_read_hstr(langs, raw)) return E_INVALIDARG_;
    return bcp47_make_hstr(raw, out);
}
static WINAPI HRESULT tt_ResolveLanguages(void *preferred, void *available, WCHAR delim, void **out)
{
    (void)available; (void)delim;
    std::u16string raw;
    if (preferred && bcp47_read_hstr(preferred, raw) && !raw.empty())
        return bcp47_make_hstr(raw, out);
    return bcp47_make_hstr(bcp47_default_user_lang(), out);
}

static std::unordered_map<std::u16string, std::vector<std::u16string>> g_bcp47_lang_inputs;

static bool bcp47_eq_ascii_ci(const std::u16string &a, const std::u16string &b) noexcept
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        char16_t ca = a[i], cb = b[i];
        if (ca >= u'A' && ca <= u'Z') ca = (char16_t)(ca + 32);
        if (cb >= u'A' && cb <= u'Z') cb = (char16_t)(cb + 32);
        if (ca != cb) return false;
    }
    return true;
}

static std::u16string bcp47_lower_ascii(const std::u16string &s)
{
    std::u16string o = s;
    for (char16_t &c : o) if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
    return o;
}

static std::vector<std::u16string> bcp47_split_methods(const std::u16string &raw)
{
    std::vector<std::u16string> out;
    for (size_t pos = 0; pos <= raw.size(); ) {
        size_t sep = raw.find(u';', pos);
        size_t end = (sep == std::u16string::npos) ? raw.size() : sep;
        if (end > pos) {
            std::u16string tok = raw.substr(pos, end - pos);
            std::u16string low = bcp47_lower_ascii(tok);
            bool dup = false;
            for (const auto &ex : out) {
                if (bcp47_lower_ascii(ex) == low) { dup = true; break; }
            }
            if (!dup) out.push_back(std::move(tok));
        }
        if (sep == std::u16string::npos) break;
        pos = sep + 1;
    }
    return out;
}

static WINAPI HRESULT tt_GetUserLanguageInputMethods(void *lang, WCHAR delim, void **out)
{
    std::u16string raw, norm;
    if (lang && !bcp47_read_hstr(lang, raw)) return E_INVALIDARG_;
    std::u16string res = u"0409:00000409";
    if (!raw.empty() && normalize_and_validate_bcp47(raw, norm)) {
        std::u16string key = bcp47_lower_ascii(norm);
        pthread_mutex_lock(&g_bcp47_lock);
        auto it = g_bcp47_lang_inputs.find(key);
        if (it != g_bcp47_lang_inputs.end()) {
            size_t need = 0;
            for (size_t i = 0; i < it->second.size(); i++) {
                if ((i && __builtin_add_overflow(need, (size_t)1u, &need)) ||
                    __builtin_add_overflow(need, it->second[i].size(), &need)) {
                    pthread_mutex_unlock(&g_bcp47_lock);
                    return E_OUTOFMEMORY_;
                }
            }
            res.clear();
            if (!tt::try_str_reserve(res, need)) {
                pthread_mutex_unlock(&g_bcp47_lock);
                return E_OUTOFMEMORY_;
            }
            char16_t d = delim ? (char16_t)delim : u';';
            for (size_t i = 0; i < it->second.size(); i++) {
                if (i) res.push_back(d);
                res.append(it->second[i]);
            }
        }
        pthread_mutex_unlock(&g_bcp47_lock);
    }
    return bcp47_make_hstr(res, out);
}
static WINAPI HRESULT tt_GetUserLanguageInputMethodsForUser(void *user_sid, void *lang, WCHAR delim, void **out)
{
    (void)user_sid;
    return tt_GetUserLanguageInputMethods(lang, delim, out);
}
static WINAPI HRESULT tt_SetUserLanguageInputMethods(void *lang, void *methods)
{
    std::u16string raw_lang, norm_lang, raw_methods;
    if (!lang || !bcp47_read_hstr(lang, raw_lang) || !normalize_and_validate_bcp47(raw_lang, norm_lang))
        return E_INVALIDARG_;
    if (methods && !bcp47_read_hstr(methods, raw_methods))
        return E_INVALIDARG_;
    std::u16string key = bcp47_lower_ascii(norm_lang);
    auto list = bcp47_split_methods(raw_methods);
    pthread_mutex_lock(&g_bcp47_lock);
    auto it = g_bcp47_lang_inputs.find(key);
    if (it != g_bcp47_lang_inputs.end()) {
        it->second = std::move(list);
    } else {
        if (!tt::try_hash_insert_probe(g_bcp47_lang_inputs)) {
            pthread_mutex_unlock(&g_bcp47_lock);
            return E_OUTOFMEMORY_;
        }
        g_bcp47_lang_inputs.emplace(std::move(key), std::move(list));
    }
    pthread_mutex_unlock(&g_bcp47_lock);
    return S_OK;
}
static WINAPI HRESULT tt_AppendUserLanguageInputMethods(void *lang, void *methods)
{
    std::u16string raw_lang, norm_lang, raw_methods;
    if (!lang || !bcp47_read_hstr(lang, raw_lang) || !normalize_and_validate_bcp47(raw_lang, norm_lang))
        return E_INVALIDARG_;
    if (!methods || !bcp47_read_hstr(methods, raw_methods) || raw_methods.empty())
        return E_INVALIDARG_;
    auto add = bcp47_split_methods(raw_methods);
    if (add.empty()) return E_INVALIDARG_;
    std::u16string key = bcp47_lower_ascii(norm_lang);
    pthread_mutex_lock(&g_bcp47_lock);
    auto it = g_bcp47_lang_inputs.find(key);
    if (it == g_bcp47_lang_inputs.end()) {
        if (!tt::try_hash_insert_probe(g_bcp47_lang_inputs)) {
            pthread_mutex_unlock(&g_bcp47_lock);
            return E_OUTOFMEMORY_;
        }
        g_bcp47_lang_inputs.emplace(std::move(key), std::move(add));
    } else {
        auto &vec = it->second;
        size_t to_add = 0;
        for (const auto &m : add) {
            bool exists = false;
            for (const auto &ex : vec) {
                if (bcp47_eq_ascii_ci(ex, m)) { exists = true; break; }
            }
            if (!exists) to_add++;
        }
        size_t need = 0;
        if (to_add > 0 && (__builtin_add_overflow(vec.size(), to_add, &need) || !tt::try_vec_grow(vec, need))) {
            pthread_mutex_unlock(&g_bcp47_lock);
            return E_OUTOFMEMORY_;
        }
        for (auto &m : add) {
            bool exists = false;
            for (const auto &ex : vec) {
                if (bcp47_eq_ascii_ci(ex, m)) { exists = true; break; }
            }
            if (!exists) vec.push_back(std::move(m));
        }
    }
    pthread_mutex_unlock(&g_bcp47_lock);
    return S_OK;
}
static WINAPI HRESULT tt_RemoveUserLanguageInputMethods(void *lang, void *methods)
{
    std::u16string raw_lang, norm_lang, raw_methods;
    if (!lang || !bcp47_read_hstr(lang, raw_lang) || !normalize_and_validate_bcp47(raw_lang, norm_lang))
        return E_INVALIDARG_;
    if (!methods || !bcp47_read_hstr(methods, raw_methods) || raw_methods.empty())
        return E_INVALIDARG_;
    auto rem = bcp47_split_methods(raw_methods);
    std::u16string key = bcp47_lower_ascii(norm_lang);
    pthread_mutex_lock(&g_bcp47_lock);
    auto it = g_bcp47_lang_inputs.find(key);
    if (it != g_bcp47_lang_inputs.end()) {
        auto &vec = it->second;
        vec.erase(std::remove_if(vec.begin(), vec.end(), [&](const std::u16string &cur) {
            for (const auto &r : rem) if (bcp47_eq_ascii_ci(r, cur)) return true;
            return false;
        }), vec.end());
    }
    pthread_mutex_unlock(&g_bcp47_lock);
    return S_OK;
}
static WINAPI HRESULT tt_RemoveInputsForAllLanguagesInternal(void)
{
    pthread_mutex_lock(&g_bcp47_lock);
    g_bcp47_lang_inputs.clear();
    g_bcp47_input_override.clear();
    pthread_mutex_unlock(&g_bcp47_lock);
    return S_OK;
}
static WINAPI HRESULT tt_GetInputMethodOverrideForUser(void *user_sid, void **out)
{
    (void)user_sid;
    std::u16string s;
    pthread_mutex_lock(&g_bcp47_lock);
    if (!tt::try_str_reserve(s, g_bcp47_input_override.size())) {
        pthread_mutex_unlock(&g_bcp47_lock);
        return E_OUTOFMEMORY_;
    }
    s = g_bcp47_input_override;
    pthread_mutex_unlock(&g_bcp47_lock);
    return bcp47_make_hstr(s, out);
}
static WINAPI HRESULT tt_SetInputMethodOverride(void *method)
{
    std::u16string raw;
    if (method && !bcp47_read_hstr(method, raw)) return E_INVALIDARG_;
    pthread_mutex_lock(&g_bcp47_lock); g_bcp47_input_override = std::move(raw); pthread_mutex_unlock(&g_bcp47_lock);
    return S_OK;
}

static WINAPI HRESULT tt_bcp47_DllGetActivationFactory(void *classid, void **factory)
{
    (void)classid;
    if (!factory || !tt_mem_writable(factory, sizeof(*factory))) return E_POINTER;
    *factory = nullptr;
    return (HRESULT)0x80040111 /* CLASS_E_CLASSNOTAVAILABLE */;
}

TT_EXPORTS("bcp47langs", bcp47langs,
    TT_X(GetUnIsoRegionCode),
    TT_X(AppendUserLanguageInputMethods),
    TT_X(AppendUserLanguageInternal),
    TT_X(AppendUserLanguages),
    TT_X(Bcp47BufferFromLcid),
    TT_X(Bcp47FindClosestLanguage),
    TT_X(Bcp47FromCompactTagInternal),
    TT_X(Bcp47FromHkl),
    TT_X(Bcp47FromLcid),
    TT_X(Bcp47GetAbbreviation),
    TT_X(Bcp47GetDirectionality),
    TT_X(Bcp47GetDistance),
    TT_X(Bcp47GetExtensionSingletons),
    TT_X(Bcp47GetExtensionSubstring),
    TT_X(Bcp47GetIsoLanguageCode),
    TT_X(Bcp47GetIsoScriptCode),
    TT_X(Bcp47GetLanguageName),
    TT_X(Bcp47GetMuiForm),
    TT_X(Bcp47GetNeutralForm),
    TT_X(Bcp47GetNlsForm),
    TT_X(Bcp47GetSubtagMapInternal),
    TT_X(Bcp47GetUnIsoRegionCode),
    TT_X(Bcp47IsWellFormed),
    TT_X(Bcp47Normalize),
    TT_X(ClearApplicationLanguageOverride),
    TT_X(ClearApplicationManifestLanguages),
    TT_X(ClearHttpAcceptLanguageOptOut),
    TT_X(ClearUserDisplayLanguageOverride),
    TT_X(ClearUserLocaleFromLanguageProfileOptOut),
    TT_X(CompactTagFromBcp47Internal),
    TT_X(GetApplicationLanguageOverride),
    TT_X(GetApplicationLanguages),
    TT_X(GetApplicationManifestLanguages),
    TT_X(GetAppropriateUserLocaleForUserLanguages),
    TT_X(GetAppropriateUserPreferredAndDisplayLanguagesForUser),
    TT_X(GetClosestMatchingUserLanguage),
    TT_X(GetDisplayLanguagesForAllUsers),
    TT_X(GetFontFallbackLanguageList),
    TT_X(GetHttpAcceptLanguageOptOut),
    TT_X(GetInputMethodOverrideForUser),
    TT_X(GetPendingUserDisplayLanguage),
    TT_X(GetRelevantLocalesFromLanguageTags),
    TT_X(GetSerializedUserLanguageProfile),
    TT_X(GetSerializedUserLanguagesForUser),
    TT_X(GetStartingUserDisplayLanguage),
    TT_X(GetUserDisplayLanguageOverride),
    TT_X(GetUserLanguageInputMethods),
    TT_X(GetUserLanguageInputMethodsForUser),
    TT_X(GetUserLanguages),
    TT_X(GetUserLanguagesForAllUsers),
    TT_X(GetUserLanguagesForUser),
    TT_X(GetUserLocaleFromLanguageProfileOptOut),
    TT_X(IsTransientLcid),
    TT_X(LanguageListAsMuiForm),
    TT_X(LcidFromBcp47),
    TT_X(RemoveInputsForAllLanguagesInternal),
    TT_X(RemoveUserLanguageInputMethods),
    TT_X(ResolveLanguages),
    TT_X(SetApplicationLanguageOverride),
    TT_X(SetApplicationManifestLanguages),
    TT_X(SetHttpAcceptLanguageOptOut),
    TT_X(SetInputMethodOverride),
    TT_X(SetPreviousUserDisplayLanguages),
    TT_X(SetStartingUserDisplayLanguage),
    TT_X(SetUserDisplayLanguageOverride),
    TT_X(SetUserLanguageInputMethods),
    TT_X(SetUserLanguagesInternal),
    TT_X(SetUserLanguagesInternalCore),
    TT_X(SetUserLocaleFromLanguageProfileOptOut),
    { "DllGetActivationFactory", (void *)tt_bcp47_DllGetActivationFactory },
    { "DllGetClassObject", (void *)tt_web_DllGetClassObject_none })

/* ================================================================== scrrun.dll export (1) */

static WINAPI HRESULT tt_DoOpenPipeStream(HANDLE pipe, LONG mode, ITextStream_sr **ret)
{
    if (!ret || !tt_mem_writable(ret, sizeof(ITextStream_sr *)) || !tt_poke_zero(ret, sizeof(ITextStream_sr *))) return E_POINTER;
    if (!pipe || pipe == (HANDLE)(LONG_PTR)-1) return E_INVALIDARG_;
    if (mode != 1 && mode != 2 && mode != 8) return E_INVALIDARG_;
    ITextStream_sr *obj = new (std::nothrow) PipeTextStreamObj(pipe, mode);
    if (!obj) return E_OUTOFMEMORY_;
    if (!tt_probe_poke_copy(ret, &obj, sizeof obj)) { obj->Release(); return E_POINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_scrrun_DllCanUnloadNow()
{
    return __atomic_load_n(&g_scrrun_locks, __ATOMIC_ACQUIRE) == 0 ? S_OK : S_FALSE;
}

TT_EXPORTS("scrrun", scrrun,
    TT_X(DoOpenPipeStream),
    { "DllCanUnloadNow", (void *)tt_scrrun_DllCanUnloadNow })
