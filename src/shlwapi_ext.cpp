/*
 * Extended shlwapi exports (Topic 443):
 *   - MUI module loader: MLLoadLibraryA/W, MLFreeLibrary, MLBuildResURLA/W, MLGetUILanguage,
 *     MLIsMLHInstance, MLSetMLHInstance, MLClearMLHInstance
 *   - Broadcast & palette/color: SHSendMessageBroadcastA/W, SHCreateShellPalette, SHGetInverseCMAP
 *   - Streams & COM/property bags: SHCreateStreamWrapper, SHSkipJunction, SHGetViewStatePropertyBag,
 *     SHCreatePropertyBagOnRegKey, SHCreatePropertyBagOnMemory, SHLoadFromPropertyBag,
 *     SHCoCreateInstanceAC, SHPinDllOfCLSID
 *   - Registry/template & shell helpers: SHRegisterValidateTemplate, SHLoadRegUIStringW,
 *     SHAboutInfoA/W, SHTruncateString, SHGetCurColorRes, SHWaitForSendMessageThread,
 *     SHDefWindowProc, SHSetTimerQueueTimer, the #258-#265 wait/timer-queue wrappers,
 *     CreateAllAccessSecurityAttributes,
 *     SHChangeNotifyWrap, SHFlushSFCacheWrap, SHGetWebFolderFilePathA/W, FixSlashesAndColonW,
 *     SHGetMachineInfo, SHGetAppCompatFlags, ZoneComputePaneSize, SHSetDefaultDialogFont,
 *     SHRemoveDefaultDialogFont, StopWatch* / GetPerfTime, DllGetVersion
 */
#include "shlwapi_int.h"
#include "fingerprint.h"
#include "istream.h"
#include "util/istream_read.h"
#include "oleauto.h"
#include "com_moniker.h"
#include "util/guest_probe.h"
#include "util/com_slots.h"
#include "util/com_box.h"
#include "util/guest_copy.h"
#include "util/guest_array.h"
#include "util/call_refs.h"
#include "util/unwind_undo.h"
#include "util/com_alloc.h"
#include "util/fnv1a.h"
#include "util/k32_alloc.h"
#include "util/live_com.h"
#include "util/oleaut_decl.h"
#include "util/stream_copy.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <atomic>
#include <cstring>
#include <map>
#include <memory>
#include <pthread.h>
#include <string>
#include <unordered_map>
#include <vector>
#include <new>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

using namespace shl;
using HKEY = HANDLE;
using HGDIOBJ = HANDLE;
#define W_(s) ((const WCHAR *)u##s)

/* COM interfaces at non-anonymous scope so GCC never devirtualizes calls onto guest objects. */
namespace shl_ext {

TT_GUID(IID_IPropertyBag, 0x55272a00, 0x42cb, 0x11ce, 0x81, 0x35, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51);
TT_GUID(IID_IPersistPropertyBag, 0x37d84f60, 0x42cb, 0x11ce, 0x81, 0x35, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51);
TT_GUID(IID_IPropertyBag2, 0x22f55882, 0x280b, 0x11d0, 0xa8, 0xa9, 0x00, 0xa0, 0xc9, 0x0c, 0x20, 0x04);
TT_GUID(IID_IPersist, 0x0000010c, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ISequentialStream, 0x0c733a30, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);

struct IPropertyBag_ : tt::IUnknown {
    virtual HRESULT WINAPI Read(const WCHAR *pszPropName, VARIANT *pVar, void *pErrorLog) = 0;
    virtual HRESULT WINAPI Write(const WCHAR *pszPropName, VARIANT *pVar) = 0;
};

struct IPersistPropertyBag_ : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI InitNew() = 0;
    virtual HRESULT WINAPI Load(IPropertyBag_ *pPropBag, void *pErrorLog) = 0;
    virtual HRESULT WINAPI Save(IPropertyBag_ *pPropBag, BOOL fClearDirty, BOOL fSaveAllProperties) = 0;
};

struct IPersist_ : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
};

} // namespace shl_ext

namespace {

using shl_ext::IPropertyBag_;
using shl_ext::IPersistPropertyBag_;
using shl_ext::IPersist_;

constexpr HRESULT STG_E_INVALIDFUNCTION_ = (HRESULT)0x80030001;
constexpr HRESULT STG_E_ACCESSDENIED_    = (HRESULT)0x80030005;
constexpr HRESULT STG_E_INVALIDPOINTER_  = (HRESULT)0x80030009;
constexpr HRESULT E_ACCESSDENIED_        = (HRESULT)0x80070005;
constexpr DWORD STGM_WRITE_     = 0x00000001;
constexpr DWORD STGM_READWRITE_ = 0x00000002;
constexpr DWORD STGM_CREATE_    = 0x00001000;

constexpr DWORD HKEY_CLASSES_ROOT_  = 0x80000000u;
constexpr DWORD HKEY_CURRENT_USER_  = 0x80000001u;
constexpr DWORD HKEY_LOCAL_MACHINE_ = 0x80000002u;
constexpr DWORD KEY_READ_           = 0x00020019u;
constexpr DWORD KEY_WRITE_          = 0x00020006u;
constexpr DWORD KEY_ALL_ACCESS_     = 0x000F003Fu;
constexpr DWORD REG_SZ_             = 1;
constexpr DWORD REG_EXPAND_SZ_      = 2;
constexpr DWORD REG_BINARY_         = 3;
constexpr DWORD REG_DWORD_          = 4;
constexpr DWORD REG_QWORD_          = 11;

constexpr DWORD SHRVT_REGISTER_        = 0x00000001u;
constexpr DWORD SHRVT_VALIDATE_        = 0x00000002u;
constexpr DWORD SHRVT_PROMPTUSER_      = 0x00000004u;
constexpr DWORD SHRVT_REGISTERIFEMPTY_ = 0x00000008u;
constexpr DWORD SHRVT_ALLOWINTRANET_   = 0x00000010u;
constexpr DWORD SHRVT_VALID_           = 0x0000001Fu;

constexpr DWORD SHGVSPB_ALLUSERS_ = 0x00000002u;

inline HRESULT hr_from_win32(DWORD e)
{
    return e ? (HRESULT)((e & 0xFFFFu) | 0x80070000u) : S_OK;
}

inline HRESULT hr_last_err()
{
    DWORD e = tt_get_last_error();
    return e ? hr_from_win32(e) : E_FAIL;
}

#define K32(name, ret, ...) SHL_API("kernel32", name, ret __VA_OPT__(,) __VA_ARGS__)
#define U32(name, ret, ...) SHL_API("user32", name, ret __VA_OPT__(,) __VA_ARGS__)
#define GDI(name, ret, ...) SHL_API("gdi32", name, ret __VA_OPT__(,) __VA_ARGS__)
#define ADV(name, ret, ...) SHL_API("advapi32", name, ret __VA_OPT__(,) __VA_ARGS__)
#define OLE(name, ret, ...) SHL_API("ole32", name, ret __VA_OPT__(,) __VA_ARGS__)
#define SH32(name, ret, ...) SHL_API("shell32", name, ret __VA_OPT__(,) __VA_ARGS__)

/* Safe guest string copy helpers using unbounded tt_peek_guest_* */
bool read_guest_wstr(const WCHAR *s, wstr &out)
{
    std::u16string tmp;
    if (!tt_peek_guest_wstr(s, tmp)) { out.clear(); return false; }
    if (!tt::try_str_reserve(out, tmp.size())) { out.clear(); return false; }
    out.assign(reinterpret_cast<const WCHAR *>(tmp.data()), tmp.size());
    return true;
}

bool read_guest_astr(const char *s, std::string &out)
{
    return tt_peek_guest_astr(s, out);
}

wstr wlower(const wstr &s)
{
    wstr r = s;
    for (WCHAR &c : r) c = lwc(c);
    return r;
}

wstr expand_env_w(const wstr &in)
{
    if (in.empty() || in.find(u'%') == wstr::npos) return in;
    auto gev = K32(GetEnvironmentVariableW, DWORD, const WCHAR *, WCHAR *, DWORD);
    wstr out;
    if (!tt::try_str_reserve(out, in.size())) return in;
    DWORD saved_err = tt_get_last_error();
    auto grow = [&](size_t add) {
        size_t want = 0;
        return tt::checked_add(out.size(), add, &want) && tt::try_str_reserve(out, want);
    };
    size_t i = 0, n = in.size();
    while (i < n) {
        if (in[i] != u'%') {
            size_t j = i + 1;
            while (j < n && in[j] != u'%') j++;
            if (!grow(j - i)) { tt_set_last_error(saved_err); return in; }
            out.append(in, i, j - i);
            i = j;
            continue;
        }
        size_t j = i + 1;
        while (j < n && in[j] != u'%') j++;
        if (j >= n) {
            if (!grow(n - i)) { tt_set_last_error(saved_err); return in; }
            out.append(in, i, n - i);
            break;
        }
        if (j > i + 1) {
            wstr name;
            if (!tt::try_str_reserve(name, j - i - 1)) { tt_set_last_error(saved_err); return in; }
            name.assign(in, i + 1, j - i - 1);
            DWORD need = gev(name.c_str(), nullptr, 0);
            if (need > 0) {
                wstr val;
                DWORD got = 0, err = 0;
                bool found = false;
                for (int tries = 0; tries < 4 && need > 0; tries++) {
                    if (!tt::try_str_reset_resize(val, need)) { tt_set_last_error(saved_err); return in; }
                    tt_set_last_error(0);
                    got = gev(name.c_str(), val.data(), need);
                    err = tt_get_last_error();
                    if (got < need) { found = (got > 0 || err == 0); break; }
                    need = got;
                }
                if (found) {
                    if (got && !grow(got)) { tt_set_last_error(saved_err); return in; }
                    if (got) out.append(val.data(), got);
                    i = j + 1;
                    continue;
                }
            }
        }
        if (!grow(j - i)) { tt_set_last_error(saved_err); return in; }
        out.append(in, i, j - i);
        i = j;
    }
    tt_set_last_error(saved_err);
    return out;
}

bool reg_query_wstr(HKEY root, const WCHAR *subkey, const WCHAR *val_name, wstr &out)
{
    HKEY hk = nullptr;
    if (ADV(RegOpenKeyExW, LONG, HKEY, const WCHAR *, DWORD, DWORD, HKEY *)(
            root, subkey, 0, KEY_READ_, &hk) != 0)
        return false;
    auto qv = ADV(RegQueryValueExW, LONG, HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    DWORD type = 0, cb = 1024;
    wstr s;
    LONG rc = 0;
    for (int tries = 0; tries < 8; tries++) {
        if (cb > 0xFFFFFFFEu) { rc = 14; break; }
        size_t bytes = ((size_t)cb + sizeof(WCHAR) - 1u) & ~(sizeof(WCHAR) - 1u);
        if (bytes < sizeof(WCHAR)) bytes = sizeof(WCHAR);
        size_t chars = bytes / sizeof(WCHAR);
        if (!tt::try_str_reset_resize(s, chars)) { rc = 14; break; }
        DWORD qcb = (DWORD)bytes;
        rc = qv(hk, val_name, nullptr, &type, (BYTE *)s.data(), &qcb);
        if (rc == 234 /* ERROR_MORE_DATA */) {
            if (qcb <= bytes) { rc = 234; break; }
            cb = qcb;
            continue;
        }
        cb = qcb;
        break;
    }
    ADV(RegCloseKey, LONG, HKEY)(hk);
    if (rc != 0 || (type != REG_SZ_ && type != REG_EXPAND_SZ_)) return false;
    size_t chars = std::min<size_t>(cb / sizeof(WCHAR), s.size());
    while (chars > 0 && s[chars - 1] == 0) chars--;
    s.resize(chars);
    if (type == REG_EXPAND_SZ_) s = expand_env_w(s);
    out = std::move(s);
    return true;
}

/* ------------------------------------------------------------------ MUI module loader */
struct MlState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<uintptr_t, uint32_t> refs;
};

MlState *g_ml_state = nullptr;
static WINAPI __attribute__((noinline, cold)) MlState *ml_state_init_slow()
{
    alignas(MlState) static unsigned char storage[sizeof(MlState)];
    static auto *s = new (storage) MlState();
    __atomic_store_n(&g_ml_state, s, __ATOMIC_RELEASE);
    return s;
}
inline MlState &ml_state()
{
    MlState *s = __atomic_load_n(&g_ml_state, __ATOMIC_ACQUIRE);
    return __builtin_expect(s != nullptr, 1) ? *s : *ml_state_init_slow();
}

void ml_record_add(HMODULE m)
{
    if (!m) return;
    tt::SysvScopedLock g(ml_state().mu);
    auto &refs = ml_state().refs;
    auto it = refs.find((uintptr_t)m);
    if (it != refs.end()) it->second++;
    else if (tt::try_hash_insert_probe(refs)) refs.emplace((uintptr_t)m, 1u);
}

void ml_record_dec(HMODULE m)
{
    if (!m) return;
    tt::SysvScopedLock g(ml_state().mu);
    auto it = ml_state().refs.find((uintptr_t)m);
    if (it != ml_state().refs.end()) {
        if (it->second <= 1) ml_state().refs.erase(it);
        else it->second--;
    }
}

wstr format_lang_hex(WORD lang)
{
    static const WCHAR *const hex = W_("0123456789abcdef");
    wstr s(4, (WCHAR)'0');
    s[0] = hex[(lang >> 12) & 0xF];
    s[1] = hex[(lang >> 8) & 0xF];
    s[2] = hex[(lang >> 4) & 0xF];
    s[3] = hex[lang & 0xF];
    return s;
}

HMODULE ml_try_load(const wstr &path)
{
    return K32(LoadLibraryW, HMODULE, const WCHAR *)(path.c_str());
}

/* ------------------------------------------------------------------ SHGetInverseCMAP */
/* Real 32768-byte RGB555 -> 216-color Windows halftone palette inverse lookup table,
 * plus 8192-byte RGB445 table for legacy IE4 callers. Computed once on first request. */
struct InverseCmapTables {
    uint8_t rgb555[32768];
    uint8_t rgb445[8192];
    InverseCmapTables()
    {
        /* Standard 6x6x6 halftone cube (indices 0..215, steps 0, 51, 102, 153, 204, 255)
         * matching CreateHalftonePalette in src/gdi.cpp. */
        uint8_t pal_r[216], pal_g[216], pal_b[216];
        int idx = 0;
        for (int r = 0; r < 6; r++)
            for (int g = 0; g < 6; g++)
                for (int b = 0; b < 6; b++) {
                    pal_r[idx] = (uint8_t)(r * 51);
                    pal_g[idx] = (uint8_t)(g * 51);
                    pal_b[idx] = (uint8_t)(b * 51);
                    idx++;
                }
        auto nearest = [&](int r, int g, int b) -> uint8_t {
            int best = 0;
            int best_d = 0x7FFFFFFF;
            for (int i = 0; i < 216; i++) {
                int dr = r - (int)pal_r[i];
                int dg = g - (int)pal_g[i];
                int db = b - (int)pal_b[i];
                int d = dr * dr + dg * dg + db * db;
                if (d < best_d) { best_d = d; best = i; }
            }
            return (uint8_t)best;
        };
        for (int r = 0; r < 32; r++) {
            int r8 = (r * 255 + 15) / 31;
            for (int g = 0; g < 32; g++) {
                int g8 = (g * 255 + 15) / 31;
                for (int b = 0; b < 32; b++) {
                    int b8 = (b * 255 + 15) / 31;
                    rgb555[(r << 10) | (g << 5) | b] = nearest(r8, g8, b8);
                }
            }
        }
        for (int r = 0; r < 16; r++) {
            int r8 = r * 17;
            for (int g = 0; g < 16; g++) {
                int g8 = g * 17;
                for (int b = 0; b < 32; b++) {
                    int b8 = (b * 255 + 15) / 31;
                    rgb445[(r << 9) | (g << 5) | b] = nearest(r8, g8, b8);
                }
            }
        }
    }
};

const InverseCmapTables *g_inverse_cmap = nullptr;
static WINAPI __attribute__((noinline, cold)) const InverseCmapTables *inverse_cmap_init_slow()
{
    alignas(InverseCmapTables) static unsigned char storage[sizeof(InverseCmapTables)];
    static const auto *t = new (storage) InverseCmapTables();
    __atomic_store_n(&g_inverse_cmap, t, __ATOMIC_RELEASE);
    return t;
}
inline const InverseCmapTables &inverse_cmap()
{
    const InverseCmapTables *t = __atomic_load_n(&g_inverse_cmap, __ATOMIC_ACQUIRE);
    return __builtin_expect(t != nullptr, 1) ? *t : *inverse_cmap_init_slow();
}

/* ------------------------------------------------------------------ SHCreateStreamWrapper */
struct WrapperStreamBuf {
    std::atomic<uint32_t> refs{1};
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    BYTE *data = nullptr;
    size_t len = 0, cap = 0;
    ~WrapperStreamBuf() { free(data); pthread_mutex_destroy(&mu); }
    void addref() { refs.fetch_add(1, std::memory_order_relaxed); }
    void release() { if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete this; }
    bool resize(size_t n)
    {
        if (n > cap) {
            size_t nc = cap ? cap : 256u;
            while (nc < n) nc = nc <= SIZE_MAX / 2u ? nc * 2u : n;
            BYTE *q = (BYTE *)realloc(data, nc);
            if (!q && nc > n) q = (BYTE *)realloc(data, nc = n);
            if (!q) return false;
            data = q;
            cap = nc;
        }
        if (n > len) memset(data + len, 0, n - len);
        len = n;
        return true;
    }
};

struct WrapperStream final : tt::LiveCom<WrapperStream, IStream_> {
    WrapperStreamBuf *shared;
    pthread_mutex_t pos_mu = PTHREAD_MUTEX_INITIALIZER;
    uint64_t pos = 0;

    WrapperStream(WrapperStreamBuf *buf, uint64_t start_pos)
        : shared(buf), pos(start_pos) { shared->addref(); }
    ~WrapperStream() { unreg(); shared->release(); pthread_mutex_destroy(&pos_mu); }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt_probe_out_ptr(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == shl_ext::IID_ISequentialStream || g == IID_IStream_) {
            IStream_ *s = static_cast<IStream_ *>(this);
            AddRef();
            if (!tt_probe_poke_copy(out, &s, sizeof s)) { Release(); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) override
    {
        if (pcbRead) {
            if (!tt_mem_writable(pcbRead, sizeof(ULONG)) || !tt_poke(pcbRead, (ULONG)0))
                return STG_E_INVALIDPOINTER_;
        }
        if (cb && (!pv || !tt_mem_writable(pv, cb))) return STG_E_INVALIDPOINTER_;
        BYTE stack_tmp[1024];
        BYTE *heap_tmp = nullptr;
        BYTE *tmp = stack_tmp;
        ULONG take = 0;
        {
            tt::SysvScopedLock lk_pos(pos_mu), lk_buf(shared->mu);
            if (pos < shared->len) {
                uint64_t avail = shared->len - pos;
                take = (ULONG)((uint64_t)cb < avail ? cb : avail);
                if (take) {
                    if (take > sizeof(stack_tmp)) {
                        heap_tmp = (BYTE *)malloc(take);
                        if (!heap_tmp) return E_OUTOFMEMORY;
                        tmp = heap_tmp;
                    }
                    memcpy(tmp, shared->data + pos, take);
                    pos += take;
                }
            }
        }
        if (take) {
            bool copied = tt_poke_copy(pv, tmp, take);
            free(heap_tmp);
            if (!copied) return STG_E_INVALIDPOINTER_;
        }
        if (pcbRead && !tt_poke(pcbRead, take)) return STG_E_INVALIDPOINTER_;
        return take < cb ? S_FALSE : S_OK;
    }

    HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) override
    {
        if (pcbWritten) {
            if (!tt_mem_writable(pcbWritten, sizeof(ULONG)) || !tt_poke(pcbWritten, (ULONG)0))
                return STG_E_INVALIDPOINTER_;
        }
        if (cb && !pv) return STG_E_INVALIDPOINTER_;
        if (cb && !tt_mem_readable(pv, cb)) return STG_E_INVALIDPOINTER_;
        tt::guest_array<BYTE, 1024> tmp(cb);
        if (cb) {
            if (!tmp.p) return E_OUTOFMEMORY;
            if (!tmp.read(pv, cb)) return STG_E_INVALIDPOINTER_;
        }
        {
            tt::SysvScopedLock lk_pos(pos_mu), lk_buf(shared->mu);
            uint64_t end = 0;
            if (!tt::checked_add(pos, (uint64_t)cb, &end) || end > SIZE_MAX)
                return E_OUTOFMEMORY;
            if (end > shared->len && !shared->resize((size_t)end))
                return E_OUTOFMEMORY;
            if (cb) memcpy(shared->data + pos, tmp.p, cb);
            pos = end;
        }
        if (pcbWritten && !tt_poke(pcbWritten, cb)) return STG_E_INVALIDPOINTER_;
        return S_OK;
    }

    HRESULT WINAPI TT_NOSP Seek(int64_t dlibMove, DWORD dwOrigin, uint64_t *plibNewPosition) override
    {
        if (plibNewPosition && !tt_mem_writable(plibNewPosition, sizeof(uint64_t)))
            return STG_E_INVALIDPOINTER_;
        uint64_t new_pos = 0;
        {
            tt::ScopedLock lk_pos(pos_mu), lk_buf(shared->mu);
            int64_t base = 0;
            if (dwOrigin == 0 /* STREAM_SEEK_SET */) base = 0;
            else if (dwOrigin == 1 /* STREAM_SEEK_CUR */) base = (int64_t)pos;
            else if (dwOrigin == 2 /* STREAM_SEEK_END */) base = (int64_t)shared->len;
            else return STG_E_INVALIDFUNCTION_;
            int64_t target = 0;
            if (__builtin_add_overflow(base, dlibMove, &target) || target < 0)
                return STG_E_INVALIDFUNCTION_;
            pos = (uint64_t)target;
            new_pos = pos;
        }
        if (plibNewPosition && !tt_poke_copy(plibNewPosition, &new_pos, sizeof(new_pos)))
            return STG_E_INVALIDPOINTER_;
        return S_OK;
    }

    HRESULT WINAPI SetSize(uint64_t libNewSize) override
    {
        if (libNewSize > SIZE_MAX) return E_OUTOFMEMORY;
        tt::SysvScopedLock g(shared->mu);
        return shared->resize((size_t)libNewSize) ? S_OK : E_OUTOFMEMORY;
    }

    HRESULT WINAPI CopyTo(IStream_ *pstm, uint64_t cb, uint64_t *pcbRead, uint64_t *pcbWritten) override
    {
        if (pcbRead && !tt_mem_writable(pcbRead, sizeof(uint64_t))) return STG_E_INVALIDPOINTER_;
        if (pcbWritten && !tt_mem_writable(pcbWritten, sizeof(uint64_t))) return STG_E_INVALIDPOINTER_;
        if (!tt_probe_com_slots(pstm, {4}, false)) return STG_E_INVALIDPOINTER_;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        uint64_t total_read = 0, written = 0;
        HRESULT hr = S_OK;
        bool same = (pstm == this);
        WrapperStream *peer_raw = nullptr;
        if (!same) {
            tt::ComPtr<WrapperStream> peer = WrapperStream::acquire(pstm);
            if (peer && peer->shared == shared) {
                same = true;
                peer_raw = peer.get();
                peer_raw->AddRef();
                refs.hold(peer_raw);
            }
        }
        if (same) {
            hr = tt_copy_in_stream<IStream_>(this, peer_raw ? peer_raw : this, cb, &total_read, &written);
        }
        if (!same) {
            uint64_t rem = cb;
            size_t cap = rem > 16384u ? 16384u : (rem ? (size_t)rem : 1u);
            BYTE *buf = static_cast<BYTE *>(malloc(cap));
            if (!buf) return E_OUTOFMEMORY;
            refs.hold(buf, free);
            while (rem > 0) {
                ULONG take = 0;
                {
                    tt::SysvScopedLock lk_pos(pos_mu), lk_buf(shared->mu);
                    if (pos < shared->len) {
                        uint64_t avail = shared->len - pos;
                        uint64_t want = rem < avail ? rem : avail;
                        if (want > cap) want = cap;
                        take = (ULONG)want;
                        memcpy(buf, shared->data + pos, take);
                        pos += take;
                    }
                }
                if (!take) break;
                total_read += take;
                rem -= take;
                size_t put = 0;
                hr = tt_istream_write_exact(pstm, buf, take, &put);
                written += put;
                if (hr < 0 || put < take) break;
            }
        }
        if (pcbRead && !tt_poke_copy(pcbRead, &total_read, sizeof(total_read))) return STG_E_INVALIDPOINTER_;
        if (pcbWritten && !tt_poke_copy(pcbWritten, &written, sizeof(written))) return STG_E_INVALIDPOINTER_;
        return hr < 0 ? hr : S_OK;
    }

    HRESULT WINAPI Commit(DWORD) override { return S_OK; }
    HRESULT WINAPI Revert() override { return S_OK; }
    HRESULT WINAPI LockRegion(uint64_t, uint64_t, DWORD) override { return STG_E_INVALIDFUNCTION_; }
    HRESULT WINAPI UnlockRegion(uint64_t, uint64_t, DWORD) override { return STG_E_INVALIDFUNCTION_; }

    HRESULT WINAPI TT_NOSP Stat(STATSTG_ *pstatstg, DWORD) override
    {
        if (!pstatstg || !tt_mem_writable(pstatstg, sizeof(STATSTG_))) return STG_E_INVALIDPOINTER_;
        STATSTG_ st{};
        st.type = 2 /* STGTY_STREAM */;
        st.grfMode = STGM_READWRITE_;
        {
            tt::ScopedLock g(shared->mu);
            st.cbSize = (uint64_t)shared->len;
        }
        if (!tt_poke_copy(pstatstg, &st, sizeof(st))) return STG_E_INVALIDPOINTER_;
        return S_OK;
    }

    HRESULT WINAPI Clone(IStream_ **ppstm) override
    {
        if (!ppstm || !tt_mem_writable(ppstm, sizeof(void *))) return STG_E_INVALIDPOINTER_;
        if (!tt_poke(ppstm, (IStream_ *)nullptr)) return STG_E_INVALIDPOINTER_;
        uint64_t cur = 0;
        {
            tt::SysvScopedLock g(pos_mu);
            cur = pos;
        }
        WrapperStream *c = new (std::nothrow) WrapperStream(shared, cur);
        if (!c) return E_OUTOFMEMORY;
        c->publish();
        if (!tt_poke(ppstm, static_cast<IStream_ *>(c))) { c->Release(); return STG_E_INVALIDPOINTER_; }
        return S_OK;
    }
};

/* ------------------------------------------------------------------ PropertyBag (Memory & Registry) */
struct VariantBox {
    std::atomic<LONG> refs{1};
    VARIANT val{};
    void addref() { refs.fetch_add(1, std::memory_order_relaxed); }
    void release()
    {
        if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) {
            VARIANT v = val;
            delete this;
            if (!tt_unwind_ending) tt_VariantClear(&v);
        }
    }
};

struct PropertyBag final : IPropertyBag_ {
    std::atomic<LONG> refs{1};
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    HKEY reg_key = nullptr;
    DWORD mode = STGM_READWRITE_;
    std::map<wstr, VariantBox *> mem;

    PropertyBag(HKEY k, DWORD m) : reg_key(k), mode(m) {}
    ~PropertyBag()
    {
        if (reg_key) ADV(RegCloseKey, LONG, HKEY)(reg_key);
        pthread_mutex_destroy(&mu);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<PropertyBag *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::UnwindUndo retry(self, destroy, false, true);
            while (!self->mem.empty()) {
                auto it = self->mem.begin();
                VariantBox *vb = it->second;
                self->mem.erase(it);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (vb) vb->release();
            }
            retry.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(PropertyBag *self) { destroy(self); }

    bool can_read() const { return (mode & 3u) != STGM_WRITE_; }
    bool can_write() const { return (mode & 3u) == STGM_WRITE_ || (mode & 3u) == STGM_READWRITE_; }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_INVALIDARG; }
        if (*piid == IID_IUnknown || *piid == shl_ext::IID_IPropertyBag) {
            AddRef();
            *out = static_cast<IPropertyBag_ *>(this);
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)(refs.fetch_add(1, std::memory_order_acq_rel) + 1); }
    ULONG WINAPI Release() override
    {
        LONG r = refs.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) destroy_ms(this);
        return (ULONG)r;
    }

    HRESULT read_reg(const wstr &name, VARTYPE want, VARIANT *out)
    {
        DWORD type = 0, cb = 0;
        LONG rc = ADV(RegQueryValueExW, LONG, HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)(
            reg_key, name.c_str(), nullptr, &type, nullptr, &cb);
        if (rc != 0) return E_FAIL;
        size_t alloc_cb = cb ? (size_t)cb : 4u;
        BYTE *buf = static_cast<BYTE *>(calloc(1, alloc_cb));
        if (!buf) return E_OUTOFMEMORY;
        struct BufFree { BYTE *p; ~BufFree() { free(p); } } buf_g{ buf };
        DWORD cb2 = cb;
        rc = ADV(RegQueryValueExW, LONG, HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)(
            reg_key, name.c_str(), nullptr, &type, buf, &cb2);
        if (rc != 0) return E_FAIL;

        VARIANT tmp;
        memset(&tmp, 0, sizeof(tmp));
        if (type == REG_DWORD_ && cb2 >= 4) {
            DWORD v = 0;
            memcpy(&v, buf, 4);
            if (want == VT_I4 || want == VT_INT) {
                out->vt = want;
                out->lVal = (LONG)v;
                return S_OK;
            }
            if (want == VT_BOOL) {
                out->vt = VT_BOOL;
                out->boolVal = v ? VARIANT_TRUE : VARIANT_FALSE;
                return S_OK;
            }
            if (want == VT_I2 || want == VT_I1) {
                tmp.vt = VT_I4;
                tmp.lVal = (LONG)v;
            } else {
                tmp.vt = VT_UI4;
                tmp.ulVal = v;
            }
        } else if (type == REG_QWORD_ && cb2 >= 8) {
            ULONGLONG v = 0;
            memcpy(&v, buf, 8);
            if (want == VT_I8) {
                out->vt = VT_I8;
                out->llVal = (LONGLONG)v;
                return S_OK;
            }
            tmp.vt = VT_UI8;
            tmp.ullVal = v;
        } else if (type == REG_SZ_ || type == REG_EXPAND_SZ_) {
            size_t chars = cb2 / sizeof(WCHAR);
            const WCHAR *ws = (const WCHAR *)buf;
            while (chars > 0 && ws[chars - 1] == 0) chars--;
            tmp.vt = VT_BSTR;
            if (type == REG_SZ_) {
                tmp.bstrVal = tt_alloc_bstr(ws, chars);
            } else {
                wstr s;
                if (!tt::try_str_reserve(s, chars)) return E_OUTOFMEMORY;
                s.assign(ws, chars);
                s = expand_env_w(s);
                std::u16string u16;
                if (!tt::try_str_reserve(u16, s.size())) return E_OUTOFMEMORY;
                u16.assign(reinterpret_cast<const char16_t *>(s.data()), s.size());
                tmp.bstrVal = tt_alloc_bstr(u16);
            }
            if (!tmp.bstrVal) return E_OUTOFMEMORY;
        } else {
            return E_FAIL;
        }

        if (want == VT_EMPTY || want == tmp.vt) {
            *out = tmp;
            return S_OK;
        }
        HRESULT hr = tt_VariantChangeType(out, &tmp, 0, want);
        tt_VariantClear(&tmp);
        return hr;
    }

    HRESULT WINAPI Read(const WCHAR *pszPropName, VARIANT *pVar, void *) override
    {
        if (!pVar || !tt_mem_writable(pVar, sizeof(VARIANT))) return E_POINTER;
        VARTYPE want = 0;
        if (!tt_peek_copy(&want, &pVar->vt, sizeof(want))) return E_POINTER;
        wstr name;
        if (!read_guest_wstr(pszPropName, name) || name.empty()) return E_INVALIDARG;
        if (!can_read()) return E_ACCESSDENIED_;
        if (reg_key) {
            VARIANT res{};
            HRESULT hr = read_reg(name, want, &res);
            if (hr < 0) return hr;
            if (!tt_poke_copy(pVar, &res, sizeof(res))) {
                tt_VariantClear(&res);
                return E_POINTER;
            }
            return S_OK;
        }
        VariantBox *box = nullptr;
        {
            tt::SysvScopedLock g(mu);
            auto it = mem.find(wlower(name));
            if (it == mem.end()) return E_FAIL;
            box = it->second;
            box->addref();
        }
        tt::UnwindUndo box_undo(box, [](void *p) { static_cast<VariantBox *>(p)->release(); });
        VARIANT copy{};
        HRESULT hr = (want == VT_EMPTY || want == box->val.vt)
            ? tt_VariantCopy(&copy, &box->val)
            : tt_VariantChangeType(&copy, &box->val, 0, want);
        box_undo.end();
        box->release();
        if (hr < 0) return hr;
        if (!tt_poke_copy(pVar, &copy, sizeof(copy))) {
            tt_VariantClear(&copy);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI Write(const WCHAR *pszPropName, VARIANT *pVar) override
    {
        if (!pVar || !tt_mem_readable(pVar, sizeof(VARIANT))) return E_INVALIDARG;
        VARIANT in{};
        if (!tt_peek_copy(&in, pVar, sizeof(in))) return E_INVALIDARG;
        wstr name;
        if (!read_guest_wstr(pszPropName, name) || name.empty()) return E_INVALIDARG;
        if (!can_write()) return E_ACCESSDENIED_;
        tt::CallRefs self_ref;
        AddRef();
        self_ref.hold(this);   /* guest VariantCopy/ChangeType callbacks may drop caller's last ref */
        if (reg_key) {
            LONG rc = 0;
            if (in.vt == VT_EMPTY || in.vt == VT_NULL) {
                rc = ADV(RegDeleteValueW, LONG, HKEY, const WCHAR *)(reg_key, name.c_str());
                return (rc == 0 || rc == 2 /* ERROR_FILE_NOT_FOUND */) ? S_OK : hr_from_win32((DWORD)rc);
            }
            if (in.vt == VT_BOOL) {
                DWORD v = in.boolVal ? 1u : 0u;
                rc = ADV(RegSetValueExW, LONG, HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD)(
                    reg_key, name.c_str(), 0, REG_DWORD_, (const BYTE *)&v, sizeof(v));
                return rc == 0 ? S_OK : hr_from_win32((DWORD)rc);
            }
            if (in.vt == VT_I4 || in.vt == VT_INT || in.vt == VT_I2 || in.vt == VT_I1) {
                VARIANT conv{};
                HRESULT hr = tt_VariantChangeType(&conv, &in, 0, VT_I4);
                if (hr < 0) return hr;
                DWORD v = (DWORD)conv.lVal;
                tt_VariantClear(&conv);
                rc = ADV(RegSetValueExW, LONG, HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD)(
                    reg_key, name.c_str(), 0, REG_DWORD_, (const BYTE *)&v, sizeof(v));
                return rc == 0 ? S_OK : hr_from_win32((DWORD)rc);
            }
            if (in.vt == VT_UI4 || in.vt == VT_UINT || in.vt == VT_UI2 || in.vt == VT_UI1) {
                VARIANT conv{};
                HRESULT hr = tt_VariantChangeType(&conv, &in, 0, VT_UI4);
                if (hr < 0) return hr;
                DWORD v = conv.ulVal;
                tt_VariantClear(&conv);
                rc = ADV(RegSetValueExW, LONG, HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD)(
                    reg_key, name.c_str(), 0, REG_DWORD_, (const BYTE *)&v, sizeof(v));
                return rc == 0 ? S_OK : hr_from_win32((DWORD)rc);
            }
            if (in.vt == VT_I8 || in.vt == VT_UI8) {
                ULONGLONG v = in.ullVal;
                rc = ADV(RegSetValueExW, LONG, HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD)(
                    reg_key, name.c_str(), 0, REG_QWORD_, (const BYTE *)&v, sizeof(v));
                return rc == 0 ? S_OK : hr_from_win32((DWORD)rc);
            }
            VARIANT strv{};
            HRESULT hr = tt_VariantChangeType(&strv, &in, 0, VT_BSTR);
            if (hr < 0) return hr;
            const WCHAR *ws = strv.bstrVal ? strv.bstrVal : W_("");
            DWORD bytes = (DWORD)((slen(ws) + 1) * sizeof(WCHAR));
            rc = ADV(RegSetValueExW, LONG, HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD)(
                reg_key, name.c_str(), 0, REG_SZ_, (const BYTE *)ws, bytes);
            tt_VariantClear(&strv);
            return rc == 0 ? S_OK : hr_from_win32((DWORD)rc);
        }
        wstr key = wlower(name);
        if (in.vt == VT_EMPTY) {
            VariantBox *old = nullptr;
            {
                tt::SysvScopedLock g(mu);
                auto it = mem.find(key);
                if (it != mem.end()) {
                    old = it->second;
                    mem.erase(it);
                }
            }
            if (old) old->release();
            return S_OK;
        }
        VariantBox *nb = new (std::nothrow) VariantBox();
        if (!nb) return E_OUTOFMEMORY;
        tt::UnwindUndo nb_undo(nb, [](void *p) {
            if (p && !tt_unwind_ending) static_cast<VariantBox *>(p)->release();
        });
        HRESULT hr = tt_VariantCopy(&nb->val, &in);
        nb_undo.end();
        if (hr < 0) {
            nb->release();
            return hr;
        }
        VariantBox *old = nullptr;
        {
            tt::SysvScopedLock g(mu);
            auto it = mem.find(key);
            if (it != mem.end()) {
                old = it->second;
                it->second = nb;
            } else {
                if (!tt::try_alloc_probe(sizeof(decltype(mem)::value_type) + 64u)) {
                    g.unlock();
                    nb->release();
                    return E_OUTOFMEMORY;
                }
                mem.emplace(std::move(key), nb);
            }
        }
        if (old) old->release();
        return S_OK;
    }
};

/* Hash a PIDL byte sequence (terminated by 2-byte zero cb) into a stable hex subkey name */
wstr hash_pidl_subkey(const void *pidl)
{
    if (!pidl) return W_("Desktop");
    uint64_t h = TT_FNV1A_64_OFFSET;
    const BYTE *p = (const BYTE *)pidl;
    size_t total = 0;
    BYTE seg[512];
    for (;;) {
        WORD cb = 0;
        if (!tt_peek_copy(&cb, p, sizeof(cb))) break;
        if (cb == 0) break;
        size_t next = 0, with_term = 0;
        uintptr_t next_p = 0;
        if (cb < sizeof(cb) || !tt::checked_add(total, (size_t)cb, &next) ||
            !tt::checked_add(next, sizeof(cb), &with_term) || with_term > UINT32_MAX ||
            !tt::checked_add((uintptr_t)p, (size_t)cb, &next_p))
            break;
        uint64_t seg_h = h;
        size_t off = 0;
        bool ok = true;
        while (off < cb) {
            size_t chunk = (cb - off) > sizeof(seg) ? sizeof(seg) : (cb - off);
            if (!tt_peek_copy(seg, p + off, chunk)) { ok = false; break; }
            seg_h = tt_fnv1a_64_update(seg_h, seg, chunk);
            off += chunk;
        }
        if (!ok) break;
        h = seg_h;
        p = (const BYTE *)next_p;
        total = next;
    }
    if (!total) return W_("Desktop");
    static const WCHAR *const hex = W_("0123456789abcdef");
    wstr out(16, (WCHAR)'0');
    for (int i = 0; i < 16; i++) out[i] = hex[(h >> (60 - i * 4)) & 0xFu];
    return out;
}

struct DLLVERSIONINFO2_ {
    DWORD cbSize;
    DWORD dwMajorVersion;
    DWORD dwMinorVersion;
    DWORD dwBuildNumber;
    DWORD dwPlatformID;
    DWORD dwFlags;
    alignas(8) ULONGLONG ullVersion;
};
static_assert(sizeof(DLLVERSIONINFO2_) == 32);

struct SECURITY_ATTRIBUTES_ {
    DWORD nLength;
    void *lpSecurityDescriptor;
    BOOL bInheritHandle;
};

struct SECURITY_DESCRIPTOR_ {
    BYTE Revision;
    BYTE Sbz1;
    WORD Control;
    void *Owner;
    void *Group;
    void *Sacl;
    void *Dacl;
};
static_assert(sizeof(SECURITY_DESCRIPTOR_) == (TT_64 ? 40 : 20));

struct SYSTEM_POWER_STATUS_ {
    BYTE ACLineStatus;
    BYTE BatteryFlag;
    BYTE BatteryLifePercent;
    BYTE SystemStatusFlag;
    DWORD BatteryLifeTime;
    DWORD BatteryFullLifeTime;
};

struct SIZE_ { LONG cx, cy; };

} // namespace

/* ================================================================== MUI loader */
static WINAPI WORD tt_MLGetUILanguage(void)
{
    return K32(GetUserDefaultUILanguage, WORD, void)();
}

static bool get_module_path_w(HMODULE mod, wstr &out)
{
    std::vector<WCHAR> buf;
    DWORD cap = 1024;
    for (;;) {
        if (!tt::try_vec_grow(buf, cap)) return false;
        buf.resize(cap);
        DWORD len = K32(GetModuleFileNameW, DWORD, HMODULE, WCHAR *, DWORD)(mod, buf.data(), cap);
        if (!len) return false;
        if (len < cap) {
            if (!tt::try_str_reserve(out, len)) return false;
            out.assign(buf.data(), len);
            return true;
        }
        if (cap > UINT32_MAX / 2u) return false;
        cap *= 2u;
    }
}

static WINAPI HMODULE tt_MLLoadLibraryW(const WCHAR *new_mod, HMODULE inst, DWORD cross_cp)
{
    (void)cross_cp;
    wstr name;
    if (!read_guest_wstr(new_mod, name) || name.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    /* Probe sibling directory of `inst` (including <langid> and mui\<langid> subdirs) first */
    if (inst && inst != INVALID_HANDLE_VALUE) {
        wstr base;
        if (get_module_path_w(inst, base)) {
            size_t slash = base.find_last_of(W_("\\/"));
            if (slash != wstr::npos) {
                wstr dir = base.substr(0, slash + 1);
                wstr lang = format_lang_hex(tt_MLGetUILanguage());
                wstr candidates[3] = {
                    dir + lang + W_("\\") + name,
                    dir + W_("mui\\") + lang + W_("\\") + name,
                    dir + name,
                };
                for (const wstr &c : candidates) {
                    HMODULE h = ml_try_load(c);
                    if (h) {
                        ml_record_add(h);
                        return h;
                    }
                }
            }
        }
    }
    /* Standard LoadLibraryW fallback (also handles absolute paths and system32 DLLs) */
    HMODULE h = ml_try_load(name);
    if (h) ml_record_add(h);
    return h;
}

static WINAPI HMODULE tt_MLLoadLibraryA(const char *new_mod, HMODULE inst, DWORD cross_cp)
{
    std::string a;
    if (!read_guest_astr(new_mod, a) || a.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    wstr w = to_w(a.c_str());
    return tt_MLLoadLibraryW(w.c_str(), inst, cross_cp);
}

static WINAPI BOOL tt_MLFreeLibrary(HMODULE mod)
{
    if (!mod) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    ml_record_dec(mod);
    return K32(FreeLibrary, BOOL, HMODULE)(mod);
}

static WINAPI BOOL tt_MLIsMLHInstance(HMODULE mod)
{
    if (!mod) return FALSE;
    tt::ScopedLock g(ml_state().mu);
    return ml_state().refs.find((uintptr_t)mod) != ml_state().refs.end() ? TRUE : FALSE;
}

static WINAPI DWORD tt_MLSetMLHInstance(HMODULE mod, HANDLE /*heap*/)
{
    if (!mod) return (DWORD)E_INVALIDARG;
    ml_record_add(mod);
    return (DWORD)S_OK;
}

static WINAPI DWORD tt_MLClearMLHInstance(HMODULE mod)
{
    if (!mod) return 0;
    ml_record_dec(mod);
    return 0;
}

static HRESULT build_res_url_w(const wstr &wlib, HMODULE mod, DWORD flags, const wstr &wres, wstr &url_out)
{
    if (!mod || mod == INVALID_HANDLE_VALUE || (flags && flags != 2u))
        return E_INVALIDARG;
    HMODULE loaded = tt_MLLoadLibraryW(wlib.c_str(), mod, flags);
    if (!loaded) return E_FAIL;
    wstr mod_path;
    bool ok = get_module_path_w(loaded, mod_path);
    tt_MLFreeLibrary(loaded);
    if (!ok) return E_FAIL;
    url_out = wstr(W_("res://")) + mod_path + W_("/") + wres;
    return S_OK;
}

static WINAPI HRESULT tt_MLBuildResURLW(const WCHAR *lib_name, HMODULE mod, DWORD flags,
                                        const WCHAR *res, WCHAR *dest, DWORD dest_len)
{
    if (!lib_name || !mod || mod == INVALID_HANDLE_VALUE || !res || !dest || (flags && flags != 2u))
        return E_INVALIDARG;
    if (!dest_len) return E_FAIL;
    size_t dst_bytes = 0;
    if (!tt::checked_mul((size_t)dest_len, sizeof(WCHAR), &dst_bytes) || !tt_mem_writable(dest, dst_bytes))
        return E_INVALIDARG;
    wstr wlib, wres;
    if (!read_guest_wstr(lib_name, wlib) || !read_guest_wstr(res, wres))
        return E_INVALIDARG;
    wstr url;
    HRESULT hr = build_res_url_w(wlib, mod, flags, wres, url);
    if (hr < 0) return hr;
    if (url.size() + 1 > dest_len) return E_FAIL;
    memcpy(dest, url.c_str(), (url.size() + 1) * sizeof(WCHAR));
    return S_OK;
}

static WINAPI HRESULT tt_MLBuildResURLA(const char *lib_name, HMODULE mod, DWORD flags,
                                        const char *res, char *dest, DWORD dest_len)
{
    if (!lib_name || !mod || mod == INVALID_HANDLE_VALUE || !res || !dest || (flags && flags != 2u))
        return E_INVALIDARG;
    if (!dest_len) return E_FAIL;
    if (!tt_mem_writable(dest, dest_len)) return E_INVALIDARG;
    std::string alib, ares;
    if (!read_guest_astr(lib_name, alib) || !read_guest_astr(res, ares))
        return E_INVALIDARG;
    wstr url;
    HRESULT hr = build_res_url_w(to_w(alib.c_str()), mod, flags, to_w(ares.c_str()), url);
    if (hr < 0) return hr;
    std::string out = to_a(url.c_str());
    if (out.size() + 1 > dest_len) return E_FAIL;
    memcpy(dest, out.c_str(), out.size() + 1);
    return S_OK;
}

/* ================================================================== Broadcast & palette */
static WINAPI LRESULT tt_SHSendMessageBroadcastW(UINT msg, WPARAM wp, LPARAM lp)
{
    return U32(SendMessageTimeoutW, LRESULT, HWND, UINT, WPARAM, LPARAM, UINT, UINT, DWORD_PTR *)(
        (HWND)(ULONG_PTR)0xFFFF /* HWND_BROADCAST */, msg, wp, lp, 0x0002 /* SMTO_ABORTIFHUNG */, 2000, nullptr);
}

static WINAPI LRESULT tt_SHSendMessageBroadcastA(UINT msg, WPARAM wp, LPARAM lp)
{
    return U32(SendMessageTimeoutA, LRESULT, HWND, UINT, WPARAM, LPARAM, UINT, UINT, DWORD_PTR *)(
        (HWND)(ULONG_PTR)0xFFFF /* HWND_BROADCAST */, msg, wp, lp, 0x0002 /* SMTO_ABORTIFHUNG */, 2000, nullptr);
}

static WINAPI HGDIOBJ tt_SHCreateShellPalette(HDC hdc)
{
    if (hdc) {
        DWORD obj_type = GDI(GetObjectType, DWORD, HGDIOBJ)((HGDIOBJ)hdc);
        if (obj_type != 3 /* OBJ_DC */ && obj_type != 10 /* OBJ_MEMDC */) {
            HGDIOBJ pal = GDI(CreateHalftonePalette, HGDIOBJ, HDC)(nullptr);
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return pal;
        }
    }
    return GDI(CreateHalftonePalette, HGDIOBJ, HDC)(hdc);
}

static WINAPI HRESULT tt_SHGetInverseCMAP(BYTE *pbMap, ULONG cbMap)
{
    if (!pbMap) return E_POINTER;
    if (cbMap == sizeof(BYTE *)) {
        if (!tt_mem_writable(pbMap, sizeof(BYTE *))) return E_POINTER;
        const BYTE *ptr = inverse_cmap().rgb555;
        memcpy(pbMap, &ptr, sizeof(ptr));
        return S_OK;
    }
    if (cbMap == 32768u) {
        if (!tt_mem_writable(pbMap, 32768u)) return E_POINTER;
        memcpy(pbMap, inverse_cmap().rgb555, 32768u);
        return S_OK;
    }
    if (cbMap == 8192u) {
        if (!tt_mem_writable(pbMap, 8192u)) return E_POINTER;
        memcpy(pbMap, inverse_cmap().rgb445, 8192u);
        return S_OK;
    }
    return E_INVALIDARG;
}

/* ================================================================== Streams & COM helpers */
static WINAPI HRESULT tt_SHCreateStreamWrapper(BYTE *lpbData, DWORD dwDataLen, DWORD dwReserved, IStream_ **lppStream)
{
    IStream_ *null_p = nullptr;
    if (!lppStream || !tt_mem_writable(lppStream, sizeof(void *)) || !tt_poke_copy(lppStream, &null_p, sizeof(null_p))) return E_INVALIDARG;
    if (dwReserved != 0) return E_INVALIDARG;
    if (dwDataLen > 0 && (!lpbData || !tt_mem_readable(lpbData, dwDataLen))) return E_INVALIDARG;
    auto *buf = new (std::nothrow) WrapperStreamBuf();
    if (!buf) return E_OUTOFMEMORY;
    auto *s = new (std::nothrow) WrapperStream(buf, 0);
    buf->release();
    if (!s) return E_OUTOFMEMORY;
    if (dwDataLen > 0) {
        if (!s->shared->resize(dwDataLen)) { s->Release(); return E_OUTOFMEMORY; }
        if (!tt_peek_copy(s->shared->data, lpbData, dwDataLen)) { s->Release(); return E_INVALIDARG; }
    }
    s->publish();
    IStream_ *res = s;
    if (!tt_poke_copy(lppStream, &res, sizeof(res))) { s->Release(); return E_INVALIDARG; }
    return S_OK;
}

static WINAPI TT_NOSP BOOL tt_SHSkipJunction(ttcom::IBindCtx *pbc, const GUID *pclsid)
{
    GUID want{};
    if (!pbc || !tt_probe_read_guid(pclsid, &want)) return FALSE;
    if (!tt_probe_com_slots(pbc, {10}, false)) return FALSE;
    tt::CallRefs refs;
    static const char16_t kSkipKey[] = u"Skip Binding CLSID";
    WCHAR *gkey = static_cast<WCHAR *>(tt_heap_alloc(sizeof kSkipKey, false));
    if (!gkey) return FALSE;
    memcpy(gkey, kSkipKey, sizeof kSkipKey);
    refs.hold(gkey, tt_heap_free);
    tt::IUnknown *unk = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = pbc->GetObjectParam(gkey, &unk); }
    refs.undo(gkey);
    if (hr < 0 || !unk) return FALSE;
    refs.hold(unk, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    BOOL skip = FALSE;
    if (tt_probe_com_slots(unk, {0}, false)) {
        GUID *giid = static_cast<GUID *>(tt_heap_alloc(sizeof(GUID), false));
        if (!giid) return FALSE;
        *giid = shl_ext::IID_IPersist;
        refs.hold(giid, tt_heap_free);
        void *pers = nullptr;
        HRESULT qhr;
        { tt::AppCall app; qhr = unk->QueryInterface(*giid, &pers); }
        refs.undo(giid);
        if (qhr >= 0 && pers) {
            refs.hold(pers, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            if (tt_probe_com_slots(pers, {3}, false)) {
                GUID clsid{};
                HRESULT ghr;
                { tt::AppCall app; ghr = static_cast<IPersist_ *>(pers)->GetClassID(&clsid); }
                if (ghr >= 0 && clsid == want) skip = TRUE;
            }
        }
    }
    return skip;
}

static WINAPI HRESULT tt_SHCreatePropertyBagOnMemory(DWORD grfMode, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    auto *bag = new (std::nothrow) PropertyBag(nullptr, grfMode ? grfMode : STGM_READWRITE_);
    if (!bag) return E_OUTOFMEMORY;
    HRESULT hr = bag->QueryInterface(*riid, ppv);
    bag->Release();
    return hr;
}

static HRESULT create_property_bag_on_reg_key_host(HKEY hKey, const wstr &sub, DWORD grfMode,
                                                   const GUID &riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    if (!(riid == IID_IUnknown || riid == shl_ext::IID_IPropertyBag)) return E_NOINTERFACE;

    DWORD access = 0;
    DWORD rw = grfMode & 3u;
    if (rw == STGM_WRITE_) access = KEY_WRITE_;
    else if (rw == STGM_READWRITE_) access = KEY_READ_ | KEY_WRITE_;
    else access = KEY_READ_;

    HKEY opened = nullptr;
    LONG rc = 0;
    if (grfMode & STGM_CREATE_) {
        DWORD disp = 0;
        rc = ADV(RegCreateKeyExW, LONG, HKEY, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY *, DWORD *)(
            hKey, sub.c_str(), 0, nullptr, 0, access | KEY_WRITE_, nullptr, &opened, &disp);
    } else {
        rc = ADV(RegOpenKeyExW, LONG, HKEY, const WCHAR *, DWORD, DWORD, HKEY *)(
            hKey, sub.c_str(), 0, access, &opened);
    }
    if (rc != 0 || !opened) return hr_from_win32((DWORD)rc);

    auto *bag = new (std::nothrow) PropertyBag(opened, grfMode);
    if (!bag) {
        ADV(RegCloseKey, LONG, HKEY)(opened);
        return E_OUTOFMEMORY;
    }
    GUID g = riid;
    void *obj = nullptr;
    HRESULT hr = bag->QueryInterface(g, &obj);
    bag->Release();
    if (hr < 0) return hr;
    if (!tt_poke(ppv, obj)) {
        if (obj) static_cast<tt::IUnknown *>(obj)->Release();
        return E_POINTER;
    }
    return hr;
}

static WINAPI HRESULT tt_SHCreatePropertyBagOnRegKey(HKEY hKey, const WCHAR *subkey, DWORD grfMode,
                                                     const GUID *riid, void **ppv)
{
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    GUID g{};
    if (!hKey || !riid || !tt_mem_readable(riid, sizeof(GUID)) || !tt_peek_copy(&g, riid, sizeof(g))) return E_INVALIDARG;
    if (!(g == IID_IUnknown || g == shl_ext::IID_IPropertyBag)) return E_NOINTERFACE;
    wstr sub;
    if (subkey && !read_guest_wstr(subkey, sub)) return E_INVALIDARG;
    return create_property_bag_on_reg_key_host(hKey, sub, grfMode, g, ppv);
}

static WINAPI HRESULT tt_SHGetViewStatePropertyBag(const void *pidl, const WCHAR *bag_name, DWORD flags,
                                                   const GUID *riid, void **ppv)
{
    if (!tt_probe_out_ptr(ppv)) return E_POINTER;
    GUID g{};
    if (!riid || !tt_mem_readable(riid, sizeof(GUID)) || !tt_peek_copy(&g, riid, sizeof(g))) return E_INVALIDARG;
    if (!(g == IID_IUnknown || g == shl_ext::IID_IPropertyBag)) return E_NOINTERFACE;
    wstr wbag;
    if (bag_name) {
        if (!read_guest_wstr(bag_name, wbag)) return E_INVALIDARG;
    }
    if (wbag.empty()) wbag = W_("Shell");
    wstr path = wstr(W_("Software\\Microsoft\\Windows\\Shell\\Bags\\")) + hash_pidl_subkey(pidl) + W_("\\") + wbag;
    HKEY root = (HKEY)(uintptr_t)((flags & SHGVSPB_ALLUSERS_) ? HKEY_LOCAL_MACHINE_ : HKEY_CURRENT_USER_);
    HRESULT hr = create_property_bag_on_reg_key_host(root, path, STGM_READWRITE_ | STGM_CREATE_, g, ppv);
    if (hr >= 0) return hr;
    if (hr == E_ACCESSDENIED_)
        return tt_SHCreatePropertyBagOnMemory(STGM_READWRITE_, &g, ppv);
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_SHLoadFromPropertyBag(tt::IUnknown *punk, IPropertyBag_ *pbag)
{
    if (!punk || !pbag) return E_INVALIDARG;
    if (!tt_probe_com_slots(punk, {0}, false) || !tt_probe_com_slots(pbag, {3}, false)) return E_INVALIDARG;
    void *ppb = nullptr;
    tt::StackGuid iid_ppb(shl_ext::IID_IPersistPropertyBag);
    if (!iid_ppb) return E_OUTOFMEMORY;
    HRESULT hr;
    { tt::AppCall app; hr = punk->QueryInterface(iid_ppb, &ppb); }
    if (hr < 0 || !ppb) return hr < 0 ? hr : E_NOINTERFACE;
    tt::CallRefs refs;
    refs.hold(ppb, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    if (!tt_probe_com_slots(ppb, {5}, false)) return E_FAIL;
    { tt::AppCall app; hr = static_cast<IPersistPropertyBag_ *>(ppb)->Load(pbag, nullptr); }
    return hr;
}

static WINAPI HRESULT tt_SHCoCreateInstanceAC(const GUID *rclsid, tt::IUnknown *outer, DWORD ctx,
                                              const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    auto fn = OLE(CoCreateInstance, HRESULT, const GUID *, tt::IUnknown *, DWORD, const GUID *, void **);
    if (!fn) return E_FAIL;
    return fn(rclsid, outer, ctx, riid, ppv);
}

static WINAPI HMODULE tt_SHPinDllOfCLSID(const GUID *clsid)
{
    if (!clsid || !tt_mem_readable(clsid, sizeof(GUID))) return nullptr;
    WCHAR guid_str[64] = {};
    auto sfg = SHL_API("shlwapi", SHStringFromGUIDW, int, const GUID *, WCHAR *, int);
    if (!sfg || sfg(clsid, guid_str, 64) <= 0) return nullptr;
    wstr sub = wstr(W_("CLSID\\")) + guid_str + W_("\\InprocServer32");
    DWORD type = 0, cb = 0;
    HKEY hk = nullptr;
    if (ADV(RegOpenKeyExW, LONG, HKEY, const WCHAR *, DWORD, DWORD, HKEY *)(
            (HKEY)(uintptr_t)HKEY_CLASSES_ROOT_, sub.c_str(), 0, KEY_READ_, &hk) != 0)
        return nullptr;
    LONG rc = ADV(RegQueryValueExW, LONG, HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)(
        hk, nullptr, nullptr, &type, nullptr, &cb);
    if (rc != 0 || (type != REG_SZ_ && type != REG_EXPAND_SZ_) || !cb) {
        ADV(RegCloseKey, LONG, HKEY)(hk);
        return nullptr;
    }
    size_t wcap = (size_t)cb / sizeof(WCHAR) + 2u, wbytes = 0;
    if (!tt::checked_mul(wcap, sizeof(WCHAR), &wbytes) || wbytes > UINT32_MAX) {
        ADV(RegCloseKey, LONG, HKEY)(hk);
        return nullptr;
    }
    WCHAR *dll_path = static_cast<WCHAR *>(calloc(1, wbytes));
    if (!dll_path) {
        ADV(RegCloseKey, LONG, HKEY)(hk);
        return nullptr;
    }
    DWORD cb2 = (DWORD)wbytes;
    rc = ADV(RegQueryValueExW, LONG, HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)(
        hk, nullptr, nullptr, &type, (BYTE *)dll_path, &cb2);
    ADV(RegCloseKey, LONG, HKEY)(hk);
    if (rc != 0 || (type != REG_SZ_ && type != REG_EXPAND_SZ_)) { free(dll_path); return nullptr; }
    size_t chars = cb2 / sizeof(WCHAR);
    while (chars > 0 && dll_path[chars - 1] == 0) chars--;
    if (!chars) { free(dll_path); return nullptr; }
    wstr target_s(dll_path, chars);
    free(dll_path);
    if (type == REG_EXPAND_SZ_) target_s = expand_env_w(target_s);
    return K32(LoadLibraryW, HMODULE, const WCHAR *)(target_s.c_str());
}

/* ================================================================== Template registration */
static WINAPI HRESULT tt_SHRegisterValidateTemplate(const WCHAR *filename, DWORD dwFlags)
{
    wstr path;
    if (!read_guest_wstr(filename, path) || path.empty()) return E_INVALIDARG;
    if (dwFlags & ~SHRVT_VALID_) return E_INVALIDARG;
    if (!dwFlags) { tt_set_last_error(0); return S_FALSE; }

    HANDLE hf = K32(CreateFileW, HANDLE, const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)(
        path.c_str(), 0x80000000u /* GENERIC_READ */, 0x00000007u /* FILE_SHARE_READ|WRITE|DELETE */,
        nullptr, 3 /* OPEN_EXISTING */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return hr_last_err();

    BYTE *chunk = static_cast<BYTE *>(malloc(65536u));
    if (!chunk) {
        K32(CloseHandle, BOOL, HANDLE)(hf);
        return E_OUTOFMEMORY;
    }
    uint64_t h1 = TT_FNV1A_64_OFFSET;
    uint64_t h2 = 0x84222325cbf29ce4ULL;
    uint64_t off = 0;
    for (;;) {
        DWORD got = 0;
        if (!K32(ReadFile, BOOL, HANDLE, void *, DWORD, DWORD *, void *)(
                hf, chunk, 65536u, &got, nullptr)) {
            HRESULT hr = hr_last_err();
            free(chunk);
            K32(CloseHandle, BOOL, HANDLE)(hf);
            return hr;
        }
        if (got == 0) break;
        for (DWORD i = 0; i < got; i++) {
            h1 ^= chunk[i];
            h1 *= TT_FNV1A_64_PRIME;
            h2 ^= (uint64_t)chunk[i] + ((off + i) & 0xFFu);
            h2 *= TT_FNV1A_64_PRIME;
        }
        off += got;
    }
    free(chunk);
    K32(CloseHandle, BOOL, HANDLE)(hf);

    bool do_register = (dwFlags & (SHRVT_REGISTER_ | SHRVT_REGISTERIFEMPTY_)) != 0;
    bool do_validate = (dwFlags & SHRVT_VALIDATE_) != 0;
    if (!do_register && !do_validate) return E_INVALIDARG;

    static const WCHAR *const hex = W_("0123456789abcdef");
    wstr digest(32, (WCHAR)'0');
    for (int i = 0; i < 16; i++) {
        digest[i] = hex[(h1 >> (60 - i * 4)) & 0xFu];
        digest[16 + i] = hex[(h2 >> (60 - i * 4)) & 0xFu];
    }
    const WCHAR *reg_path = W_("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TemplateRegistry");

    if (!do_register) {
        HKEY hk = nullptr;
        LONG rc = ADV(RegOpenKeyExW, LONG, HKEY, const WCHAR *, DWORD, DWORD, HKEY *)(
            (HKEY)(uintptr_t)HKEY_CURRENT_USER_, reg_path, 0, KEY_READ_, &hk);
        if (rc != 0) return S_FALSE;
        DWORD type = 0, val = 0, cb = sizeof(val);
        rc = ADV(RegQueryValueExW, LONG, HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)(
            hk, digest.c_str(), nullptr, &type, (BYTE *)&val, &cb);
        ADV(RegCloseKey, LONG, HKEY)(hk);
        return (rc == 0 && type == REG_DWORD_) ? S_OK : S_FALSE;
    }

    HKEY hk = nullptr;
    DWORD disp = 0;
    LONG rc = ADV(RegCreateKeyExW, LONG, HKEY, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY *, DWORD *)(
        (HKEY)(uintptr_t)HKEY_CURRENT_USER_, reg_path, 0, nullptr, 0, KEY_READ_ | KEY_WRITE_, nullptr, &hk, &disp);
    if (rc != 0) return hr_from_win32((DWORD)rc);

    DWORD dummy_type = 0, existing = 0, cb = sizeof(existing);
    bool has_entry = ADV(RegQueryValueExW, LONG, HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)(
                         hk, digest.c_str(), nullptr, &dummy_type, (BYTE *)&existing, &cb) == 0;
    if (!has_entry || !(dwFlags & SHRVT_REGISTERIFEMPTY_)) {
        DWORD ver = 0x00002e37u;
        rc = ADV(RegSetValueExW, LONG, HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD)(
            hk, digest.c_str(), 0, REG_DWORD_, (const BYTE *)&ver, sizeof(ver));
        ADV(RegCloseKey, LONG, HKEY)(hk);
        return rc == 0 ? S_OK : hr_from_win32((DWORD)rc);
    }
    ADV(RegCloseKey, LONG, HKEY)(hk);
    return S_OK;
}

/* ================================================================== Ordinal & misc helpers */
static WINAPI HRESULT tt_SHLoadRegUIStringW(HKEY hkey, const WCHAR *value, WCHAR *buf, DWORD size)
{
    if (!hkey || !buf || !size) return E_INVALIDARG;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)size, sizeof(WCHAR), &bytes) || bytes > 0xFFFFFFFFu || !tt_mem_writable(buf, bytes))
        return E_INVALIDARG;
    wstr val_name;
    if (value && !read_guest_wstr(value, val_name)) return E_INVALIDARG;
    DWORD type = 0, cb = (DWORD)bytes;
    LONG rc = ADV(RegQueryValueExW, LONG, HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)(
        hkey, value ? val_name.c_str() : nullptr, nullptr, &type, (BYTE *)buf, &cb);
    if (rc != 0) return E_FAIL;
    if (type != REG_SZ_ && type != REG_EXPAND_SZ_) return E_FAIL;
    size_t term = std::min<size_t>(cb / sizeof(WCHAR), (size_t)size - 1u);
    buf[term] = 0;
    wstr raw(buf);
    if (type == REG_EXPAND_SZ_) raw = expand_env_w(raw);
    auto lis = SHL_API("shlwapi", SHLoadIndirectString, HRESULT, const WCHAR *, WCHAR *, UINT, void **);
    if (lis) return lis(raw.c_str(), buf, size, nullptr);
    put(buf, raw.c_str(), raw.size(), size);
    return S_OK;
}

static WINAPI BOOL tt_SHAboutInfoW(WCHAR *dest, DWORD dest_len)
{
    if (!dest || !dest_len) return FALSE;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)dest_len, sizeof(WCHAR), &bytes) || !tt_mem_writable(dest, bytes))
        return FALSE;
    HKEY hklm = (HKEY)(uintptr_t)HKEY_LOCAL_MACHINE_;
    wstr ver, owner, org;
    if (!reg_query_wstr(hklm, W_("SOFTWARE\\Microsoft\\Internet Explorer"), W_("Version"), ver) || ver.empty())
        ver = (const WCHAR *)(u"11.0." TT_WIN_BUILD_U16 u".0");
    reg_query_wstr(hklm, W_("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"), W_("RegisteredOwner"), owner);
    reg_query_wstr(hklm, W_("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"), W_("RegisteredOrganization"), org);
    wstr info = ver + W_("~~") + owner + W_("~") + org + W_("~");
    put(dest, info.c_str(), info.size(), dest_len);
    return TRUE;
}

static WINAPI BOOL tt_SHAboutInfoA(char *dest, DWORD dest_len)
{
    if (!dest || !dest_len || !tt_mem_writable(dest, dest_len)) return FALSE;
    WCHAR w[256] = {};
    if (!tt_SHAboutInfoW(w, 256)) return FALSE;
    put_a(dest, w, dest_len);
    return TRUE;
}

static WINAPI DWORD tt_SHTruncateString(char *s, DWORD size)
{
    if (!s || !size) return 0;
    if (!tt_mem_writable(s, size)) return 0;
    char *p = s;
    char *end = s + size - 1;
    while (p < end && *p) {
        char *next = nx(p);
        if (next > end) break;
        p = next;
    }
    *p = '\0';
    return (DWORD)(p - s);
}

static WINAPI DWORD tt_SHGetCurColorRes(void)
{
    HDC dc = U32(GetDC, HDC, HWND)(nullptr);
    if (!dc) return 32;
    int bpp = GDI(GetDeviceCaps, int, HDC, int)(dc, 12 /* BITSPIXEL */);
    int planes = GDI(GetDeviceCaps, int, HDC, int)(dc, 14 /* PLANES */);
    U32(ReleaseDC, int, HWND, HDC)(nullptr, dc);
    DWORD res = (DWORD)(bpp * planes);
    return res ? res : 32;
}

static WINAPI TT_NOSP DWORD tt_SHWaitForSendMessageThread(HANDLE h, DWORD timeout)
{
    DWORD start = K32(GetTickCount, DWORD, void)();
    DWORD rem = timeout;
    for (;;) {
        DWORD r = U32(MsgWaitForMultipleObjectsEx, DWORD, DWORD, const HANDLE *, DWORD, DWORD, DWORD)(
            1, &h, rem, 0x0040 /* QS_SENDMESSAGE */, 0);
        if (r != 1 /* WAIT_OBJECT_0 + 1 */) return r;
        BYTE msg[64];
        U32(PeekMessageW, BOOL, void *, HWND, UINT, UINT, UINT)(msg, nullptr, 0, 0, 0 /* PM_NOREMOVE */);
        if (timeout != 0xFFFFFFFFu) {
            DWORD elapsed = K32(GetTickCount, DWORD, void)() - start;
            if (elapsed >= timeout) return 0x00000102u /* WAIT_TIMEOUT */;
            rem = timeout - elapsed;
        }
    }
}

static WINAPI LRESULT tt_SHDefWindowProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (U32(IsWindowUnicode, BOOL, HWND)(hwnd))
        return U32(DefWindowProcW, LRESULT, HWND, UINT, WPARAM, LPARAM)(hwnd, msg, wp, lp);
    return U32(DefWindowProcA, LRESULT, HWND, UINT, WPARAM, LPARAM)(hwnd, msg, wp, lp);
}

static WINAPI TT_NOSP HANDLE tt_SHSetTimerQueueTimer(HANDLE queue, void *cb, void *ctx, DWORD due, DWORD period,
                                             const char * /*lib*/, DWORD flags)
{
    DWORD wt = flags;
    if (wt & 0x08u /* TPS_LONGEXECTIME */) { wt &= ~0x08u; wt |= 0x10u /* WT_EXECUTELONGFUNCTION */; }
    if (wt & 0x20u /* TPS_EXECUTEIO */) { wt &= ~0x20u; wt |= 0x01u /* WT_EXECUTEINIOTHREAD */; }
    HANDLE timer = nullptr;
    if (!K32(CreateTimerQueueTimer, BOOL, HANDLE *, HANDLE, void *, void *, DWORD, DWORD, ULONG)(
            &timer, queue, cb, ctx, due, period, wt))
        return nullptr;
    return timer;
}

/* shlwapi #258-#265 (Win11 26100 has no #261 SHCreateTimerQueue / #262 SHDeleteTimerQueue any more): the
 * shell's thread-pool wrappers are the kernel32 timer-queue and wait calls (the
 * library name is a pin for the callback's DLL, which the kernel pool does not need). Cancelling and
 * unregistering do not wait for a running callback (it may be the caller): ERROR_IO_PENDING is success. */
static WINAPI TT_NOSP HANDLE tt_SHRegisterWaitForSingleObject(HANDLE obj, void *cb, void *ctx, DWORD ms, const char * /*lib*/, DWORD flags)
{
    DWORD wt = flags;
    if (wt & 0x08u /* TPS_LONGEXECTIME */) { wt &= ~0x08u; wt |= 0x10u /* WT_EXECUTELONGFUNCTION */; }
    if (wt & 0x20u /* TPS_EXECUTEIO */) { wt &= ~0x20u; wt |= 0x01u /* WT_EXECUTEINIOTHREAD */; }
    HANDLE wait = nullptr;
    if (!K32(RegisterWaitForSingleObject, BOOL, HANDLE *, HANDLE, void *, void *, DWORD, ULONG)(&wait, obj, cb, ctx, ms, wt))
        return nullptr;
    return wait;
}
static WINAPI BOOL tt_SHUnregisterWait(HANDLE wait)
{
    if (K32(UnregisterWaitEx, BOOL, HANDLE, HANDLE)(wait, nullptr)) return TRUE;
    return tt_get_last_error() == ERROR_IO_PENDING;
}
static WINAPI BOOL tt_SHChangeTimerQueueTimer(HANDLE queue, HANDLE timer, DWORD due, DWORD period)
{
    return K32(ChangeTimerQueueTimer, BOOL, HANDLE, HANDLE, ULONG, ULONG)(queue, timer, due, period);
}
static WINAPI BOOL tt_SHCancelTimerQueueTimer(HANDLE queue, HANDLE timer)
{
    if (K32(DeleteTimerQueueTimer, BOOL, HANDLE, HANDLE, HANDLE)(queue, timer, nullptr)) return TRUE;
    return tt_get_last_error() == ERROR_IO_PENDING;
}

static WINAPI SECURITY_ATTRIBUTES_ *tt_CreateAllAccessSecurityAttributes(SECURITY_ATTRIBUTES_ *sa, void *sd, DWORD)
{
    if (!sa || !sd) return nullptr;
    if (!tt_mem_writable(sa, sizeof(SECURITY_ATTRIBUTES_)) || !tt_mem_writable(sd, sizeof(SECURITY_DESCRIPTOR_))) return nullptr;
    if (!ADV(InitializeSecurityDescriptor, BOOL, void *, DWORD)(sd, 1)) return nullptr;
    if (!ADV(SetSecurityDescriptorDacl, BOOL, void *, BOOL, void *, BOOL)(sd, TRUE, nullptr, FALSE)) return nullptr;
    sa->nLength = sizeof(SECURITY_ATTRIBUTES_);
    sa->lpSecurityDescriptor = sd;
    sa->bInheritHandle = FALSE;
    return sa;
}

static WINAPI void tt_SHChangeNotifyWrap(LONG ev, UINT flags, const void *item1, const void *item2)
{
    auto fn = SH32(SHChangeNotify, void, LONG, UINT, const void *, const void *);
    if (fn) fn(ev, flags, item1, item2);
}

static WINAPI BOOL tt_SHFlushSFCacheWrap(void) { return TRUE; }

static HRESULT build_web_folder_path_w(const wstr &wf, wstr &full_out)
{
    auto pGwd = K32(GetWindowsDirectoryW, UINT, WCHAR *, UINT);
    if (!pGwd) return E_FAIL;
    WCHAR stack_buf[512];
    UINT n = pGwd(stack_buf, 512);
    if (!n) return E_FAIL;
    if (n < 512) {
        full_out.assign(stack_buf, n);
    } else {
        std::vector<WCHAR> dyn;
        for (UINT cap = n; ; ) {
            if (!tt::try_vec_grow(dyn, cap)) return E_OUTOFMEMORY;
            dyn.resize(cap);
            n = pGwd(dyn.data(), cap);
            if (!n) return E_FAIL;
            if (n < cap) { full_out.assign(dyn.data(), n); break; }
            if (n <= cap) return E_FAIL;
            cap = n;
        }
    }
    if (full_out.back() != (WCHAR)'\\') full_out.push_back((WCHAR)'\\');
    full_out += W_("Web\\");
    full_out += wf;
    return S_OK;
}

static WINAPI HRESULT tt_SHGetWebFolderFilePathW(const WCHAR *file, WCHAR *path, DWORD path_len)
{
    if (!file || !path || !path_len) return E_INVALIDARG;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)path_len, sizeof(WCHAR), &bytes) || !tt_mem_writable(path, bytes))
        return E_INVALIDARG;
    wstr wf;
    if (!read_guest_wstr(file, wf) || wf.empty()) return E_INVALIDARG;
    wstr full;
    HRESULT hr = build_web_folder_path_w(wf, full);
    if (hr < 0) return hr;
    if (full.size() + 1 > path_len) return E_FAIL;
    if (!tt_poke_copy(path, full.c_str(), (full.size() + 1) * sizeof(WCHAR))) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_SHGetWebFolderFilePathA(const char *file, char *path, DWORD path_len)
{
    if (!file || !path || !path_len || !tt_mem_writable(path, path_len)) return E_INVALIDARG;
    std::string af;
    if (!read_guest_astr(file, af) || af.empty()) return E_INVALIDARG;
    wstr full;
    HRESULT hr = build_web_folder_path_w(to_w(af.c_str()), full);
    if (hr < 0) return hr;
    std::string out = to_a(full.c_str());
    if (out.size() + 1 > path_len) return E_FAIL;
    if (!tt_poke_copy(path, out.c_str(), out.size() + 1)) return E_INVALIDARG;
    return S_OK;
}

static WINAPI void tt_FixSlashesAndColonW(WCHAR *s)
{
    if (!s) return;
    WCHAR buf[256];
    WCHAR *cur = s;
    for (;;) {
        uintptr_t addr = (uintptr_t)cur;
        size_t page_rem_bytes = 4096u - (size_t)(addr & 4095u);
        size_t chunk = page_rem_bytes >= sizeof(WCHAR) ? (page_rem_bytes / sizeof(WCHAR)) : 1u;
        if (chunk > 256u) chunk = 256u;
        if (!tt_probe_peek_copy(buf, cur, chunk * sizeof(WCHAR))) return;
        size_t count = chunk;
        bool done = false;
        bool dirty = false;
        for (size_t i = 0; i < chunk; i++) {
            if (buf[i] == 0) { count = i; done = true; break; }
            if (buf[i] == (WCHAR)'/') { buf[i] = (WCHAR)'\\'; dirty = true; }
        }
        if (dirty && !tt_probe_poke_copy(cur, buf, count * sizeof(WCHAR))) return;
        if (done) return;
        cur += chunk;
    }
}

static WINAPI TT_NOSP DWORD tt_SHGetMachineInfo(DWORD flags)
{
    /* GMI_MIME=0, GMI_TSCLIENT=1, GMI_TSENABLED=2, GMI_DOCKSTATE=3, GMI_LAPTOP=4 */
    switch (flags) {
    case 1: /* GMI_TSCLIENT */
        return (DWORD)(U32(GetSystemMetrics, int, int)(0x1000 /* SM_REMOTESESSION */) != 0);
    case 4: /* GMI_LAPTOP */ {
        SYSTEM_POWER_STATUS_ sps;
        memset(&sps, 0, sizeof(sps));
        if (K32(GetSystemPowerStatus, BOOL, SYSTEM_POWER_STATUS_ *)(&sps))
            return (sps.BatteryFlag != 128 && sps.BatteryFlag != 255) ? 1u : 0u;
        return 0;
    }
    default:
        return 0;
    }
}

static WINAPI DWORD tt_SHGetAppCompatFlags(DWORD dwFlags)
{
    wstr path;
    if (!get_module_path_w(nullptr, path)) return 0;
    size_t sl = path.find_last_of(W_("\\/"));
    wstr base = (sl != wstr::npos) ? path.substr(sl + 1) : path;
    wstr key = wstr(W_("Software\\Microsoft\\Windows\\CurrentVersion\\ShellCompatibility\\Applications\\")) + base;
    HKEY hk = nullptr;
    if (ADV(RegOpenKeyExW, LONG, HKEY, const WCHAR *, DWORD, DWORD, HKEY *)(
            (HKEY)(uintptr_t)HKEY_LOCAL_MACHINE_, key.c_str(), 0, KEY_READ_, &hk) != 0)
        return 0;
    DWORD type = 0, val = 0, cb = sizeof(val);
    LONG rc = ADV(RegQueryValueExW, LONG, HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)(
        hk, W_("Flags"), nullptr, &type, (BYTE *)&val, &cb);
    ADV(RegCloseKey, LONG, HKEY)(hk);
    if (rc != 0 || type != REG_DWORD_) return 0;
    return dwFlags ? (val & dwFlags) : val;
}

static WINAPI TT_NOSP UINT tt_ZoneComputePaneSize(HWND hwnd)
{
    UINT width = 0x95; /* Windows default 149 px */
    if (!hwnd) return width;
    HGDIOBJ font = (HGDIOBJ)(intptr_t)U32(SendMessageW, LRESULT, HWND, UINT, WPARAM, LPARAM)(
        hwnd, 0x0031 /* WM_GETFONT */, 0, 0);
    HDC dc = U32(GetDC, HDC, HWND)(hwnd);
    if (!dc) return width;
    HGDIOBJ old_font = font ? GDI(SelectObject, HGDIOBJ, HDC, HGDIOBJ)(dc, font) : nullptr;
    static const WCHAR *const zones[] = { W_("Local intranet"), W_("Trusted sites"), W_("Internet"), W_("Restricted sites") };
    LONG max_cx = 0;
    for (const WCHAR *z : zones) {
        SIZE_ sz = { 0, 0 };
        if (GDI(GetTextExtentPoint32W, BOOL, HDC, const WCHAR *, int, SIZE_ *)(dc, z, (int)slen(z), &sz)) {
            if (sz.cx > max_cx) max_cx = sz.cx;
        }
    }
    if (old_font) GDI(SelectObject, HGDIOBJ, HDC, HGDIOBJ)(dc, old_font);
    U32(ReleaseDC, int, HWND, HDC)(hwnd, dc);
    if (max_cx > 0) width = (UINT)(max_cx + 32); /* icon + status bar padding */
    return width;
}

static WINAPI HRESULT tt_SHSetDefaultDialogFont(HWND hdlg, int id)
{
    if (!hdlg) return E_INVALIDARG;
    HWND ctrl = U32(GetDlgItem, HWND, HWND, int)(hdlg, id);
    if (!ctrl) return E_FAIL;
    HGDIOBJ font = GDI(GetStockObject, HGDIOBJ, int)(17 /* DEFAULT_GUI_FONT */);
    if (font) {
        U32(SendMessageW, LRESULT, HWND, UINT, WPARAM, LPARAM)(ctrl, 0x0030 /* WM_SETFONT */, (WPARAM)font, 0);
        U32(SetPropW, BOOL, HWND, const WCHAR *, HANDLE)(hdlg, W_("SHLWAPI_DefaultDialogFont"), font);
    }
    return S_OK;
}

static WINAPI void tt_SHRemoveDefaultDialogFont(HWND hdlg)
{
    if (!hdlg) return;
    U32(RemovePropW, HANDLE, HWND, const WCHAR *)(hdlg, W_("SHLWAPI_DefaultDialogFont"));
}

static WINAPI TT_NOSP DWORD tt_GetPerfTime(void)
{
    int64_t qpc = 0;
    if (K32(QueryPerformanceCounter, BOOL, int64_t *)(&qpc)) return (DWORD)qpc;
    return K32(GetTickCount, DWORD, void)();
}

namespace {
struct StopWatchEntry { DWORD id, type, time, extra; };
struct StopWatchState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    DWORD mode = 0;
    std::vector<StopWatchEntry> entries;
};
StopWatchState *g_sw_state = nullptr;
static WINAPI __attribute__((noinline, cold)) StopWatchState *sw_state_init_slow()
{
    alignas(StopWatchState) static unsigned char storage[sizeof(StopWatchState)];
    static auto *s = new (storage) StopWatchState();
    __atomic_store_n(&g_sw_state, s, __ATOMIC_RELEASE);
    return s;
}
inline StopWatchState &sw_state()
{
    StopWatchState *s = __atomic_load_n(&g_sw_state, __ATOMIC_ACQUIRE);
    return __builtin_expect(s != nullptr, 1) ? *s : *sw_state_init_slow();
}
} // namespace

static WINAPI DWORD tt_StopWatchMode(void)
{
    tt::ScopedLock g(sw_state().mu);
    return sw_state().mode;
}

static WINAPI DWORD tt_StopWatchFlush(void)
{
    tt::ScopedLock g(sw_state().mu);
    sw_state().entries.clear();
    return 0;
}

static WINAPI DWORD tt_StopWatchA(DWORD id, const char *desc, DWORD type, DWORD flags, DWORD /*reserved*/)
{
    if (desc) { size_t n = 0; (void)tt_safe_strnlen(desc, 1, 256, &n); }
    auto &st = sw_state();
    tt::SysvScopedLock g(st.mu);
    if (st.mode) {
        if (!tt::try_vec_grow(st.entries, st.entries.size() + 1u))
            return ERROR_NOT_ENOUGH_MEMORY;
        st.entries.push_back({ id, type, tt_GetPerfTime(), flags });
    }
    return 0;
}

static WINAPI DWORD tt_StopWatchW(DWORD id, const WCHAR *desc, DWORD type, DWORD flags, DWORD /*reserved*/)
{
    if (desc) { size_t n = 0; (void)tt_safe_wcsnlen(desc, 256, &n); }
    auto &st = sw_state();
    tt::SysvScopedLock g(st.mu);
    if (st.mode) {
        if (!tt::try_vec_grow(st.entries, st.entries.size() + 1u))
            return ERROR_NOT_ENOUGH_MEMORY;
        st.entries.push_back({ id, type, tt_GetPerfTime(), flags });
    }
    return 0;
}

static WINAPI WCHAR *tt_StrChrNIW(const WCHAR *pszStart, WCHAR wMatch, UINT cchMax)
{
    if (!pszStart || !cchMax) return nullptr;
    static void *s_fn;
    typedef WCHAR *(WINAPI *fn_t)(const WCHAR *, WCHAR, UINT);
    if (auto fn = (fn_t)tt_cached_builtin(&s_fn, "kernelbase", "StrChrNIW"))
        return fn(pszStart, wMatch, cchMax);
    auto lo = [](WCHAR c) -> WCHAR { return (c >= 'A' && c <= 'Z') ? (WCHAR)(c + 32) : c; };
    WCHAR m = lo(wMatch);
    for (UINT i = 0; i < cchMax && pszStart[i]; i++)
        if (lo(pszStart[i]) == m) return (WCHAR *)(pszStart + i);
    return nullptr;
}

static WINAPI HRESULT tt_SHPackDispParamsV(DISPPARAMS *params, VARIANT *vars, UINT n, void *va)
{
    if (!params || !tt_mem_writable(params, sizeof(DISPPARAMS))) return E_INVALIDARG;
    size_t bytes = 0;
    if (n && (!vars || !va || !tt::checked_mul((size_t)n, sizeof(VARIANT), &bytes) || !tt_mem_writable(vars, bytes)))
        return E_INVALIDARG;
    params->cArgs = n;
    params->cNamedArgs = 0;
    params->rgdispidNamedArgs = nullptr;
    params->rgvarg = n ? vars : nullptr;
    const uint8_t *ap = (const uint8_t *)va;
    constexpr size_t SLOT = sizeof(void *);
    auto take = [&](void *dst, size_t sz) -> bool {
        size_t step = (sz + SLOT - 1u) & ~(SLOT - 1u);
        if (!tt_mem_readable(ap, step)) return false;
        memcpy(dst, ap, sz);
        ap += step;
        return true;
    };
    for (UINT i = 0; i < n; i++) {
        VARIANT *v = &vars[n - 1u - i];
        memset(v, 0, sizeof *v);
        int vt_raw = 0;
        if (!take(&vt_raw, sizeof(int))) return E_INVALIDARG;
        v->vt = (VARTYPE)vt_raw;
        if (v->vt == VT_EMPTY) v->vt = VT_I4;
        switch (v->vt) {
        case VT_R8: case VT_DATE: {
            double d = 0.0;
            if (!take(&d, sizeof d)) return E_INVALIDARG;
            v->dblVal = d;
            break;
        }
        case VT_R4: {
            double d = 0.0;
            if (!take(&d, sizeof d)) return E_INVALIDARG;
            v->fltVal = (float)d;
            break;
        }
        case VT_I8: case VT_UI8: case VT_CY: {
            LONGLONG ll = 0;
            if (!take(&ll, sizeof ll)) return E_INVALIDARG;
            v->llVal = ll;
            break;
        }
        case VT_I1: case VT_UI1: case VT_I2: case VT_UI2: case VT_BOOL:
        case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_ERROR: {
            LONG lv = 0;
            if (!take(&lv, sizeof lv)) return E_INVALIDARG;
            v->lVal = lv;
            break;
        }
        default: {
            void *p = nullptr;
            if (!take(&p, sizeof p)) return E_INVALIDARG;
            v->byref = p;
            break;
        }
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_IStream_ReadPidl(IStream_ *pstm, void **ppidlOut)
{
    static void *s_fn;
    auto fn = (HRESULT (WINAPI *)(IStream_ *, void **))tt_cached_builtin(&s_fn, "shell32", "ILLoadFromStreamEx");
    if (!fn) {
        if (ppidlOut && tt_mem_writable(ppidlOut, sizeof(void *))) *ppidlOut = nullptr;
        return E_FAIL;
    }
    return fn(pstm, ppidlOut);
}

static WINAPI HRESULT tt_IStream_WritePidl(IStream_ *pstm, const void *pidl)
{
    static void *s_fn;
    auto fn = (HRESULT (WINAPI *)(IStream_ *, const void *))tt_cached_builtin(&s_fn, "shell32", "ILSaveToStream");
    return fn ? fn(pstm, pidl) : E_FAIL;
}

static WINAPI TT_NOSP HRESULT tt_SHPropertyBag_ReadStrAlloc(IPropertyBag_ *ppb, const WCHAR *pszPropName, WCHAR **ppszValue)
{
    if (!ppszValue || !tt_mem_writable(ppszValue, sizeof(void *))) return E_POINTER;
    if (!tt_probe_com_slots(ppb, {3}, false) || !pszPropName) {
        (void)tt_poke(ppszValue, (WCHAR *)nullptr);
        return E_INVALIDARG;
    }
    size_t nlen = 0;
    if (!tt_safe_wcsnlen(pszPropName, 0x3ffffffeu, &nlen) || nlen == 0x3ffffffeu) {
        (void)tt_poke(ppszValue, (WCHAR *)nullptr);
        return E_INVALIDARG;
    }
    VARIANT *var = static_cast<VARIANT *>(tt_heap_alloc(sizeof(VARIANT), true));
    if (!var) {
        (void)tt_poke(ppszValue, (WCHAR *)nullptr);
        return E_OUTOFMEMORY;
    }
    var->vt = VT_BSTR;
    auto drop_fn = [](void *p) {
        if (tt_unwind_ending) return;
        VARIANT *vp = static_cast<VARIANT *>(p);
        tt::UnwindUndo free_guard(vp, [](void *q) { if (!tt_unwind_ending) tt_heap_free(q); });
        VARIANT snap = *vp;
        vp->vt = VT_EMPTY;
        tt_VariantClear(&snap);
        free_guard.end();
        tt_heap_free(vp);
    };
    tt::UnwindUndo drop_var(var, drop_fn);
    HRESULT hr;
    { tt::AppCall app; hr = ppb->Read(pszPropName, var, nullptr); }
    bool wrote_out = false;
    if (hr >= 0) {
        static void *s_vct;
        auto pVct = (HRESULT (WINAPI *)(VARIANT *, VARIANT *, USHORT, VARTYPE))tt_cached_builtin(&s_vct, "oleaut32", "VariantChangeType");
        if (var->vt != VT_BSTR) {
            if (!pVct) hr = E_FAIL;
            else hr = pVct(var, var, 0, VT_BSTR);
        }
    }
    if (hr >= 0) {
        BSTR bstr = var->bstrVal;
        size_t cch = 0;
        if (bstr && (!tt_safe_wcsnlen(bstr, 0x3ffffffeu, &cch) || cch == 0x3ffffffeu)) {
            hr = E_FAIL;
        } else {
            size_t bytes = 0;
            if (!tt::checked_mul(cch + 1u, sizeof(WCHAR), &bytes)) {
                hr = E_OUTOFMEMORY;
            } else {
                WCHAR *out = (WCHAR *)tt_CoTaskMemAlloc(bytes);
                if (!out) {
                    hr = E_OUTOFMEMORY;
                } else if (cch && !tt_peek_copy(out, bstr, cch * sizeof(WCHAR))) {
                    tt_CoTaskMemFree(out);
                    hr = E_FAIL;
                } else {
                    out[cch] = 0;
                    if (tt_poke(ppszValue, out)) {
                        wrote_out = true;
                        hr = S_OK;
                    } else {
                        tt_CoTaskMemFree(out);
                        hr = E_POINTER;
                    }
                }
            }
        }
    }
    /* Keep drop_var armed across tt_VariantClear so SEH inside guest Release() still frees var without double-clear. */
    VARIANT snap = *var;
    var->vt = VT_EMPTY;
    tt_VariantClear(&snap);
    drop_var.end();
    tt_heap_free(var);
    if (!wrote_out && hr != E_POINTER) (void)tt_poke(ppszValue, (WCHAR *)nullptr);
    return hr;
}

static WINAPI TT_NOSP HRESULT tt_SHPropertyBag_WriteBSTR(IPropertyBag_ *ppb, const WCHAR *pszPropName, const WCHAR *bstrVal)
{
    if (!tt_probe_com_slots(ppb, {4}, false) || !pszPropName) return E_INVALIDARG;
    size_t nlen = 0;
    if (!tt_safe_cwcsnlen(pszPropName, SIZE_MAX / sizeof(WCHAR), &nlen)) return E_INVALIDARG;
    VARIANT var{};
    var.vt = VT_BSTR;
    var.bstrVal = (BSTR)bstrVal;
    tt::AppCall app;
    return ppb->Write(pszPropName, &var);
}

static WINAPI LONG tt_SHRegGetValueFromHKCUHKLM(const WCHAR *pwszKey, const WCHAR *pwszValue, DWORD srrfFlags,
                                                DWORD *pdwType, void *pvData, DWORD *pcbData)
{
    if (!pwszKey) return ERROR_INVALID_PARAMETER;
    static void *s_get;
    typedef LONG (WINAPI *fn_t)(HKEY, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
    auto pGet = (fn_t)tt_cached_builtin(&s_get, "shlwapi", "SHRegGetValueW");
    if (!pGet) return ERROR_FILE_NOT_FOUND;
    DWORD orig_cb = 0;
    if (pcbData) {
        if (!tt_mem_writable(pcbData, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
        orig_cb = *pcbData;
    }
    LONG rc = pGet((HKEY)(ULONG_PTR)0x80000001u /* HKCU */, pwszKey, pwszValue, srrfFlags, pdwType, pvData, pcbData);
    if (rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND) {
        if (pcbData) *pcbData = orig_cb;
        rc = pGet((HKEY)(ULONG_PTR)0x80000002u /* HKLM */, pwszKey, pwszValue, srrfFlags, pdwType, pvData, pcbData);
    }
    return rc;
}

static WINAPI TT_NOSP BOOL tt_SHRegGetBoolValueFromHKCUHKLM(const WCHAR *pszKey, const WCHAR *pszValue, BOOL fDefault)
{
    if (!pszKey) return fDefault;
    WCHAR buf[64] = {};
    DWORD type = 0, cb = sizeof buf;
    LONG rc = tt_SHRegGetValueFromHKCUHKLM(pszKey, pszValue, 0x0000FFFFu /* SRRF_RT_ANY */, &type, buf, &cb);
    if (rc != 0) return fDefault;
    if (type == 4u /* REG_DWORD */ && cb >= sizeof(DWORD)) {
        DWORD v = 0;
        memcpy(&v, buf, sizeof v);
        return v != 0 ? TRUE : FALSE;
    }
    if ((type == 1u /* REG_SZ */ || type == 2u /* REG_EXPAND_SZ */) && cb >= sizeof(WCHAR)) {
        buf[63] = 0;
        auto eqi = [](const WCHAR *a, const char *b) -> bool {
            for (; *a && *b; a++, b++) {
                WCHAR c = (*a >= 'a' && *a <= 'z') ? (WCHAR)(*a - 32) : *a;
                if (c != (WCHAR)(unsigned char)*b) return false;
            }
            return *a == 0 && *b == 0;
        };
        if (eqi(buf, "1") || eqi(buf, "YES") || eqi(buf, "TRUE")) return TRUE;
        if (eqi(buf, "0") || eqi(buf, "NO") || eqi(buf, "FALSE")) return FALSE;
    }
    return fDefault;
}

static bool reg_get_hkcu_hklm_str(const std::u16string &subkey, DWORD srrf_flags, std::u16string &out)
{
    out.clear();
    size_t kbytes = 0;
    if (!tt::checked_mul(subkey.size() + 1u, sizeof(WCHAR), &kbytes)) return false;
    WCHAR *kbuf = static_cast<WCHAR *>(tt_heap_alloc(kbytes, false));
    if (!kbuf) return false;
    memcpy(kbuf, subkey.c_str(), kbytes);
    DWORD cb = 0;
    LONG rc = tt_SHRegGetValueFromHKCUHKLM(kbuf, nullptr, srrf_flags, nullptr, nullptr, &cb);
    if (rc != 0 || cb < sizeof(WCHAR)) { tt_heap_free(kbuf); return false; }
    size_t alloc_bytes = (size_t)cb + sizeof(WCHAR);
    if (alloc_bytes < (size_t)cb) { tt_heap_free(kbuf); return false; }
    WCHAR *vbuf = static_cast<WCHAR *>(tt_heap_alloc(alloc_bytes, true));
    if (!vbuf) { tt_heap_free(kbuf); return false; }
    DWORD got = cb;
    rc = tt_SHRegGetValueFromHKCUHKLM(kbuf, nullptr, srrf_flags, nullptr, vbuf, &got);
    tt_heap_free(kbuf);
    if (rc != 0) { tt_heap_free(vbuf); return false; }
    size_t max_w = (size_t)got / sizeof(WCHAR);
    size_t len = 0;
    while (len < max_w && vbuf[len] != 0) len++;
    if (!len || !tt::try_str_reset_resize(out, len)) { tt_heap_free(vbuf); return false; }
    memcpy(&out[0], vbuf, len * sizeof(WCHAR));
    tt_heap_free(vbuf);
    return true;
}

static WINAPI HRESULT tt_SHRunIndirectRegClientCommand(HWND hwnd, const WCHAR *pszClientType)
{
    if (!pszClientType) return E_INVALIDARG;
    static void *s_se;
    typedef HINSTANCE (WINAPI *se_t)(HWND, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, int);
    auto pSe = (se_t)tt_cached_builtin(&s_se, "shell32", "ShellExecuteW");
    if (!pSe) return E_FAIL;

    WCHAR *cmd_buf = nullptr;
    {
        size_t len = 0, bytes = 0;
        if (!tt_safe_wcsnlen(pszClientType, 0x3ffffffeu, &len) || !len || len == 0x3ffffffeu || !tt::checked_mul(len, sizeof(WCHAR), &bytes))
            return E_INVALIDARG;
        std::u16string client_type;
        if (!tt::try_str_reset_resize(client_type, len)) return E_OUTOFMEMORY;
        if (!tt_peek_copy(&client_type[0], pszClientType, bytes)) return E_INVALIDARG;

        static constexpr char16_t kPrefix[] = u"Software\\Clients\\";
        static constexpr size_t kPrefixLen = sizeof(kPrefix) / sizeof(char16_t) - 1;
        size_t base_len = 0;
        std::u16string base;
        if (!tt::checked_add(kPrefixLen, client_type.size(), &base_len) || !tt::try_str_reserve(base, base_len))
            return E_OUTOFMEMORY;
        base.assign(kPrefix, kPrefixLen);
        base.append(client_type);

        std::u16string client;
        if (!reg_get_hkcu_hklm_str(base, 0x00000002u /* SRRF_RT_REG_SZ */, client))
            return (HRESULT)0x80070002u /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */;

        static constexpr char16_t kSuffix[] = u"\\shell\\open\\command";
        static constexpr size_t kSuffixLen = sizeof(kSuffix) / sizeof(char16_t) - 1;
        size_t key_len = 0;
        std::u16string cmd_key;
        if (!tt::checked_add(base.size(), (size_t)1u, &key_len) ||
            !tt::checked_add(key_len, client.size(), &key_len) ||
            !tt::checked_add(key_len, kSuffixLen, &key_len) ||
            !tt::try_str_reserve(cmd_key, key_len))
            return E_OUTOFMEMORY;
        cmd_key.assign(base);
        cmd_key.push_back(u'\\');
        cmd_key.append(client);
        cmd_key.append(kSuffix, kSuffixLen);

        std::u16string cmd;
        if (!reg_get_hkcu_hklm_str(cmd_key, 0x00000006u /* SRRF_RT_REG_SZ|EXPAND_SZ */, cmd))
            return (HRESULT)0x80070002u;

        size_t cmd_bytes = 0;
        if (!tt::checked_mul(cmd.size() + 1u, sizeof(WCHAR), &cmd_bytes)) return E_OUTOFMEMORY;
        cmd_buf = static_cast<WCHAR *>(tt_heap_alloc(cmd_bytes, false));
        if (!cmd_buf) return E_OUTOFMEMORY;
        memcpy(cmd_buf, cmd.c_str(), cmd_bytes);
    }

    tt::UnwindUndo cmd_u(cmd_buf, [](void *p) { if (!tt_unwind_ending) tt_heap_free(p); });
    HINSTANCE h = pSe(hwnd, nullptr, cmd_buf, nullptr, nullptr, 1 /* SW_SHOWNORMAL */);
    cmd_u.end();
    tt_heap_free(cmd_buf);
    return (uintptr_t)h > 32u ? S_OK : E_FAIL;
}

static WINAPI int tt_ShellMessageBoxInternal(BOOL fUnicode, HINSTANCE hInst, HWND hWnd,
                                             const void *lpcText, const void *lpcTitle, UINT fuStyle, void *va)
{
    static void *s_lsw, *s_lsa, *s_mb, *s_gwt, *s_fmw, *s_fma;
    auto pLsw = (int (WINAPI *)(HINSTANCE, UINT, WCHAR *, int))tt_cached_builtin(&s_lsw, "user32", "LoadStringW");
    auto pLsa = (int (WINAPI *)(HINSTANCE, UINT, char *, int))tt_cached_builtin(&s_lsa, "user32", "LoadStringA");
    auto pMb  = (int (WINAPI *)(HWND, const WCHAR *, const WCHAR *, UINT))tt_cached_builtin(&s_mb, "user32", "MessageBoxW");
    auto pGwt = (int (WINAPI *)(HWND, WCHAR *, int))tt_cached_builtin(&s_gwt, "user32", "GetWindowTextW");
    auto pFmw = (DWORD (WINAPI *)(DWORD, const void *, DWORD, DWORD, WCHAR *, DWORD, void *))tt_cached_builtin(&s_fmw, "kernel32", "FormatMessageW");
    auto pFma = (DWORD (WINAPI *)(DWORD, const void *, DWORD, DWORD, char *, DWORD, void *))tt_cached_builtin(&s_fma, "kernel32", "FormatMessageA");
    if (!pMb) return 0;
    void *va_safe = (va && tt_mem_readable(va, sizeof(void *))) ? va : nullptr;
    DWORD fm_flags = 0x500u /* FORMAT_MESSAGE_FROM_STRING | ALLOCATE_BUFFER */ | (va_safe ? 0u : 0x200u /* IGNORE_INSERTS */);
    WCHAR owner_title[256] = {};
    auto caption_or_owner = [&](const WCHAR *c) -> const WCHAR * {
        if (c && *c) return c;
        owner_title[0] = 0;
        if (hWnd && pGwt) pGwt(hWnd, owner_title, 255);
        owner_title[255] = 0;
        return owner_title;
    };
    if (fUnicode) {
        std::u16string tbuf, cbuf;
        auto load_w = [&](const void *src, std::u16string &dst) -> const WCHAR * {
            if (!src) return nullptr;
            if ((uintptr_t)src <= 0xFFFFu) {
                if (!pLsw) return nullptr;
                for (size_t cap = 256;; ) {
                    if (!tt::try_str_reset_resize(dst, cap)) return nullptr;
                    int got = pLsw(hInst, (UINT)(uintptr_t)src, (WCHAR *)dst.data(), (int)cap);
                    if (got <= 0) { dst.clear(); return nullptr; }
                    if ((size_t)got + 1u < cap) { dst.resize((size_t)got); return (const WCHAR *)dst.c_str(); }
                    size_t next = 0;
                    if (!tt::checked_mul(cap, (size_t)2u, &next) || next > (size_t)INT_MAX) {
                        dst.resize((size_t)got);
                        return (const WCHAR *)dst.c_str();
                    }
                    cap = next;
                }
            }
            if (!tt_peek_guest_wstr((const WCHAR *)src, dst)) return nullptr;
            return (const WCHAR *)dst.c_str();
        };
        const WCHAR *t = load_w(lpcText, tbuf);
        const WCHAR *c = caption_or_owner(load_w(lpcTitle, cbuf));
        WCHAR *msg = nullptr;
        if (t && pFmw) pFmw(fm_flags, t, 0, 0, (WCHAR *)&msg, 0, va_safe ? &va_safe : nullptr);
        int r = pMb(hWnd, msg ? msg : (t ? t : W_("")), c, fuStyle);
        if (msg) tt_LocalFree(msg);
        return r;
    }
    std::string tbuf, cbuf;
    auto load_a = [&](const void *src, std::string &dst) -> const char * {
        if (!src) return nullptr;
        if ((uintptr_t)src <= 0xFFFFu) {
            if (!pLsa) return nullptr;
            for (size_t cap = 256;; ) {
                if (!tt::try_str_reset_resize(dst, cap)) return nullptr;
                int got = pLsa(hInst, (UINT)(uintptr_t)src, dst.data(), (int)cap);
                if (got <= 0) { dst.clear(); return nullptr; }
                if ((size_t)got + 1u < cap) { dst.resize((size_t)got); return dst.c_str(); }
                size_t next = 0;
                if (!tt::checked_mul(cap, (size_t)2u, &next) || next > (size_t)INT_MAX) {
                    dst.resize((size_t)got);
                    return dst.c_str();
                }
                cap = next;
            }
        }
        if (!tt_peek_guest_astr((const char *)src, dst)) return nullptr;
        return dst.c_str();
    };
    const char *t = load_a(lpcText, tbuf);
    const char *c = load_a(lpcTitle, cbuf);
    char *msg = nullptr;
    if (t && pFma) pFma(fm_flags, t, 0, 0, (char *)&msg, 0, va_safe ? &va_safe : nullptr);
    tt::A16 tw(msg ? msg : (t ? t : ""));
    tt::A16 cw(c ? c : "");
    if (msg) tt_LocalFree(msg);
    return pMb(hWnd, tw.c_str() ? tw.c_str() : W_(""), caption_or_owner(c ? cw.c_str() : nullptr), fuStyle);
}

static WINAPI HRESULT tt_DllGetClassObject_shlwapi(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    return (HRESULT)0x80040111u /* CLASS_E_CLASSNOTAVAILABLE */;
}

static WINAPI HRESULT tt_DllGetVersion_shlwapi(DLLVERSIONINFO2_ *dvi)
{
    if (!dvi || !tt_mem_writable(dvi, sizeof(DWORD))) return E_INVALIDARG;
    DWORD sz = dvi->cbSize;
    if (sz != 20u && sz != sizeof(DLLVERSIONINFO2_)) return E_INVALIDARG;
    if (!tt_mem_writable(dvi, sz)) return E_POINTER;
    dvi->dwMajorVersion = 6;
    dvi->dwMinorVersion = 0;
    dvi->dwBuildNumber  = 2900;
    dvi->dwPlatformID   = 2 /* DLLVER_PLATFORM_NT */;
    if (sz == sizeof(DLLVERSIONINFO2_)) {
        dvi->dwFlags = 0;
        dvi->ullVersion = ((ULONGLONG)6 << 48) | ((ULONGLONG)0 << 32) | ((ULONGLONG)2900 << 16) | 2180ULL;
    }
    return S_OK;
}

TT_EXPORTS("shlwapi", shlwapi_ext,
    TT_X(MLLoadLibraryA), TT_X(MLLoadLibraryW), TT_X(MLFreeLibrary),
    TT_X(MLBuildResURLA), TT_X(MLBuildResURLW), TT_X(MLGetUILanguage),
    TT_X(MLIsMLHInstance), TT_X(MLSetMLHInstance), TT_X(MLClearMLHInstance),
    TT_X(SHSendMessageBroadcastA), TT_X(SHSendMessageBroadcastW),
    TT_X(SHCreateShellPalette), TT_X(SHGetInverseCMAP),
    TT_X(SHCreateStreamWrapper), TT_X(SHSkipJunction),
    TT_X(SHGetViewStatePropertyBag), TT_X(SHCreatePropertyBagOnRegKey), TT_X(SHCreatePropertyBagOnMemory),
    TT_X(SHLoadFromPropertyBag), TT_X(SHCoCreateInstanceAC), TT_X(SHPinDllOfCLSID),
    TT_X(SHRegisterValidateTemplate), TT_X(SHLoadRegUIStringW),
    TT_X(SHAboutInfoA), TT_X(SHAboutInfoW), TT_X(SHTruncateString),
    TT_X(SHGetCurColorRes), TT_X(SHWaitForSendMessageThread), TT_X(SHDefWindowProc),
    TT_X(SHSetTimerQueueTimer), TT_X(SHRegisterWaitForSingleObject), TT_X(SHUnregisterWait), TT_X(SHChangeTimerQueueTimer),
    TT_X(SHCancelTimerQueueTimer), TT_X(CreateAllAccessSecurityAttributes),
    TT_X(SHChangeNotifyWrap), TT_X(SHFlushSFCacheWrap),
    TT_X(SHGetWebFolderFilePathA), TT_X(SHGetWebFolderFilePathW), TT_X(FixSlashesAndColonW),
    TT_X(SHGetMachineInfo), TT_X(SHGetAppCompatFlags), TT_X(ZoneComputePaneSize),
    TT_X(SHSetDefaultDialogFont), TT_X(SHRemoveDefaultDialogFont),
    TT_X(GetPerfTime), TT_X(StopWatchMode), TT_X(StopWatchFlush), TT_X(StopWatchA), TT_X(StopWatchW),
    TT_X(StrChrNIW), TT_X(SHPackDispParamsV), TT_X(SHRunIndirectRegClientCommand),
    TT_X(IStream_ReadPidl), TT_X(IStream_WritePidl),
    TT_X(SHPropertyBag_ReadStrAlloc), TT_X(SHPropertyBag_WriteBSTR),
    TT_X(SHRegGetValueFromHKCUHKLM), TT_X(SHRegGetBoolValueFromHKCUHKLM),
    TT_X(ShellMessageBoxInternal),
    { "DllGetClassObject", (void *)tt_DllGetClassObject_shlwapi },
    { "DllGetVersion", (void *)tt_DllGetVersion_shlwapi })
