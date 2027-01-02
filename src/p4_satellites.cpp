/*
 * P4 Satellite DLLs (src/p4_satellites.cpp):
 * Implements all 30 remaining P4 satellite DLLs:
 *   nddeapi (26), ctl3d32 (24), wminet_utils (21), inetcomm (15 + 16 COM classes),
 *   capi2032 (11), serialui (7), wnaspi32 (6), inetcpl.cpl (5), cards (5),
 *   cryptext (4), sti (3 + StillImage class), ntprint (3), cryptdll (3 MD5 + 3 Kerberos CDLocate*),
 *   winnls32 (2), rtutils (2), mscat32 (28 wintrust forwarders), pidgen (2), atmlib (2),
 *   winbrand (1), wiaservc (1 + WiaDevMgr class), twaindsm (1), twain_32 (1),
 *   srvsvc (1), pstorec (1), joy.cpl (1), desk.cpl (1), connect (1),
 *   appwiz.cpl (1), aclui (3 incl. IID_ISecurityInformation), acledit (1).
 *
 * All guest-visible COM interfaces & classes live in named namespace `tt_p4_sat`
 * so GCC -O2 never IPA-devirtualizes guest vtable calls.
 */
#include "titania.h"
#include "util/base64.h"
#include "util/crc32.h"
#include "util/fd_io.h"
#include "util/fd_sync.h"
#include "util/file_url.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/poke_rollback.h"
#include "util/host_io.h"
#include "util/istream_read.h"
#include "util/guid.h"
#include "util/keep_errno.h"
#include "com.h"
#include "orpc.h"
#include "com_moniker.h"
#include "oleauto.h"
#include "util/com_alloc.h"
#include "util/code_ptr.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/file_save.h"
#include "util/k32_alloc.h"
#include "util/peek_len.h"
#include "util/save_beside.h"
#include "util/try_alloc.h"
#include <string_view>
#include "wmi_internal.h"
#include "util/sized_read.h"
#include "util/call_refs.h"
#include "util/box_vec.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include "util/com_publish.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/md5.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <wctype.h>
#include <algorithm>
#include <atomic>
#include <map>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

template <class T>
[[gnu::noinline, gnu::cold]] static void WINAPI tt_com_delete_ms(T *p) { delete p; }

#define P4_NOSP __attribute__((no_stack_protector))
template <class T>
[[gnu::always_inline]] static inline bool p4_poke_ptr(T **dst, void *v)
{
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(dst), v);
}
template <class T>
[[gnu::always_inline]] static inline bool p4_poke_u32(T *dst, uint32_t v)
{
    static_assert(sizeof(T) == 4);
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(dst), v);
}
[[gnu::always_inline]] static inline bool p4_poke_u64(void *dst, uint64_t v)
{
    return tt_probe_poke_u64(dst, v);
}
template <class T>
[[gnu::always_inline]] static inline bool zero_out(T **dst)
{
    return tt::com_clear(dst);
}

#define P4_CACHED_BUILTIN(dll, name) ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })

#ifndef SUCCEEDED
#define SUCCEEDED(hr) (((HRESULT)(hr)) >= 0)
#endif
#ifndef FAILED
#define FAILED(hr) (((HRESULT)(hr)) < 0)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000D)
#endif

using namespace ttwmi;

namespace tt_p4_sat {

/* ==================================================================
 * Helpers: ASCII/UTF-16 string conversion
 * ================================================================== */
static std::string w2a(LPCWSTR ws)
{
    std::u16string w;
    if (!ws || !tt_peek_guest_wstr(ws, w)) return {};
    std::string out;
    if (!tt::try_str_reset_resize(out, w.size())) return {};
    for (size_t i = 0; i < w.size(); i++) out[i] = w[i] < 128 ? (char)w[i] : '?';
    return out;
}

static std::u16string a2w(LPCSTR s)
{
    std::string a;
    if (!s || !tt_peek_guest_astr(s, a)) return {};
    std::u16string out;
    if (!tt::try_str_reset_resize(out, a.size())) return {};
    for (size_t i = 0; i < a.size(); i++) out[i] = (char16_t)(unsigned char)a[i];
    return out;
}

static std::string lower_str(std::string s)
{
    for (char &c : s) c = (char)tolower((unsigned char)c);
    return s;
}

/* ==================================================================
 * 1. NDDEAPI (26 exports) - Win11 26100 parity (NetDDE removed since Vista)
 * ================================================================== */
static constexpr UINT NDDE_NOT_IMPLEMENTED = 14;

/* ==================================================================
 * 2. CTL3D32 (24 exports) - Real 3D Control Subclassing Registry
 * ================================================================== */
static pthread_mutex_t g_ctl3d_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<uintptr_t> g_ctl3d_instances;
static std::unordered_set<uintptr_t> g_ctl3d_autosub;
static std::unordered_set<uintptr_t> g_ctl3d_controls;
static std::unordered_map<uintptr_t, WORD> g_ctl3d_styles;
static bool g_ctl3d_auto_global = false;

static LRESULT ctl3d_def_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    typedef LRESULT (WINAPI *def_t)(HWND, UINT, WPARAM, LPARAM);
    auto fn = (def_t)P4_CACHED_BUILTIN("user32", "DefWindowProcW");
    return fn ? fn(hwnd, msg, wp, lp) : 0;
}

/* ==================================================================
 * 3. INETCOMM (15 exports + 16 COM CLSIDs) - Named Namespace COM Classes
 * ================================================================== */
TT_GUID(CLSID_IHTTPMailTransport_, 0x5a580c11, 0xe5eb, 0x11d1, 0xa8, 0x6e, 0x00, 0x00, 0xf8, 0x08, 0x4f, 0x96);
TT_GUID(CLSID_IIMAPTransport_,     0xfd853ceb, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(CLSID_IMimeAllocator_,     0xfd853cdd, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(CLSID_IMimeBody_,          0xfd853cdb, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(CLSID_IMimeMessage_,       0xfd853ce3, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(CLSID_IMimeSecurity_,      0xfd853cde, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(CLSID_INNTPTransport_,     0xfd853ce8, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(CLSID_IPOP3Transport_,     0xfd853ce7, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(CLSID_IPropFindRequest_,   0xbb847b8a, 0x054a, 0x11d2, 0xa8, 0x94, 0x00, 0x00, 0xf8, 0x08, 0x4f, 0x96);
TT_GUID(CLSID_IPropPatchRequest_,  0xea678830, 0x235d, 0x11d2, 0xa8, 0xb6, 0x00, 0x00, 0xf8, 0x08, 0x4f, 0x96);
TT_GUID(CLSID_IRASTransport_,      0xfd853ce9, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(CLSID_IRangeList_,         0xfd853cea, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(CLSID_ISMTPTransport_,     0xfd853ce6, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(CLSID_ISMTPTransport2_,    0x0df2c7ec, 0x3435, 0x11d0, 0x81, 0xd0, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(CLSID_IVirtualStream_,     0xfd853cdf, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(CLSID_MimeHtmlProtocol_,   0x05300401, 0xbcbc, 0x11d0, 0x85, 0xe3, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);

TT_GUID(IID_IStream_,              0x0000000C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ISequentialStream_,    0x0C733A30, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
TT_GUID(IID_IPersist_,             0x0000010C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistStreamInit_,   0x7FD52380, 0x4E07, 0x101B, 0xAE, 0x2D, 0x08, 0x00, 0x2B, 0x2E, 0xC7, 0x13);
TT_GUID(IID_IMalloc_,              0x00000002, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IMimePropertySet_,     0xfd853cd3, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(IID_IMimeMessage_,         0xfd853cd5, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(IID_IMimeMessageTree_,     0xfd853cd4, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(IID_IMimeBody_,            0xc558834c, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(IID_IMimeAllocator_,       0xc5588351, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(IID_IMimeSecurity_,        0xc5588353, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(IID_IMimeInternational_,   0xc5588349, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(IID_IMimePropertySchema_,  0xfd853cec, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(IID_IMimeEnumProperties_,  0xfd853cee, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(IID_IMimeAddressTable_,    0xc558834a, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(IID_IMimeEnumAddressTypes_,0xc5588354, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(IID_IMimeMessageParts_,    0xc558834f, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(IID_IMimeEnumMessageParts_,0xc5588350, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
TT_GUID(IID_ISMTPTransport_,       0x83303520, 0x4182, 0x11d1, 0xaa, 0x67, 0x00, 0x60, 0xb0, 0xec, 0x02, 0x7b);
TT_GUID(IID_IPOP3Transport_,       0x20eec340, 0x430f, 0x11d1, 0xaa, 0x68, 0x00, 0x60, 0xb0, 0xec, 0x02, 0x7b);
TT_GUID(IID_IIMAPTransport_,       0x74fe62f4, 0x814f, 0x11d1, 0x8a, 0x7e, 0x00, 0xc0, 0x4f, 0xb9, 0x51, 0xf3);
TT_GUID(IID_INNTPTransport_,       0x4a16043f, 0x676d, 0x11d2, 0x99, 0x4e, 0x00, 0xc0, 0x4f, 0xa3, 0x09, 0xd4);
TT_GUID(IID_IInternetProtocolRoot_,0x79eac9e3, 0xbaf9, 0x11ce, 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b);
TT_GUID(IID_IInternetProtocol_,    0x79eac9e4, 0xbaf9, 0x11ce, 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b);
TT_GUID(IID_IInternetProtocolInfo_,0x79eac9ec, 0xbaf9, 0x11ce, 0x8c, 0x82, 0x00, 0xaa, 0x00, 0x4b, 0xa9, 0x0b);
TT_GUID(IID_IClassFactory_,        0x00000001, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

struct SatFileTime { DWORD dwLowDateTime; DWORD dwHighDateTime; };
struct STATSTG_SAT {
    LPWSTR pwcsName;
    DWORD type;
    ULONGLONG cbSize;
    SatFileTime mtime;
    SatFileTime ctime;
    SatFileTime atime;
    DWORD grfMode;
    DWORD grfLocksSupported;
    GUID clsid;
    DWORD grfStateBits;
    DWORD reserved;
};

struct IStream_sat : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) = 0;
    virtual HRESULT WINAPI Seek(LONGLONG dlibMove, DWORD dwOrigin, ULONGLONG *plibNewPos) = 0;
    virtual HRESULT WINAPI SetSize(ULONGLONG libNewSize) = 0;
    virtual HRESULT WINAPI CopyTo(IStream_sat *pstm, ULONGLONG cb, ULONGLONG *pcbRead, ULONGLONG *pcbWritten) = 0;
    virtual HRESULT WINAPI Commit(DWORD grfCommitFlags) = 0;
    virtual HRESULT WINAPI Revert() = 0;
    virtual HRESULT WINAPI LockRegion(ULONGLONG libOffset, ULONGLONG cb, DWORD dwLockType) = 0;
    virtual HRESULT WINAPI UnlockRegion(ULONGLONG libOffset, ULONGLONG cb, DWORD dwLockType) = 0;
    virtual HRESULT WINAPI Stat(STATSTG_SAT *pstatstg, DWORD grfStatFlag) = 0;
    virtual HRESULT WINAPI Clone(IStream_sat **ppstm) = 0;
};

static inline const GUID *sat_probe_qi(const GUID &riid, void **ppv, HRESULT *err)
{
    if (!ppv || !tt::com_clear(ppv)) { *err = E_POINTER; return nullptr; }
    const GUID *piid = tt_refiid_ptr(riid);
    if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *err = E_POINTER; return nullptr; }
    return piid;
}

[[gnu::noinline, gnu::noipa, gnu::used, gnu::section(".text")]] static bool sat_peek_len_a(const char *s, size_t *len)
{
    return tt_peek_len(s, len);
}

static inline bool sat_stream_vtable_ok(const void *pStm, size_t slot)
{
    void *vptr = nullptr, *fn = nullptr;
    if (!pStm || !tt_probe_peek_copy(&vptr, pStm, sizeof(vptr)) || !vptr) return false;
    size_t need = (slot < 4 ? 5 : slot + 1) * sizeof(void *);
    if (!tt_mem_readable(vptr, need)) return false;
    return tt_probe_peek_copy(&fn, (const char *)vptr + slot * sizeof(void *), sizeof(fn)) && fn && tt_code_callable(fn);
}

static inline bool sat_unk_vtable_ok(const void *pUnk)
{
    void *vptr = nullptr;
    if (!pUnk || !tt_probe_peek_copy(&vptr, pUnk, sizeof(vptr)) || !vptr) return false;
    if (!tt_mem_readable(vptr, 3 * sizeof(void *))) return false;
    for (size_t slot = 0; slot < 3; ++slot) {
        void *fn = nullptr;
        if (!tt_probe_peek_copy(&fn, (const char *)vptr + slot * sizeof(void *), sizeof(fn)) || !fn || !tt_code_callable(fn))
            return false;
    }
    return true;
}

struct SatFallibleBuf {
    uint8_t *p_ = nullptr;
    size_t n_ = 0, cap_ = 0;
    SatFallibleBuf() = default;
    SatFallibleBuf(SatFallibleBuf &&o) noexcept : p_(o.p_), n_(o.n_), cap_(o.cap_) { o.p_ = nullptr; o.n_ = o.cap_ = 0; }
    SatFallibleBuf &operator=(SatFallibleBuf &&o) noexcept {
        if (this != &o) { free(p_); p_ = o.p_; n_ = o.n_; cap_ = o.cap_; o.p_ = nullptr; o.n_ = o.cap_ = 0; }
        return *this;
    }
    SatFallibleBuf(const SatFallibleBuf &) = delete;
    SatFallibleBuf &operator=(const SatFallibleBuf &) = delete;
    ~SatFallibleBuf() { free(p_); }
    uint8_t *data() { return p_; }
    const uint8_t *data() const { return p_; }
    size_t size() const { return n_; }
    bool empty() const { return n_ == 0; }
    bool resize(size_t sz) {
        if (sz > cap_) {
            if (!tt::can_alloc_hw(sz)) return false;
            size_t nc = sz;
            if (cap_) {
                size_t grown = (cap_ <= SIZE_MAX - cap_ / 2) ? (cap_ + cap_ / 2) : SIZE_MAX;
                if (nc < grown && tt::can_alloc_hw(grown)) nc = grown;
            }
            uint8_t *q = (uint8_t *)realloc(p_, nc);
            if (!q && nc > sz) q = (uint8_t *)realloc(p_, nc = sz);
            if (!q) return false;
            p_ = q; cap_ = nc;
        }
        if (sz > n_) memset(p_ + n_, 0, sz - n_);
        n_ = sz;
        return true;
    }
    bool copy_bytes(const void *src, size_t len) {
        if (!resize(len)) return false;
        if (len && src) memcpy(p_, src, len);
        return true;
    }
    bool copy_from(const SatFallibleBuf &o) {
        return copy_bytes(o.p_, o.n_);
    }
};

struct VirtualStreamImpl final : IStream_sat {
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    SatFallibleBuf buf_;
    size_t pos_ = 0;
    bool body_ = false;   /* the data of a body: whether that has a Clone on Windows is not recorded, so it keeps the one it had */

    ~VirtualStreamImpl() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        HRESULT err = E_POINTER;
        const GUID *piid = sat_probe_qi(riid, ppv, &err);
        if (!piid) return err;
        if (*piid == IID_IUnknown || *piid == IID_ISequentialStream_ || *piid == IID_IStream_)
            return tt::com_publish(ppv, static_cast<IStream_sat *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override {
        ULONG r = ref_.fetch_sub(1) - 1;
        if (r == 0) tt_com_delete_ms(this);
        return r;
    }
    HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) override {
        if (pcbRead && !tt_mem_writable(pcbRead, sizeof(ULONG))) return E_POINTER;
        if (cb && (!pv || !tt_mem_writable(pv, cb))) return E_POINTER;
        if (pcbRead && !p4_poke_u32(pcbRead, 0u)) return E_POINTER;
        size_t done = 0;
        uint8_t tmp[4096];
        while (done < cb) {
            size_t n = 0;
            {
                tt::SysvScopedLock lk2(mu_);
                size_t avail = pos_ < buf_.size() ? buf_.size() - pos_ : 0;
                n = std::min<size_t>(std::min<size_t>((size_t)cb - done, sizeof(tmp)), avail);
                if (n) {
                    memcpy(tmp, buf_.data() + pos_, n);
                    pos_ += n;
                }
            }
            if (!n) break;
            if (!tt_probe_poke_copy((uint8_t *)pv + done, tmp, n)) {
                tt::SysvScopedLock lk2(mu_);
                if (pos_ >= n) pos_ -= n;
                return E_POINTER;
            }
            done += n;
        }
        if (pcbRead && !p4_poke_u32(pcbRead, (ULONG)done)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) override {
        if (pcbWritten && !tt_mem_writable(pcbWritten, sizeof(ULONG))) return E_POINTER;
        if (cb && (!pv || !tt_mem_readable(pv, cb))) return E_POINTER;
        if (pcbWritten && !p4_poke_u32(pcbWritten, 0u)) return E_POINTER;
        uint8_t sbo[4096];
        tt::TryBuf staged;
        const uint8_t *src = nullptr;
        if (cb) {
            if (cb <= sizeof(sbo)) {
                if (!tt_probe_peek_copy(sbo, pv, cb)) return E_POINTER;
                src = sbo;
            } else {
                if (!staged.resize(cb)) return E_OUTOFMEMORY;
                if (!tt_probe_peek_copy(staged.bytes(), pv, cb)) return E_POINTER;
                src = staged.bytes();
            }
        }
        {
            tt::SysvScopedLock lk2(mu_);
            size_t end_pos = 0;
            if (__builtin_add_overflow(pos_, (size_t)cb, &end_pos)) return E_OUTOFMEMORY;
            size_t old_sz = buf_.size();
            if (end_pos > old_sz && !buf_.resize(end_pos)) return E_OUTOFMEMORY;
            if (cb) memcpy(buf_.data() + pos_, src, cb);
            pos_ = end_pos;
        }
        if (pcbWritten && !p4_poke_u32(pcbWritten, cb)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI Seek(LONGLONG dlibMove, DWORD dwOrigin, ULONGLONG *plibNewPos) override {
        if (plibNewPos && !tt_mem_writable(plibNewPos, sizeof(ULONGLONG))) return E_POINTER;
        tt::ScopedLock lk2(mu_);
        int64_t base = (dwOrigin == 0) ? 0 : (dwOrigin == 1) ? (int64_t)pos_ : (dwOrigin == 2) ? (int64_t)buf_.size() : -1;
        int64_t target = 0;
        if (base < 0 || __builtin_add_overflow(base, (int64_t)dlibMove, &target) ||
            target < 0 || (uint64_t)target > SIZE_MAX) {
            lk2.unlock();
            return (HRESULT)0x80030019; /* STG_E_SEEKERROR */
        }
        pos_ = (size_t)target;
        ULONGLONG out_pos = pos_;
        lk2.unlock();
        if (plibNewPos && !p4_poke_u64(plibNewPos, out_pos)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetSize(ULONGLONG sz) override {
        if (sz > SIZE_MAX) return E_OUTOFMEMORY;
        tt::SysvScopedLock lk2(mu_);
        bool ok = buf_.resize((size_t)sz);
        lk2.unlock();
        return ok ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI CopyTo(IStream_sat *pstm, ULONGLONG cb, ULONGLONG *pcbR, ULONGLONG *pcbW) override {
        if (pcbR && !tt_mem_writable(pcbR, sizeof(ULONGLONG))) return E_POINTER;
        if (pcbW && !tt_mem_writable(pcbW, sizeof(ULONGLONG))) return E_POINTER;
        if (!sat_stream_vtable_ok(pstm, 4)) return E_POINTER;
        if (pstm == this) {   /* moves behind both the bytes read and those written, but changes none (Win11 26100) */
            tt::SysvScopedLock lk2(mu_);
            cb = std::min<ULONGLONG>(cb, pos_ < buf_.size() ? buf_.size() - pos_ : 0);
            size_t step = 0, next_pos = 0;
            if (__builtin_add_overflow((size_t)cb, (size_t)cb, &step) ||
                __builtin_add_overflow(pos_, step, &next_pos)) {
                lk2.unlock();
                return (HRESULT)0x80030019; /* STG_E_SEEKERROR */
            }
            pos_ = next_pos;
            lk2.unlock();
            bool out_ok = true;
            if (pcbR && !p4_poke_u64(pcbR, cb)) out_ok = false;
            if (pcbW && !p4_poke_u64(pcbW, cb)) out_ok = false;
            return out_ok ? S_OK : E_POINTER;
        }
        uint8_t tmp[2048];
        ULONGLONG tr = 0, tw = 0;
        HRESULT hr = S_OK;
        tt::CallRefs refs; AddRef(); refs.hold(this);   /* the target can drop the last reference */
        while (tr < cb) {
            ULONG ch = (ULONG)std::min<ULONGLONG>(sizeof(tmp), cb - tr);
            ULONG r = 0;
            hr = Read(tmp, ch, &r);
            if (FAILED(hr) || !r) break;
            tr += r;
            size_t w = 0;
            hr = tt_istream_write_exact(pstm, tmp, r, &w, S_OK, false, false, 4, false);
            tw += w;
            if (FAILED(hr) || w < r) break;
        }
        bool out_ok = true;
        if (pcbR && !p4_poke_u64(pcbR, tr)) out_ok = false;
        if (pcbW && !p4_poke_u64(pcbW, tw)) out_ok = false;
        if (FAILED(hr)) return hr;
        return out_ok ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Commit(DWORD) override { return S_OK; }
    HRESULT WINAPI Revert() override { return S_OK; }
    HRESULT WINAPI LockRegion(ULONGLONG, ULONGLONG, DWORD) override { return (HRESULT)0x80030001; }
    HRESULT WINAPI UnlockRegion(ULONGLONG, ULONGLONG, DWORD) override { return (HRESULT)0x80030001; }
    HRESULT WINAPI Stat(STATSTG_SAT *st, DWORD) override {
        if (!st || !tt_mem_writable(st, sizeof(*st))) return E_POINTER;
        STATSTG_SAT out{};
        out.type = 2;
        tt::SysvScopedLock lk2(mu_);
        out.cbSize = buf_.size();
        lk2.unlock();
        return tt_poke_copy(st, &out, sizeof(out)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Clone(IStream_sat **ppstm) override {
        if (!ppstm || !tt::com_clear(ppstm)) return E_POINTER;
        if (!body_) return E_NOTIMPL;   /* Win11 26100, sweep218 stream2.MimeOleCreateVirtualStream.clone.* */
        VirtualStreamImpl *c = new (std::nothrow) VirtualStreamImpl();
        if (!c) return E_OUTOFMEMORY;
        tt::SysvScopedLock lk2(mu_);
        bool ok = c->buf_.copy_from(buf_);
        c->pos_ = pos_;
        c->body_ = true;
        lk2.unlock();
        if (!ok) { delete c; return E_OUTOFMEMORY; }
        return tt::com_publish_owned(ppstm, static_cast<IStream_sat *>(c), c);
    }
};

constexpr HRESULT MIME_E_NOT_FOUND_         = (HRESULT)0x800CCE05;
constexpr HRESULT MIME_E_NO_DATA_           = (HRESULT)0x800CCE05;
constexpr HRESULT MIME_E_INVALID_OPTION_ID_ = (HRESULT)0x800CCE20;

struct MIMEPROPINFO_ {
    DWORD dwMask;
    HANDLE hCharset;
    DWORD ietEncoding;
    DWORD dwRowNumber;
    DWORD dwFlags;
    DWORD dwPropId;
    DWORD cValues;
    WORD vtDefault;
    WORD vtCurrent;
};

struct MimePidEntry {
    DWORD pid;
    const char *name;
};
static const MimePidEntry kMimePids[] = {
    { 2,  "Newsgroups" },
    { 3,  "Newsgroups" },
    { 4,  "References" },
    { 5,  "Subject" },
    { 6,  "From" },
    { 7,  "Message-ID" },
    { 8,  "Return-Path" },
    { 9,  "Return-Receipt-To" },
    { 10, "Return-Receipt-To" },
    { 11, "Apparently-To" },
    { 12, "Date" },
    { 13, "Received" },
    { 14, "Reply-To" },
    { 15, "X-Mailer" },
    { 16, "Bcc" },
    { 17, "MIME-Version" },
    { 18, "Content-Type" },
    { 19, "Content-Transfer-Encoding" },
    { 20, "Content-ID" },
    { 21, "Content-Description" },
    { 22, "Content-Disposition" },
    { 23, "Content-Base" },
    { 24, "Content-Location" },
    { 25, "To" },
    { 26, "Path" },
    { 27, "Followup-To" },
    { 28, "Expires" },
    { 29, "Cc" },
    { 30, "Control" },
    { 31, "Distribution" },
    { 32, "Keywords" },
    { 33, "Summary" },
    { 34, "Approved" },
    { 35, "Lines" },
    { 36, "Xref" },
    { 37, "Organization" },
    { 38, "X-Newsreader" },
    { 39, "X-Priority" },
    { 40, "X-MSMail-Priority" },
    { 41, "par:content-disposition:filename" },
    { 42, "par:content-type:boundary" },
    { 43, "par:content-type:charset" },
    { 44, "par:content-type:name" },
    { 45, "att:filename" },
    { 46, "att:generated-filename" },
    { 47, "att:pri-content-type" },
    { 48, "att:sub-content-type" },
    { 49, "att:normalized-subject" },
    { 50, "att:illegal-lines" },
    { 51, "att:rendered" },
    { 52, "att:sent-time" },
    { 53, "att:received-time" },
    { 54, "att:priority" },
    { 55, "Comments" },
    { 56, "Encoding" },
    { 57, "Encrypted" },
    { 58, "Offsets" },
    { 59, "X-Unsent" },
    { 60, "Article-ID" },
    { 61, "Sender" },
    { 73, "Disposition-Notification-To" },
    { 77, "In-Reply-To" },
};

static const char *mime_pid_to_name(DWORD pid)
{
    for (const auto &e : kMimePids) if (e.pid == pid) return e.name;
    return nullptr;
}

static DWORD mime_name_to_pid(const char *name)
{
    if (!name) return 0;
    for (const auto &e : kMimePids) if (!strcasecmp(e.name, name)) return e.pid;
    return 0x100;
}

static bool mime_resolve_prop_name(LPCSTR pszName, std::string &nameOut, DWORD *pidOut, HRESULT *errOut)
{
    if (!pszName) { if (errOut) *errOut = E_INVALIDARG; return false; }
    uintptr_t id = (uintptr_t)pszName;
    if (id < 0x10000) {
        const char *n = mime_pid_to_name((DWORD)id);
        if (!n) { if (errOut) *errOut = MIME_E_NOT_FOUND_; return false; }
        nameOut = n;
        if (pidOut) *pidOut = (DWORD)id;
        return true;
    }
    bool oom = false;
    if (!tt_peek_guest_astr(pszName, nameOut, false, &oom) || nameOut.empty()) {
        if (errOut) *errOut = oom ? E_OUTOFMEMORY : E_INVALIDARG;
        return false;
    }
    if (pidOut) *pidOut = mime_name_to_pid(nameOut.c_str());
    return true;
}

static bool mime_valid_option_id(DWORD oid)
{
    DWORD id = oid >> 16;
    return id >= 0x0001u && id <= 0x0060u;
}

struct INETCSETINFO_ {
    char szName[128];
    HANDLE hCharset;
    UINT cpiWindows;
    UINT cpiInternet;
    DWORD dwReserved1;
};

struct BODYOFFSETS_ {
    DWORD cbBoundaryStart;
    DWORD cbHeaderStart;
    DWORD cbBodyStart;
    DWORD cbBodyEnd;
};

struct MIMEPARAMINFO_ {
    LPSTR pszName;
    LPSTR pszData;
};

struct CharsetEntry {
    uint32_t handle;
    UINT cpiWin;
    UINT cpiInet;
    const char *name;
};
static const CharsetEntry kCharsets[] = {
    { 0x1001, 1252,  1252,  "windows-1252" },
    { 0x1002, 65001, 65001, "utf-8" },
    { 0x1003, 1252,  28591, "iso-8859-1" },
    { 0x1004, 1252,  20127, "us-ascii" },
    { 0x1005, 1251,  1251,  "windows-1251" },
    { 0x1006, 1200,  1200,  "utf-16" },
    { 0x1007, 932,   50220, "iso-2022-jp" },
    { 0x1008, 936,   936,   "gb2312" },
    { 0x1009, 1251,  20866, "koi8-r" },
    { 0x100A, 1250,  28592, "iso-8859-2" },
    { 0x100B, 1250,  1250,  "windows-1250" },
    { 0x100C, 932,   932,   "shift_jis" },
    { 0x100D, 949,   51949, "euc-kr" },
    { 0x100E, 950,   950,   "big5" },
};
static std::atomic<uint32_t> g_default_charset_handle{ 0x1001 };

static const CharsetEntry *find_charset_by_handle(HANDLE h)
{
    uintptr_t id = (uintptr_t)h;
    for (const auto &c : kCharsets) if ((uintptr_t)c.handle == id) return &c;
    return nullptr;
}
static const CharsetEntry *find_charset_by_name(const char *name)
{
    if (!name) return nullptr;
    if (!strcasecmp(name, "ascii")) name = "us-ascii";
    else if (!strcasecmp(name, "iso8859-1")) name = "iso-8859-1";
    for (const auto &c : kCharsets) if (!strcasecmp(c.name, name)) return &c;
    return nullptr;
}
static const CharsetEntry *find_charset_by_cp(UINT cp)
{
    for (const auto &c : kCharsets) if (c.cpiInet == cp) return &c;
    for (const auto &c : kCharsets) if (c.cpiWin == cp) return &c;
    return nullptr;
}

struct IMalloc_sat : tt::IUnknown {
    virtual LPVOID WINAPI Alloc(SIZE_T cb) = 0;
    virtual LPVOID WINAPI Realloc(LPVOID pv, SIZE_T cb) = 0;
    virtual void WINAPI Free(LPVOID pv) = 0;
    virtual SIZE_T WINAPI GetSize(LPVOID pv) = 0;
    virtual int WINAPI DidAlloc(LPVOID pv) = 0;
    virtual void WINAPI HeapMinimize() = 0;
};

/* Complete-vtable COM interfaces for inetcomm services */
struct IMimeAllocator_sat : IMalloc_sat {
    /* IMimeAllocator */
    virtual HRESULT WINAPI FreeParamInfoArray(ULONG cParams, MIMEPARAMINFO_ *prgParam, BYTE fFreeArray) = 0;
    virtual HRESULT WINAPI FreeAddressList(void *pList) = 0;
    virtual HRESULT WINAPI FreeAddressProps(void *pAddress) = 0;
    virtual HRESULT WINAPI ReleaseObjects(ULONG cObjects, tt::IUnknown **prgpUnknown, BYTE fFreeArray) = 0;
    virtual HRESULT WINAPI FreeEnumHeaderRowArray(ULONG cRows, void *prgRow, BYTE fFreeArray) = 0;
    virtual HRESULT WINAPI FreeEnumPropertyArray(ULONG cProps, void *prgProp, BYTE fFreeArray) = 0;
    virtual HRESULT WINAPI FreeThumbprint(void *pthumbprint) = 0;
    virtual HRESULT WINAPI PropVariantClear(void *pProp) = 0;
};

struct MimeAllocatorImpl final : IMimeAllocator_sat {
    std::atomic<ULONG> ref_{1};
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        HRESULT err = E_POINTER;
        const GUID *piid = sat_probe_qi(riid, ppv, &err);
        if (!piid) return err;
        if (*piid == IID_IUnknown || *piid == IID_IMalloc_ || *piid == IID_IMimeAllocator_)
            return tt::com_publish(ppv, static_cast<IMimeAllocator_sat *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = ref_.fetch_sub(1) - 1; if (!r) tt_com_delete_ms(this); return r; }
    LPVOID WINAPI Alloc(SIZE_T cb) override {
        size_t sz = cb ? cb : 1;
        void *p = tt_CoTaskMemAlloc(sz);
        if (p) memset(p, 0, sz);
        return p;
    }
    LPVOID WINAPI Realloc(LPVOID pv, SIZE_T cb) override {
        if (cb == 0) {
            if (pv) tt_CoTaskMemFree(pv);
            return nullptr;
        }
        if (!pv) {
            void *p = tt_CoTaskMemAlloc(cb);
            if (p) memset(p, 0, cb);
            return p;
        }
        return tt_CoTaskMemRealloc(pv, cb);
    }
    void WINAPI Free(LPVOID pv) override { if (pv) tt_CoTaskMemFree(pv); }
    SIZE_T WINAPI GetSize(LPVOID pv) override { return tt_CoTaskMemGetSize(pv); }
    int WINAPI DidAlloc(LPVOID pv) override { return tt_CoTaskMemDidAlloc(pv); }
    void WINAPI HeapMinimize() override { tt_CoTaskMemHeapMinimize(); }
    HRESULT WINAPI FreeParamInfoArray(ULONG cParams, MIMEPARAMINFO_ *prgParam, BYTE fFreeArray) override {
        if (prgParam) {
            if (cParams > 0 && !tt_probe_read_array(prgParam, cParams, sizeof(MIMEPARAMINFO_)))
                return E_POINTER;
            for (ULONG i = 0; i < cParams; i++) {
                MIMEPARAMINFO_ item{};
                if (!tt_peek_copy(&item, prgParam + i, sizeof(item))) return E_POINTER;
                if (item.pszName) tt_CoTaskMemFree(item.pszName);
                if (item.pszData) tt_CoTaskMemFree(item.pszData);
            }
            if (fFreeArray) tt_CoTaskMemFree(prgParam);
        }
        return S_OK;
    }
    HRESULT WINAPI FreeAddressList(void *) override { return S_OK; }
    HRESULT WINAPI FreeAddressProps(void *) override { return S_OK; }
    HRESULT WINAPI ReleaseObjects(ULONG cObjects, tt::IUnknown **prgpUnknown, BYTE fFreeArray) override {
        if (prgpUnknown) {
            if (cObjects > 0 && !tt_probe_read_array(prgpUnknown, cObjects, sizeof(tt::IUnknown *)))
                return E_POINTER;
            if (cObjects > 0) {
                size_t bytes = 0;
                if (!tt::checked_mul((size_t)cObjects, sizeof(tt::IUnknown *), &bytes)) return E_OUTOFMEMORY;
                auto **snap = static_cast<tt::IUnknown **>(malloc(bytes));
                if (!snap) return E_OUTOFMEMORY;
                if (!tt_peek_copy(snap, prgpUnknown, bytes)) { free(snap); return E_POINTER; }
                {
                    tt::UnwindUndo snap_undo(snap, free);
                    for (ULONG i = 0; i < cObjects; i++) tt::com_release_safe(snap[i]);
                }
                free(snap);
            }
            if (fFreeArray) tt_CoTaskMemFree(prgpUnknown);
        }
        return S_OK;
    }
    HRESULT WINAPI FreeEnumHeaderRowArray(ULONG, void *p, BYTE f) override { if (p && f) tt_CoTaskMemFree(p); return S_OK; }
    HRESULT WINAPI FreeEnumPropertyArray(ULONG, void *p, BYTE f) override { if (p && f) tt_CoTaskMemFree(p); return S_OK; }
    HRESULT WINAPI FreeThumbprint(void *) override { return S_OK; }
    HRESULT WINAPI PropVariantClear(void *p) override {
        if (!p) return S_OK;
        if (!tt_mem_writable(p, sizeof(PROPVARIANT))) return E_POINTER;
        return tt_PropVariantClear((PROPVARIANT *)p);
    }
};

struct MIME_BLOB_ {
    ULONG cbSize;
    BYTE *pBlobData;
};

struct MIME_PROPVARIANT_ {
    WORD vt;
    WORD wReserved1;
    WORD wReserved2;
    WORD wReserved3;
    union {
        int16_t boolVal;
        char *pszVal;
        WCHAR *pwszVal;
        ULONG ulVal;
        uint64_t pad;
        struct { ULONG cElems; void *pElems; } ca; /* sizes the union like PROPVARIANT's CA* / BLOB members */
    };
};
static_assert(sizeof(MIME_PROPVARIANT_) == 8 + 2 * sizeof(void *), "PROPVARIANT is 16 (i386) / 24 (x64) bytes");

struct MIME_FINDBODY_ {
    LPSTR pszPriType;
    LPSTR pszSubType;
    DWORD dwReserved;
};

static bool mime_convert_bytes(UINT cpiSrc, UINT cpiDst, const BYTE *src, size_t srcLen, std::vector<BYTE> &dst)
{
    dst.clear();
    if (srcLen == 0) return true;
    auto try_resize_vec = [](auto &v, size_t n) -> bool {
        using Elem = typename std::decay_t<decltype(v)>::value_type;
        if (n <= v.capacity()) { v.resize(n); return true; }
        size_t bytes = 0;
        if (n > v.max_size() || !tt::checked_mul(n, sizeof(Elem), &bytes) || !tt::try_alloc_probe(bytes))
            return false;
        v.resize(n);
        return true;
    };
    using fn_mbtwc = int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int);
    using fn_wctmb = int (WINAPI *)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
    auto mbtwc = (fn_mbtwc)P4_CACHED_BUILTIN("kernel32", "MultiByteToWideChar");
    auto wctmb = (fn_wctmb)P4_CACHED_BUILTIN("kernel32", "WideCharToMultiByte");
    std::vector<WCHAR> wide;
    if (cpiSrc == 1200 /* CP_UNICODE */) {
        size_t wlen = srcLen / 2;
        if (!try_resize_vec(wide, wlen)) return false;
        if (wlen) memcpy(wide.data(), src, wlen * 2);
    } else if (mbtwc && srcLen <= (size_t)INT_MAX) {
        int wn = mbtwc(cpiSrc, 0, (const char *)src, (int)srcLen, nullptr, 0);
        if (wn < 0) return false;
        if (wn > 0) {
            if (!try_resize_vec(wide, (size_t)wn)) return false;
            if (mbtwc(cpiSrc, 0, (const char *)src, (int)srcLen, wide.data(), wn) <= 0) return false;
        }
    } else {
        if (!try_resize_vec(wide, srcLen)) return false;
        for (size_t i = 0; i < srcLen; i++) wide[i] = src[i];
    }
    if (cpiDst == 1200 /* CP_UNICODE */) {
        size_t out_bytes = 0;
        if (!tt::checked_mul(wide.size(), (size_t)2u, &out_bytes) || !try_resize_vec(dst, out_bytes))
            return false;
        if (out_bytes) memcpy(dst.data(), wide.data(), out_bytes);
        return true;
    }
    if (wide.empty()) return true;
    if (wctmb && wide.size() <= (size_t)INT_MAX) {
        int an = wctmb(cpiDst, 0, wide.data(), (int)wide.size(), nullptr, 0, nullptr, nullptr);
        if (an < 0) return false;
        if (an > 0) {
            if (!try_resize_vec(dst, (size_t)an)) return false;
            if (wctmb(cpiDst, 0, wide.data(), (int)wide.size(), (char *)dst.data(), an, nullptr, nullptr) <= 0) return false;
        }
        return true;
    }
    if (!try_resize_vec(dst, wide.size())) return false;
    for (size_t i = 0; i < wide.size(); i++) dst[i] = wide[i] < 0x100 ? (BYTE)wide[i] : '?';
    return true;
}

static char *mime_dup_str(const std::string &s)
{
    char *p = (char *)tt_CoTaskMemAlloc(s.size() + 1);
    if (!p) return nullptr;
    if (!s.empty()) memcpy(p, s.data(), s.size());
    p[s.size()] = 0;
    return p;
}

struct MimeOptionVal {
    MIME_PROPVARIANT_ pv{};
    std::string str;
    std::u16string wstr;
    bool has_str = false;
};

static HRESULT mime_set_option(pthread_mutex_t &mu, std::unordered_map<DWORD, MimeOptionVal> &opts,
                               DWORD oid, const void *pValue)
{
    if (!mime_valid_option_id(oid)) return MIME_E_INVALID_OPTION_ID_;
    MIME_PROPVARIANT_ pv{};
    if (!pValue || !tt_peek_copy(&pv, pValue, sizeof(pv))) return E_INVALIDARG;
    if (pv.vt != (WORD)(oid & 0xFFFFu)) return S_OK;
    MimeOptionVal val;
    val.pv = pv;
    if (pv.vt == 30 /* VT_LPSTR */) {
        val.pv.pszVal = nullptr;
        if (pv.pszVal) {
            tt_probe_str_status st = tt_peek_cstr_u8(pv.pszVal, val.str, SIZE_MAX, false);
            if (st != TT_PROBE_STR_OK) return st == TT_PROBE_STR_OOM ? E_OUTOFMEMORY : E_INVALIDARG;
            val.has_str = true;
        }
    } else if (pv.vt == 31 /* VT_LPWSTR */) {
        val.pv.pwszVal = nullptr;
        if (pv.pwszVal) {
            tt_probe_str_status st = tt_peek_cstr_u16(pv.pwszVal, val.wstr, SIZE_MAX, false);
            if (st != TT_PROBE_STR_OK) return st == TT_PROBE_STR_OOM ? E_OUTOFMEMORY : E_INVALIDARG;
            val.has_str = true;
        }
    }
    tt::SysvScopedLock lk2(mu);
    auto it = opts.find(oid);
    if (it != opts.end()) {
        it->second = std::move(val);
    } else {
        if (!tt::try_hash_insert_probe(opts)) return E_OUTOFMEMORY;
        opts.emplace(oid, std::move(val));
    }
    lk2.unlock();
    return S_OK;
}

static HRESULT mime_get_option(pthread_mutex_t &mu, std::unordered_map<DWORD, MimeOptionVal> &opts,
                               DWORD oid, void *pValue)
{
    if (!mime_valid_option_id(oid)) return MIME_E_INVALID_OPTION_ID_;
    if (!pValue || !tt_mem_writable(pValue, sizeof(MIME_PROPVARIANT_))) return E_INVALIDARG;
    MimeOptionVal val;
    val.pv.vt = (WORD)(oid & 0xFFFFu);
    tt::SysvScopedLock lk2(mu);
    auto it = opts.find(oid);
    if (it != opts.end()) val = it->second;
    lk2.unlock();
    if (val.pv.vt == 30 && val.has_str) {
        char *p = mime_dup_str(val.str);
        if (!p) return E_OUTOFMEMORY;
        val.pv.pszVal = p;
    } else if (val.pv.vt == 31 && val.has_str) {
        WCHAR *p = (WCHAR *)tt_CoTaskMemAlloc((val.wstr.size() + 1) * sizeof(WCHAR));
        if (!p) return E_OUTOFMEMORY;
        if (!val.wstr.empty()) memcpy(p, val.wstr.data(), val.wstr.size() * sizeof(WCHAR));
        p[val.wstr.size()] = 0;
        val.pv.pwszVal = p;
    }
    if (!tt_poke_copy(pValue, &val.pv, sizeof(val.pv))) {
        if (val.pv.vt == 30 && val.has_str && val.pv.pszVal) tt_CoTaskMemFree(val.pv.pszVal);
        else if (val.pv.vt == 31 && val.has_str && val.pv.pwszVal) tt_CoTaskMemFree(val.pv.pwszVal);
        return E_INVALIDARG;
    }
    return S_OK;
}

static bool mime_decode_base64(const uint8_t *src, size_t len, std::vector<uint8_t> &out)
{
    out.clear();
    if (!src || !len) return true;
    const void *eq = memchr(src, '=', len);
    size_t eff = eq ? (size_t)((const uint8_t *)eq - src) : len;
    return tt_base64_decode((const char *)src, eff, out, TT_B64_IGNORE_BAD);
}

static bool mime_encode_base64(const uint8_t *src, size_t len, std::string &out)
{
    out.clear();
    if (!src || !len) return true;
    out = tt_base64_encode(src, len);
    return !out.empty();
}

static bool mime_decode_qp(const uint8_t *src, size_t len, std::vector<uint8_t> &out)
{
    out.clear();
    if (!src || !len) return true;
    if (!tt::try_vec_grow(out, len)) return false;
    auto hex = [](uint8_t c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    for (size_t i = 0; i < len; i++) {
        if (src[i] == '=' && i + 2 < len) {
            if (src[i + 1] == '\r' && src[i + 2] == '\n') { i += 2; continue; }
            int h1 = hex(src[i + 1]), h2 = hex(src[i + 2]);
            if (h1 >= 0 && h2 >= 0) {
                out.push_back((uint8_t)((h1 << 4) | h2));
            } else {
                out.push_back('=');
            }
            i += 2;
            continue;
        }
        out.push_back(src[i]);
    }
    return true;
}

static char *sat_guest_strdup_a(tt::CallRefs &refs, const std::string &s)
{
    size_t n = s.size() + 1;
    auto *p = static_cast<char *>(tt_heap_alloc(n, false));
    if (!p) return nullptr;
    memcpy(p, s.c_str(), n);
    refs.hold(p, tt_heap_free);
    return p;
}

static WCHAR *sat_guest_strdup_w(tt::CallRefs &refs, const std::u16string &s)
{
    size_t n = (s.size() + 1) * sizeof(WCHAR);
    auto *p = static_cast<WCHAR *>(tt_heap_alloc(n, false));
    if (!p) return nullptr;
    memcpy(p, s.c_str(), n);
    refs.hold(p, tt_heap_free);
    return p;
}

struct MimeSubStreamImpl final : IStream_sat {
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    IStream_sat *base_ = nullptr;
    uint64_t pos_ = 0;
    uint64_t size_ = 0;
    MimeSubStreamImpl(IStream_sat *owned_base, uint64_t sz) : base_(owned_base), size_(sz) {}
    static MimeSubStreamImpl *create(IStream_sat *base, uint64_t sz) {
        tt::CallRefs refs;
        IStream_sat *owned = nullptr;
        if (base && tt_probe_com_slots(base, {3, 5}) && tt::com_addref_safe(base)) {
            owned = base;
            refs.hold(owned, [](void *p) { tt::com_release_safe(static_cast<IStream_sat *>(p)); });
        }
        auto *s = new (std::nothrow) MimeSubStreamImpl(owned, sz);
        if (!s) return nullptr;
        if (owned) refs.give(owned);
        return s;
    }
    ~MimeSubStreamImpl() { pthread_mutex_destroy(&mu_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p) {
        auto *self = static_cast<MimeSubStreamImpl *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->base_) {
            tt::UnwindUndo retry(self, destroy, false, true);
            IStream_sat *b = self->base_;
            self->base_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt::com_release_safe(b);
            retry.end();
        }
        delete self;
    }
    static WINAPI [[gnu::noinline, gnu::cold]] void destroy_ms(MimeSubStreamImpl *self) { destroy(self); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        HRESULT err = E_POINTER;
        const GUID *piid = sat_probe_qi(riid, ppv, &err);
        if (!piid) return err;
        if (*piid == IID_IUnknown || *piid == IID_ISequentialStream_ || *piid == IID_IStream_)
            return tt::com_publish(ppv, static_cast<IStream_sat *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = ref_.fetch_sub(1) - 1; if (!r) destroy_ms(this); return r; }
    HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) override {
        if (pcbRead && !tt_mem_writable(pcbRead, sizeof(ULONG))) return E_POINTER;
        if (cb > 0 && (!pv || !tt_mem_writable(pv, cb))) return (HRESULT)0x80030009;
        if (pcbRead && !p4_poke_u32(pcbRead, 0u)) return E_POINTER;
        tt::SysvScopedLock lk2(mu_);
        uint64_t cur = pos_;
        uint64_t rem = cur < size_ ? (size_ - cur) : 0;
        ULONG want = (ULONG)std::min<uint64_t>(cb, rem);
        lk2.unlock();
        if (want == 0 || !base_) return S_FALSE;
        tt::CallRefs refs; AddRef(); refs.hold(this);
        HRESULT hr = tt_istream_seek(base_, (int64_t)cur, 0 /* STREAM_SEEK_SET */, nullptr);
        if (FAILED(hr)) return hr;
        size_t got_sz = 0;
        hr = tt_istream_read_exact(base_, pv, want, &got_sz, S_FALSE, /*dst_is_guest=*/true);
        ULONG got = (ULONG)got_sz;
        if (SUCCEEDED(hr)) {
            { tt::SysvScopedLock lk3(mu_); pos_ = cur + got; }
            if (pcbRead && !p4_poke_u32(pcbRead, got)) return E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI Write(const void *, ULONG, ULONG *pcb) override {
        if (pcb) (void)p4_poke_u32(pcb, 0u);
        return (HRESULT)0x80030005;
    }
    HRESULT WINAPI Seek(LONGLONG dlibMove, DWORD dwOrigin, ULONGLONG *plibNew) override {
        if (plibNew && !tt_mem_writable(plibNew, sizeof(ULONGLONG))) return E_POINTER;
        tt::ScopedLock lk2(mu_);
        int64_t base_off = dwOrigin == 0 ? 0 : (dwOrigin == 1 ? (int64_t)pos_ : (int64_t)size_);
        int64_t next = 0;
        if (dwOrigin > 2 || base_off < 0 || __builtin_add_overflow(base_off, (int64_t)dlibMove, &next) || next < 0) {
            lk2.unlock();
            return (HRESULT)0x80030019;
        }
        pos_ = (uint64_t)next;
        ULONGLONG out_pos = pos_;
        lk2.unlock();
        if (plibNew && !p4_poke_u64(plibNew, out_pos)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetSize(ULONGLONG) override { return (HRESULT)0x80030005; }
    HRESULT WINAPI CopyTo(IStream_sat *pstm, ULONGLONG cb, ULONGLONG *pcbRead, ULONGLONG *pcbWritten) override {
        if (pcbRead && !tt_mem_writable(pcbRead, sizeof(ULONGLONG))) return E_POINTER;
        if (pcbWritten && !tt_mem_writable(pcbWritten, sizeof(ULONGLONG))) return E_POINTER;
        if (pcbRead && !p4_poke_u64(pcbRead, 0)) return E_POINTER;
        if (pcbWritten && !p4_poke_u64(pcbWritten, 0)) return E_POINTER;
        if (!sat_stream_vtable_ok(pstm, 4)) return E_INVALIDARG;
        tt::CallRefs refs; AddRef(); refs.hold(this);
        ULONGLONG total_r = 0, total_w = 0;
        uint8_t buf[2048];
        while (total_r < cb) {
            ULONG chunk = (ULONG)std::min<ULONGLONG>(sizeof(buf), cb - total_r);
            ULONG got = 0;
            HRESULT hr = Read(buf, chunk, &got);
            if (FAILED(hr)) {
                if (pcbRead) (void)p4_poke_u64(pcbRead, total_r);
                if (pcbWritten) (void)p4_poke_u64(pcbWritten, total_w);
                return hr;
            }
            if (got == 0) break;
            total_r += got;
            size_t wr = 0;
            hr = tt_istream_write_exact(pstm, buf, got, &wr, S_OK, false, false, 4, false);
            total_w += wr;
            if (FAILED(hr)) {
                if (pcbRead) (void)p4_poke_u64(pcbRead, total_r);
                if (pcbWritten) (void)p4_poke_u64(pcbWritten, total_w);
                return hr;
            }
            if (wr < got) break;
        }
        bool out_ok = true;
        if (pcbRead && !p4_poke_u64(pcbRead, total_r)) out_ok = false;
        if (pcbWritten && !p4_poke_u64(pcbWritten, total_w)) out_ok = false;
        return out_ok ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Commit(DWORD) override { return S_OK; }
    HRESULT WINAPI Revert() override { return S_OK; }
    HRESULT WINAPI LockRegion(ULONGLONG, ULONGLONG, DWORD) override { return (HRESULT)0x80030001; }
    HRESULT WINAPI UnlockRegion(ULONGLONG, ULONGLONG, DWORD) override { return (HRESULT)0x80030001; }
    HRESULT WINAPI Stat(STATSTG_SAT *st, DWORD) override {
        if (!st || !tt_mem_writable(st, sizeof(*st))) return E_POINTER;
        STATSTG_SAT out{};
        out.type = 2; out.cbSize = size_;
        return tt_poke_copy(st, &out, sizeof(out)) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Clone(IStream_sat **ppstm) override {
        if (!ppstm || !tt::com_clear(ppstm)) return E_POINTER;
        tt::CallRefs refs; AddRef(); refs.hold(this);
        auto *c = MimeSubStreamImpl::create(base_, size_);
        if (!c) return E_OUTOFMEMORY;
        { tt::SysvScopedLock lk2(mu_); c->pos_ = pos_; }
        return tt::com_publish_owned(ppstm, static_cast<IStream_sat *>(c), c);
    }
};

struct CODEPAGEINFO_ {
    DWORD dwMask;
    UINT cpiCodePage;
    BOOL fIsValidCodePage;
    ULONG ulMaxCharSize;
    BOOL fInternetCP;
    UINT cpiFamily;
    char szName[64];
    char szBodyCset[128];
    char szHeaderCset[128];
    char szWebCset[128];
    char szFixedFont[32];
    char szProportionalFont[32];
    DWORD dwGDICharset;
};

struct RFC1522INFO_ {
    BOOL fRfc1522Allowed;
    BOOL fRfc1522Used;
    BOOL fAllow8bit;
    HANDLE hRfc1522Cset;
};

static bool mime_is_ascii_printable(const std::string &s)
{
    for (unsigned char c : s) {
        if (c < 0x20 || c > 0x7E) return false;
    }
    return true;
}

static bool mime_rfc1522_decode_str(const std::string &in, std::string &decoded, std::string &charset_out)
{
    decoded.clear();
    charset_out.clear();
    bool any = false;
    size_t i = 0, n = in.size();
    while (i < n) {
        if (i + 2 < n && in[i] == '=' && in[i + 1] == '?') {
            size_t q1 = in.find('?', i + 2);
            size_t q2 = (q1 != std::string::npos) ? in.find('?', q1 + 1) : std::string::npos;
            size_t end = (q2 != std::string::npos) ? in.find("?=", q2 + 1) : std::string::npos;
            if (q1 != std::string::npos && q2 == q1 + 2 && end != std::string::npos) {
                std::string cs = in.substr(i + 2, q1 - (i + 2));
                char enc = in[q1 + 1];
                std::string payload = in.substr(q2 + 1, end - (q2 + 1));
                std::vector<uint8_t> bytes;
                bool ok = false;
                if (enc == 'B' || enc == 'b') {
                    ok = mime_decode_base64((const uint8_t *)payload.data(), payload.size(), bytes);
                } else if (enc == 'Q' || enc == 'q') {
                    for (char &ch : payload) if (ch == '_') ch = ' ';
                    ok = mime_decode_qp((const uint8_t *)payload.data(), payload.size(), bytes);
                }
                if (ok) {
                    if (charset_out.empty()) charset_out = cs;
                    decoded.append((const char *)bytes.data(), bytes.size());
                    any = true;
                    i = end + 2;
                    continue;
                }
            }
        }
        decoded.push_back(in[i++]);
    }
    return any;
}

struct IMimeInternational_sat : tt::IUnknown {
    virtual HRESULT WINAPI SetDefaultCharset(HANDLE hCharset) = 0;
    virtual HRESULT WINAPI GetDefaultCharset(HANDLE *phCharset) = 0;
    virtual HRESULT WINAPI GetCodePageCharset(UINT cpiCodePage, DWORD ctCsetType, HANDLE *phCharset) = 0;
    virtual HRESULT WINAPI FindCharset(LPCSTR pszCharset, HANDLE *phCharset) = 0;
    virtual HRESULT WINAPI GetCharsetInfo(HANDLE hCharset, INETCSETINFO_ *pCsetInfo) = 0;
    virtual HRESULT WINAPI GetCodePageInfo(UINT cpiCodePage, void *pCodePageInfo) = 0;
    virtual HRESULT WINAPI CanConvertCodePages(UINT cpiSource, UINT cpiDest) = 0;
    virtual HRESULT WINAPI DecodeHeader(HANDLE hCharset, LPCSTR pszData, void *pDecoded, void *pRfc1522Info) = 0;
    virtual HRESULT WINAPI EncodeHeader(HANDLE hCharset, void *pData, LPSTR *ppszEncoded, void *pRfc1522Info) = 0;
    virtual HRESULT WINAPI ConvertBuffer(UINT cpiSource, UINT cpiDest, void *pIn, void *pOut, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI ConvertString(UINT cpiSource, UINT cpiDest, void *pIn, void *pOut) = 0;
    virtual HRESULT WINAPI MLANG_ConvertInetReset() = 0;
    virtual HRESULT WINAPI MLANG_ConvertInetString(UINT cpiSource, UINT cpiDest, LPCSTR pSource, int *pnSizeOfSource, LPSTR pDestination, int *pnDstSize) = 0;
    virtual HRESULT WINAPI Rfc1522Decode(LPCSTR pszValue, LPSTR pszCharset, ULONG cchmax, LPSTR *ppszDecoded) = 0;
    virtual HRESULT WINAPI Rfc1522Encode(LPCSTR pszValue, HANDLE hCharset, LPSTR *ppszEncoded) = 0;
};

struct MimeInternationalImpl final : IMimeInternational_sat {
    std::atomic<ULONG> ref_{1};
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        HRESULT err = E_POINTER;
        const GUID *piid = sat_probe_qi(riid, ppv, &err);
        if (!piid) return err;
        if (*piid == IID_IUnknown || *piid == IID_IMimeInternational_)
            return tt::com_publish(ppv, static_cast<IMimeInternational_sat *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = ref_.fetch_sub(1) - 1; if (!r) tt_com_delete_ms(this); return r; }
    HRESULT WINAPI SetDefaultCharset(HANDLE hCharset) override {
        const CharsetEntry *c = find_charset_by_handle(hCharset);
        if (!c) return E_INVALIDARG;
        g_default_charset_handle.store(c->handle);
        return S_OK;
    }
    HRESULT WINAPI GetDefaultCharset(HANDLE *phCharset) override {
        if (!phCharset || !p4_poke_ptr(phCharset, (HANDLE)(uintptr_t)g_default_charset_handle.load()))
            return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI GetCodePageCharset(UINT cpiCodePage, DWORD, HANDLE *phCharset) override {
        if (!phCharset || !tt::com_clear(phCharset)) return E_INVALIDARG;
        const CharsetEntry *c = find_charset_by_cp(cpiCodePage);
        if (!c) return MIME_E_NOT_FOUND_;
        return p4_poke_ptr(phCharset, (HANDLE)(uintptr_t)c->handle) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI FindCharset(LPCSTR pszCharset, HANDLE *phCharset) override {
        if (!pszCharset || !phCharset || !tt::com_clear(phCharset)) return E_INVALIDARG;
        std::string cs;
        bool oom = false;
        if (!tt_peek_guest_astr(pszCharset, cs, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        const CharsetEntry *c = find_charset_by_name(cs.c_str());
        if (!c) return MIME_E_NOT_FOUND_;
        return p4_poke_ptr(phCharset, (HANDLE)(uintptr_t)c->handle) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetCharsetInfo(HANDLE hCharset, INETCSETINFO_ *pCsetInfo) override {
        if (!pCsetInfo || !tt_mem_writable(pCsetInfo, sizeof(INETCSETINFO_))) return E_INVALIDARG;
        const CharsetEntry *c = find_charset_by_handle(hCharset);
        if (!c) return E_INVALIDARG;
        INETCSETINFO_ info{};
        snprintf(info.szName, sizeof(info.szName), "%s", c->name);
        info.hCharset = hCharset;
        info.cpiWindows = c->cpiWin;
        info.cpiInternet = c->cpiInet;
        return tt_poke_copy(pCsetInfo, &info, sizeof(info)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetCodePageInfo(UINT cpiCodePage, void *pCodePageInfo) override {
        if (!pCodePageInfo || !tt_mem_writable(pCodePageInfo, sizeof(CODEPAGEINFO_))) return E_INVALIDARG;
        const CharsetEntry *c = find_charset_by_cp(cpiCodePage);
        if (!c) return MIME_E_NOT_FOUND_;
        CODEPAGEINFO_ info{};
        info.dwMask = 0xFFFFFFFFu;
        info.cpiCodePage = cpiCodePage;
        info.fIsValidCodePage = TRUE;
        info.ulMaxCharSize = (cpiCodePage == 65001) ? 4 :
                             ((cpiCodePage == 932 || cpiCodePage == 936 || cpiCodePage == 949 ||
                               cpiCodePage == 950 || cpiCodePage == 1200) ? 2 : 1);
        info.fInternetCP = TRUE;
        info.cpiFamily = c->cpiWin;
        snprintf(info.szName, sizeof(info.szName), "%s", c->name);
        snprintf(info.szBodyCset, sizeof(info.szBodyCset), "%s", c->name);
        snprintf(info.szHeaderCset, sizeof(info.szHeaderCset), "%s", c->name);
        snprintf(info.szWebCset, sizeof(info.szWebCset), "%s", c->name);
        return tt_poke_copy(pCodePageInfo, &info, sizeof(info)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI CanConvertCodePages(UINT, UINT) override { return S_OK; }
    HRESULT WINAPI DecodeHeader(HANDLE hCharset, LPCSTR pszData, void *pDecoded, void *pRfc1522Info) override {
        if (!pszData || !pDecoded || !tt_mem_writable(pDecoded, sizeof(MIME_PROPVARIANT_))) return E_INVALIDARG;
        if (pRfc1522Info && !tt_mem_writable(pRfc1522Info, sizeof(RFC1522INFO_))) return E_INVALIDARG;
        std::string src, dec, cs_name;
        tt_probe_str_status st = tt_peek_cstr_u8(pszData, src, SIZE_MAX, false);
        if (st != TT_PROBE_STR_OK) return st == TT_PROBE_STR_OOM ? E_OUTOFMEMORY : E_INVALIDARG;
        bool used = mime_rfc1522_decode_str(src, dec, cs_name);
        const CharsetEntry *cs = !cs_name.empty() ? find_charset_by_name(cs_name.c_str()) : find_charset_by_handle(hCharset);
        UINT src_cp = cs ? cs->cpiInet : 65001u;
        MIME_PROPVARIANT_ req{};
        if (!tt_peek_copy(&req, pDecoded, sizeof(req))) return E_INVALIDARG;
        MIME_PROPVARIANT_ out{};
        if (req.vt == 31 /* VT_LPWSTR */) {
            std::vector<BYTE> wb;
            if (!mime_convert_bytes(src_cp, 1200, (const BYTE *)dec.data(), dec.size() + 1, wb)) return E_FAIL;
            WCHAR *wp = (WCHAR *)tt_CoTaskMemAlloc(wb.size() + 2);
            if (!wp) return E_OUTOFMEMORY;
            memset(wp, 0, wb.size() + 2);
            if (!wb.empty()) memcpy(wp, wb.data(), wb.size());
            out.vt = 31; out.pwszVal = wp;
        } else {
            char *ap = mime_dup_str(dec);
            if (!ap) return E_OUTOFMEMORY;
            out.vt = 30; out.pszVal = ap;
        }
        RFC1522INFO_ ri{};
        if (pRfc1522Info) {
            if (!tt_peek_copy(&ri, pRfc1522Info, sizeof(ri))) {
                if (out.vt == 31 && out.pwszVal) tt_CoTaskMemFree(out.pwszVal);
                else if (out.vt == 30 && out.pszVal) tt_CoTaskMemFree(out.pszVal);
                return E_INVALIDARG;
            }
            ri.fRfc1522Used = used ? TRUE : FALSE;
            if (cs) ri.hRfc1522Cset = (HANDLE)(uintptr_t)cs->handle;
        }
        if (!tt_poke_copy(pDecoded, &out, sizeof(out)) ||
            (pRfc1522Info && !tt_poke_copy(pRfc1522Info, &ri, sizeof(ri)))) {
            (void)tt_poke_copy(pDecoded, &req, sizeof(req));
            if (out.vt == 31 && out.pwszVal) tt_CoTaskMemFree(out.pwszVal);
            else if (out.vt == 30 && out.pszVal) tt_CoTaskMemFree(out.pszVal);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI EncodeHeader(HANDLE hCharset, void *pData, LPSTR *ppszEncoded, void *pRfc1522Info) override {
        if (!pData || !ppszEncoded || !tt_mem_readable(pData, sizeof(MIME_PROPVARIANT_)) ||
            !tt_mem_writable(ppszEncoded, sizeof(LPSTR))) return E_INVALIDARG;
        if (pRfc1522Info && !tt_mem_writable(pRfc1522Info, sizeof(RFC1522INFO_))) return E_INVALIDARG;
        if (!tt::com_clear(ppszEncoded)) return E_INVALIDARG;
        MIME_PROPVARIANT_ pv{};
        if (!tt_peek_copy(&pv, pData, sizeof(pv))) return E_INVALIDARG;
        const CharsetEntry *cs = find_charset_by_handle(hCharset);
        if (!cs) cs = find_charset_by_handle((HANDLE)(uintptr_t)g_default_charset_handle.load());
        UINT dst_cp = cs ? cs->cpiInet : 65001u;
        const char *cs_name = cs ? cs->name : "utf-8";
        std::string raw;
        if (pv.vt == 30 && pv.pszVal) {
            tt_probe_str_status st = tt_peek_cstr_u8(pv.pszVal, raw, SIZE_MAX, false);
            if (st != TT_PROBE_STR_OK) return st == TT_PROBE_STR_OOM ? E_OUTOFMEMORY : E_INVALIDARG;
        } else if (pv.vt == 31 && pv.pwszVal) {
            std::u16string ws;
            tt_probe_str_status st = tt_peek_cstr_u16(pv.pwszVal, ws, SIZE_MAX, false);
            if (st != TT_PROBE_STR_OK) return st == TT_PROBE_STR_OOM ? E_OUTOFMEMORY : E_INVALIDARG;
            std::vector<BYTE> mb;
            if (!mime_convert_bytes(1200, dst_cp, (const BYTE *)ws.data(), ws.size() * 2, mb)) return E_FAIL;
            if (!tt::try_str_reset_resize(raw, mb.size())) return E_OUTOFMEMORY;
            if (!mb.empty()) memcpy(raw.data(), mb.data(), mb.size());
        } else {
            return E_INVALIDARG;
        }
        bool used = false;
        std::string enc;
        if (mime_is_ascii_printable(raw)) {
            enc = raw;
        } else {
            enc = std::string("=?") + cs_name + "?B?" + tt_base64_encode((const uint8_t *)raw.data(), raw.size()) + "?=";
            used = true;
        }
        RFC1522INFO_ ri{};
        if (pRfc1522Info) {
            if (!tt_peek_copy(&ri, pRfc1522Info, sizeof(ri))) return E_INVALIDARG;
            ri.fRfc1522Used = used ? TRUE : FALSE;
            if (cs) ri.hRfc1522Cset = (HANDLE)(uintptr_t)cs->handle;
        }
        char *dup = mime_dup_str(enc);
        if (!dup) return E_OUTOFMEMORY;
        if (!p4_poke_ptr(ppszEncoded, dup)) {
            tt_CoTaskMemFree(dup);
            return E_INVALIDARG;
        }
        if (pRfc1522Info && !tt_poke_copy(pRfc1522Info, &ri, sizeof(ri))) {
            (void)tt::com_clear(ppszEncoded);
            tt_CoTaskMemFree(dup);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI ConvertBuffer(UINT cpiSource, UINT cpiDest, void *pIn, void *pOut, ULONG *pcbRead) override {
        if (!pIn || !pOut || !pcbRead) return E_INVALIDARG;
        if (!tt_mem_readable(pIn, sizeof(MIME_BLOB_)) || !tt_mem_writable(pOut, sizeof(MIME_BLOB_)) ||
            !tt_mem_writable(pcbRead, sizeof(ULONG))) return E_INVALIDARG;
        MIME_BLOB_ in{};
        if (!tt_peek_copy(&in, pIn, sizeof(in))) return E_INVALIDARG;
        if (in.cbSize > 0 && (!in.pBlobData || !tt_mem_readable(in.pBlobData, in.cbSize))) return E_INVALIDARG;
        tt::TryBuf in_snap;
        if (in.cbSize > 0) {
            if (!in_snap.resize(in.cbSize)) return E_OUTOFMEMORY;
            if (!tt_peek_copy(in_snap.bytes(), in.pBlobData, in.cbSize)) return E_INVALIDARG;
        }
        std::vector<BYTE> out;
        if (!mime_convert_bytes(cpiSource, cpiDest, in.cbSize ? in_snap.bytes() : nullptr, in.cbSize, out)) return E_FAIL;
        BYTE *buf = (BYTE *)tt_CoTaskMemAlloc(out.size() ? out.size() : 1);
        if (!buf) return E_OUTOFMEMORY;
        if (!out.empty()) memcpy(buf, out.data(), out.size());
        MIME_BLOB_ res{ (ULONG)out.size(), buf };
        if (!tt_poke_copy(pOut, &res, sizeof(res))) {
            tt_CoTaskMemFree(buf);
            return E_INVALIDARG;
        }
        if (!p4_poke_u32(pcbRead, in.cbSize)) {
            MIME_BLOB_ zero{};
            (void)tt_poke_copy(pOut, &zero, sizeof(zero));
            tt_CoTaskMemFree(buf);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI ConvertString(UINT cpiSource, UINT cpiDest, void *pIn, void *pOut) override {
        if (!pIn || !pOut) return E_INVALIDARG;
        if (!tt_mem_readable(pIn, sizeof(MIME_PROPVARIANT_)) || !tt_mem_writable(pOut, sizeof(MIME_PROPVARIANT_)))
            return E_INVALIDARG;
        MIME_PROPVARIANT_ in{};
        if (!tt_peek_copy(&in, pIn, sizeof(in))) return E_INVALIDARG;
        MIME_PROPVARIANT_ res{};
        std::vector<BYTE> out;
        if (in.vt == 31 /* VT_LPWSTR */) {
            if (!in.pwszVal) return E_INVALIDARG;
            std::u16string ws;
            tt_probe_str_status st = tt_peek_cstr_u16(in.pwszVal, ws, SIZE_MAX, false);
            if (st != TT_PROBE_STR_OK) return st == TT_PROBE_STR_OOM ? E_OUTOFMEMORY : E_INVALIDARG;
            if (!mime_convert_bytes(1200, cpiDest, (const BYTE *)ws.c_str(), (ws.size() + 1) * 2, out)) return E_FAIL;
        } else if (in.vt == 30 /* VT_LPSTR */) {
            if (!in.pszVal) return E_INVALIDARG;
            std::string as;
            tt_probe_str_status st = tt_peek_cstr_u8(in.pszVal, as, SIZE_MAX, false);
            if (st != TT_PROBE_STR_OK) return st == TT_PROBE_STR_OOM ? E_OUTOFMEMORY : E_INVALIDARG;
            UINT src_cp = (cpiSource == 1200) ? tt_acp : cpiSource;
            if (!mime_convert_bytes(src_cp, cpiDest, (const BYTE *)as.c_str(), as.size() + 1, out)) return E_FAIL;
        } else {
            return E_INVALIDARG;
        }
        if (cpiDest == 1200 /* CP_UNICODE */) {
            size_t bytes = out.size() >= 2 ? out.size() : 2;
            WCHAR *wp = (WCHAR *)tt_CoTaskMemAlloc(bytes + 2);
            if (!wp) return E_OUTOFMEMORY;
            memset(wp, 0, bytes + 2);
            if (!out.empty()) memcpy(wp, out.data(), out.size());
            res.vt = 31; res.pwszVal = wp;
        } else {
            char *ap = (char *)tt_CoTaskMemAlloc(out.size() + 1);
            if (!ap) return E_OUTOFMEMORY;
            memset(ap, 0, out.size() + 1);
            if (!out.empty()) memcpy(ap, out.data(), out.size());
            res.vt = 30; res.pszVal = ap;
        }
        if (!tt_poke_copy(pOut, &res, sizeof(res))) {
            if (res.vt == 31 && res.pwszVal) tt_CoTaskMemFree(res.pwszVal);
            else if (res.vt == 30 && res.pszVal) tt_CoTaskMemFree(res.pszVal);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI MLANG_ConvertInetReset() override { return S_OK; }
    HRESULT WINAPI MLANG_ConvertInetString(UINT cpiSource, UINT cpiDest, LPCSTR pSource, int *pnSizeOfSource,
                                           LPSTR pDestination, int *pnDstSize) override {
        if (!pSource || !pnDstSize || !tt_mem_writable(pnDstSize, sizeof(int))) return E_INVALIDARG;
        if (pnSizeOfSource && !tt_mem_writable(pnSizeOfSource, sizeof(int))) return E_INVALIDARG;
        int slen_in = -1;
        if (pnSizeOfSource && !tt_peek_copy(&slen_in, pnSizeOfSource, sizeof(slen_in))) return E_INVALIDARG;
        size_t slen = 0;
        if (slen_in < 0) {
            if (!tt_safe_cstrnlen(pSource, (size_t)INT_MAX, &slen)) return E_INVALIDARG;
        } else {
            slen = (size_t)slen_in;
            if (slen > 0 && !tt_mem_readable(pSource, slen)) return E_INVALIDARG;
        }
        tt::TryBuf src_buf;
        if (slen > 0) {
            if (!src_buf.resize(slen)) return E_OUTOFMEMORY;
            if (!tt_probe_peek_copy(src_buf.bytes(), pSource, slen)) return E_INVALIDARG;
        }
        std::vector<BYTE> out;
        if (!mime_convert_bytes(cpiSource, cpiDest, slen ? src_buf.bytes() : (const BYTE *)"", slen, out)) return E_FAIL;
        if (out.size() > (size_t)INT_MAX) return E_OUTOFMEMORY;
        int cap = 0;
        if (!tt_peek_copy(&cap, pnDstSize, sizeof(cap))) return E_INVALIDARG;
        if (!pDestination || cap <= 0) {
            int out_sz = (int)out.size(), src_out = (int)slen;
            if (!tt_poke_copy(pnDstSize, &out_sz, sizeof(out_sz)) ||
                (pnSizeOfSource && !tt_poke_copy(pnSizeOfSource, &src_out, sizeof(src_out))))
                return E_INVALIDARG;
            return S_OK;
        }
        if (!tt_mem_writable(pDestination, (size_t)cap)) return E_INVALIDARG;
        size_t copy = std::min<size_t>(out.size(), (size_t)cap);
        int dst_out = (int)copy, src_out = (int)slen;
        if ((copy > 0 && !tt_poke_copy(pDestination, out.data(), copy)) ||
            !tt_poke_copy(pnDstSize, &dst_out, sizeof(dst_out)) ||
            (pnSizeOfSource && !tt_poke_copy(pnSizeOfSource, &src_out, sizeof(src_out))))
            return E_INVALIDARG;
        return copy < out.size() ? S_FALSE : S_OK;
    }
    HRESULT WINAPI Rfc1522Decode(LPCSTR pszValue, LPSTR pszCharset, ULONG cchmax, LPSTR *ppszDecoded) override {
        if (!pszValue || !ppszDecoded || !tt_mem_writable(ppszDecoded, sizeof(LPSTR))) return E_INVALIDARG;
        if (pszCharset && cchmax > 0 && !tt_mem_writable(pszCharset, cchmax)) return E_INVALIDARG;
        if (!tt::com_clear(ppszDecoded)) return E_INVALIDARG;
        std::string src, dec, cs;
        tt_probe_str_status st = tt_peek_cstr_u8(pszValue, src, SIZE_MAX, false);
        if (st != TT_PROBE_STR_OK) return st == TT_PROBE_STR_OOM ? E_OUTOFMEMORY : E_INVALIDARG;
        if (!mime_rfc1522_decode_str(src, dec, cs)) return S_FALSE;
        if (pszCharset && cchmax > 0) {
            size_t copy = std::min<size_t>(cs.size(), (size_t)cchmax - 1u);
            if ((copy && !tt_poke_copy(pszCharset, cs.data(), copy)) ||
                !tt_probe_poke_u8(pszCharset + copy, 0u))
                return E_INVALIDARG;
        }
        char *dup = mime_dup_str(dec);
        if (!dup) return E_OUTOFMEMORY;
        if (!p4_poke_ptr(ppszDecoded, dup)) {
            tt_CoTaskMemFree(dup);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI Rfc1522Encode(LPCSTR pszValue, HANDLE hCharset, LPSTR *ppszEncoded) override {
        if (!pszValue || !ppszEncoded || !tt::com_clear(ppszEncoded)) return E_INVALIDARG;
        std::string raw;
        tt_probe_str_status st = tt_peek_cstr_u8(pszValue, raw, SIZE_MAX, false);
        if (st != TT_PROBE_STR_OK) return st == TT_PROBE_STR_OOM ? E_OUTOFMEMORY : E_INVALIDARG;
        if (mime_is_ascii_printable(raw)) return S_FALSE;
        const CharsetEntry *cs = find_charset_by_handle(hCharset);
        if (!cs) cs = find_charset_by_handle((HANDLE)(uintptr_t)g_default_charset_handle.load());
        const char *cs_name = cs ? cs->name : "utf-8";
        std::string enc = std::string("=?") + cs_name + "?B?" +
                          tt_base64_encode((const uint8_t *)raw.data(), raw.size()) + "?=";
        char *dup = mime_dup_str(enc);
        if (!dup) return E_OUTOFMEMORY;
        if (!p4_poke_ptr(ppszEncoded, dup)) {
            tt_CoTaskMemFree(dup);
            return E_INVALIDARG;
        }
        return S_OK;
    }
};

struct IMimePropertySchema_sat : tt::IUnknown {
    virtual HRESULT WINAPI RegisterProperty(const char *, DWORD, DWORD, WORD, DWORD *) = 0;
    virtual HRESULT WINAPI ModifyProperty(const char *, DWORD, DWORD, WORD) = 0;
    virtual HRESULT WINAPI GetPropertyId(const char *, DWORD *) = 0;
    virtual HRESULT WINAPI GetPropertyName(DWORD, char **) = 0;
    virtual HRESULT WINAPI RegisterAddressType(const char *, DWORD *) = 0;
};

struct MimePropertySchemaImpl final : IMimePropertySchema_sat {
    std::atomic<ULONG> ref_{1};
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        HRESULT err = E_POINTER;
        const GUID *piid = sat_probe_qi(riid, ppv, &err);
        if (!piid) return err;
        if (*piid == IID_IUnknown || *piid == IID_IMimePropertySchema_)
            return tt::com_publish(ppv, static_cast<IMimePropertySchema_sat *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = ref_.fetch_sub(1) - 1; if (!r) tt_com_delete_ms(this); return r; }
    HRESULT WINAPI RegisterProperty(const char *, DWORD, DWORD, WORD, DWORD *id) override {
        if (id && !p4_poke_u32(id, 0x100u)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI ModifyProperty(const char *, DWORD, DWORD, WORD) override { return S_OK; }
    HRESULT WINAPI GetPropertyId(const char *, DWORD *id) override {
        if (id && !p4_poke_u32(id, 0u)) return E_POINTER;
        return MIME_E_NOT_FOUND_;
    }
    HRESULT WINAPI GetPropertyName(DWORD, char **name) override {
        if (name && !tt::com_clear(name)) return E_POINTER;
        return MIME_E_NOT_FOUND_;
    }
    HRESULT WINAPI RegisterAddressType(const char *, DWORD *t) override {
        if (t && !p4_poke_u32(t, 1u)) return E_POINTER;
        return S_OK;
    }
};

struct IMimeSecurity_sat : tt::IUnknown {
    virtual HRESULT WINAPI InitNew() = 0;
    virtual HRESULT WINAPI CheckInit() = 0;
    virtual HRESULT WINAPI EncodeMessage(void *, DWORD) = 0;
    virtual HRESULT WINAPI EncodeBody(void *, HANDLE, DWORD) = 0;
    virtual HRESULT WINAPI DecodeMessage(void *, DWORD) = 0;
    virtual HRESULT WINAPI DecodeBody(void *, HANDLE, DWORD) = 0;
    virtual HRESULT WINAPI EnumCertificates(void *, DWORD, void *, void **) = 0;
    virtual HRESULT WINAPI GetCertificateName(const void *, DWORD, LPSTR *) = 0;
    virtual HRESULT WINAPI GetMessageType(HWND, void *, DWORD *) = 0;
    virtual HRESULT WINAPI GetCertData(const void *, DWORD, void *) = 0;
};

struct MimeSecurityImpl final : IMimeSecurity_sat {
    std::atomic<ULONG> ref_{1};
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        HRESULT err = E_POINTER;
        const GUID *piid = sat_probe_qi(riid, ppv, &err);
        if (!piid) return err;
        if (*piid == IID_IUnknown || *piid == IID_IMimeSecurity_)
            return tt::com_publish(ppv, static_cast<IMimeSecurity_sat *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = ref_.fetch_sub(1) - 1; if (!r) tt_com_delete_ms(this); return r; }
    HRESULT WINAPI InitNew() override { return S_OK; }
    HRESULT WINAPI CheckInit() override { return S_OK; }
    HRESULT WINAPI EncodeMessage(void *pTree, DWORD) override {
        if (!pTree) return E_INVALIDARG;
        return (HRESULT)0x800C0159u; /* MIME_E_SECURITY_NOOP */
    }
    HRESULT WINAPI EncodeBody(void *pTree, HANDLE, DWORD) override {
        if (!pTree) return E_INVALIDARG;
        return (HRESULT)0x800C0159u; /* MIME_E_SECURITY_NOOP */
    }
    HRESULT WINAPI DecodeMessage(void *pTree, DWORD) override {
        if (!pTree) return E_INVALIDARG;
        return (HRESULT)0x800C0159u; /* MIME_E_SECURITY_NOOP */
    }
    HRESULT WINAPI DecodeBody(void *pTree, HANDLE, DWORD) override {
        if (!pTree) return E_INVALIDARG;
        return (HRESULT)0x800C0159u; /* MIME_E_SECURITY_NOOP */
    }
    HRESULT WINAPI EnumCertificates(void *, DWORD, void *, void **p) override {
        if (p && !tt::com_clear(p)) return E_POINTER;
        return S_FALSE;
    }
    HRESULT WINAPI GetCertificateName(const void *pCert, DWORD dwFlags, LPSTR *p) override {
        if (!p || !tt::com_clear(p)) return E_INVALIDARG;
        if (!pCert || !tt_mem_readable(pCert, sizeof(void *) * 3)) return E_INVALIDARG;
        using fn_t = DWORD (WINAPI *)(const void *, DWORD, DWORD, void *, LPSTR, DWORD);
        static void *slot = nullptr;
        auto fn = (fn_t)tt_cached_builtin(&slot, "crypt32", "CertGetNameStringA");
        if (!fn) return (HRESULT)0x800C0164u; /* MIME_E_SECURITY_CERTNOTFOUND */
        DWORD type = (dwFlags == 1 /* CERTNAME_EMAIL */) ? 1u : 4u /* CERT_NAME_SIMPLE_DISPLAY_TYPE */;
        char buf[512] = {};
        DWORD n = fn(pCert, type, 0, nullptr, buf, sizeof(buf));
        if (n <= 1) return (HRESULT)0x800C0164u;
        char *dup = mime_dup_str(buf);
        if (!dup) return E_OUTOFMEMORY;
        if (!p4_poke_ptr(p, dup)) {
            tt_CoTaskMemFree(dup);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI GetMessageType(HWND, void *, DWORD *p) override {
        if (p && !p4_poke_u32(p, 0u)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetCertData(const void *pCert, DWORD dataid, void *pValue) override {
        if (!pCert || !tt_mem_readable(pCert, sizeof(void *) * 3)) return E_INVALIDARG;
        if (!pValue || !tt_mem_writable(pValue, sizeof(MIME_PROPVARIANT_))) return E_INVALIDARG;
        LPSTR name = nullptr;
        HRESULT hr = GetCertificateName(pCert, dataid == 2 ? 1u : 0u, &name);
        if (FAILED(hr)) return hr;
        MIME_PROPVARIANT_ pv{};
        pv.vt = 30; /* VT_LPSTR */
        pv.pszVal = name;
        if (!tt_poke_copy(pValue, &pv, sizeof(pv))) { tt_CoTaskMemFree(name); return E_INVALIDARG; }
        return S_OK;
    }
};

struct ENUMPROPERTY_ {
    LPSTR pszName;
    HANDLE hRow;
    DWORD dwPropId;
};

struct IMimeEnumProperties_sat : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG cFetch, ENUMPROPERTY_ *prgProp, ULONG *pcFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG cItems) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IMimeEnumProperties_sat **ppEnum) = 0;
    virtual HRESULT WINAPI Count(ULONG *pcItems) = 0;
};

static void p4_cotask_free_cb(void *p) { tt_CoTaskMemFree(p); }

struct MimeCursorRollback {
    pthread_mutex_t *mu;
    size_t *idx;
    size_t start;
    size_t end;
    static void rollback(void *p) {
        auto *r = static_cast<MimeCursorRollback *>(p);
        if (!tt_unwind_ending) {
            tt::SysvScopedLock lk(*r->mu);
            if (*r->idx == r->end) *r->idx = r->start;
        }
        delete r;
    }
};

struct MimeEnumPropertiesImpl final : IMimeEnumProperties_sat {
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::pair<std::string, DWORD>> items_;
    size_t idx_ = 0;
    explicit MimeEnumPropertiesImpl(std::vector<std::pair<std::string, DWORD>> items) : items_(std::move(items)) {}
    ~MimeEnumPropertiesImpl() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        HRESULT err = E_POINTER;
        const GUID *piid = sat_probe_qi(riid, ppv, &err);
        if (!piid) return err;
        if (*piid == IID_IUnknown || *piid == IID_IMimeEnumProperties_)
            return tt::com_publish(ppv, static_cast<IMimeEnumProperties_sat *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = ref_.fetch_sub(1) - 1; if (!r) tt_com_delete_ms(this); return r; }
    HRESULT WINAPI Next(ULONG cFetch, ENUMPROPERTY_ *prgProp, ULONG *pcFetched) override {
        if (pcFetched && !tt_mem_writable(pcFetched, sizeof(ULONG))) return E_INVALIDARG;
        if (cFetch > 0 && (!prgProp || !tt_probe_write_array(prgProp, cFetch, sizeof(ENUMPROPERTY_)))) return E_INVALIDARG;
        if (pcFetched && !p4_poke_u32(pcFetched, 0u)) return E_INVALIDARG;
        tt::SelfPin<MimeEnumPropertiesImpl> self_pin(this);
        tt::BoxVec<std::pair<std::string, DWORD>> batch;
        tt::BoxVec<ENUMPROPERTY_> built;
        auto *rb = new (std::nothrow) MimeCursorRollback{ &mu_, &idx_, 0, 0 };
        if (!batch.v || !built.v || !rb) { delete rb; return E_OUTOFMEMORY; }
        bool oom = false;
        size_t start = 0, take = 0, end = 0;
        {
            tt::SysvScopedLock lk2(mu_);
            start = idx_;
            size_t avail = idx_ < items_.size() ? (items_.size() - idx_) : 0;
            take = std::min<size_t>(cFetch, avail);
            if (take > 0 && (!tt::try_vec_grow(*batch.v, take) || !tt::try_vec_grow(*built.v, take))) {
                oom = true;
            } else {
                for (size_t i = 0; i < take; i++) {
                    std::string nm;
                    if (!tt::try_str_reserve(nm, items_[idx_ + i].first.size())) { oom = true; break; }
                    nm = items_[idx_ + i].first;
                    batch.v->emplace_back(std::move(nm), items_[idx_ + i].second);
                }
                if (!oom) {
                    idx_ += take;
                    end = idx_;
                }
            }
        }
        if (oom) { delete rb; return E_OUTOFMEMORY; }
        if (!take) { delete rb; return cFetch == 0 ? S_OK : S_FALSE; }
        rb->start = start;
        rb->end = end;
        tt::CallRefs refs;
        refs.hold(rb, MimeCursorRollback::rollback);
        for (size_t i = 0; i < batch.v->size(); i++) {
            ENUMPROPERTY_ ep{};
            ep.pszName = mime_dup_str((*batch.v)[i].first);
            if (!ep.pszName) return E_OUTOFMEMORY;
            refs.hold(ep.pszName, p4_cotask_free_cb);
            ep.hRow = (HANDLE)(uintptr_t)(start + i + 1);
            ep.dwPropId = (*batch.v)[i].second;
            built.v->push_back(ep);
        }
        ULONG fetched = (ULONG)built.v->size();
        const size_t copy_bytes = built.v->size() * sizeof(ENUMPROPERTY_);
        bool ok = !pcFetched || p4_poke_u32(pcFetched, fetched);
        bool wrote_out = false;
        if (ok && copy_bytes) {
            wrote_out = true;
            ok = tt_poke_copy(prgProp, built.v->data(), copy_bytes);
        }
        if (!ok) {
            refs.give(rb);
            MimeCursorRollback::rollback(rb);
            if (wrote_out) tt_poke_zero_rollback(prgProp, copy_bytes);
            if (pcFetched) (void)p4_poke_u32(pcFetched, 0u);
            return E_INVALIDARG;
        }
        refs.give(rb);
        delete rb;
        for (const auto &ep : *built.v) if (ep.pszName) refs.give(ep.pszName);
        return built.v->size() == cFetch ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG cItems) override {
        tt::ScopedLock lk2(mu_);
        size_t rem = idx_ < items_.size() ? items_.size() - idx_ : 0;
        HRESULT hr = (cItems <= rem) ? S_OK : S_FALSE;
        idx_ += std::min<size_t>(cItems, rem);
        lk2.unlock();
        return hr;
    }
    HRESULT WINAPI Reset() override { tt::ScopedLock lk2(mu_); idx_ = 0; lk2.unlock(); return S_OK; }
    HRESULT WINAPI Clone(IMimeEnumProperties_sat **ppEnum) override {
        if (!ppEnum || !tt::com_clear(ppEnum)) return E_INVALIDARG;
        std::vector<std::pair<std::string, DWORD>> items;
        size_t cur = 0;
        {
            tt::SysvScopedLock lk2(mu_);
            if (!tt::try_vec_grow(items, items_.size())) return E_OUTOFMEMORY;
            for (const auto &it : items_) {
                std::string nm;
                if (!tt::try_str_reserve(nm, it.first.size())) return E_OUTOFMEMORY;
                nm = it.first;
                items.emplace_back(std::move(nm), it.second);
            }
            cur = idx_;
        }
        auto *c = new (std::nothrow) MimeEnumPropertiesImpl(std::move(items));
        if (!c) return E_OUTOFMEMORY;
        c->idx_ = cur;
        if (!p4_poke_ptr(ppEnum, static_cast<IMimeEnumProperties_sat *>(c))) {
            c->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI Count(ULONG *pcItems) override {
        if (!pcItems || !tt_mem_writable(pcItems, sizeof(ULONG))) return E_INVALIDARG;
        tt::ScopedLock lk2(mu_); ULONG n = (ULONG)items_.size(); lk2.unlock();
        return p4_poke_u32(pcItems, n) ? S_OK : E_INVALIDARG;
    }
};

struct MIMETRANSMITINFO_ {
    HANDLE hCharset;
    DWORD ietCurrent;
};

struct IMimePropertySet_sat : tt::IUnknown {
    /* IPersist */
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    /* IPersistStreamInit */
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(IStream_sat *pStm) = 0;
    virtual HRESULT WINAPI Save(IStream_sat *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(ULONGLONG *pcbSize) = 0;
    virtual HRESULT WINAPI InitNew() = 0;
    /* IMimePropertySet (19 methods) */
    virtual HRESULT WINAPI GetPropInfo(LPCSTR pszName, void *pInfo) = 0;
    virtual HRESULT WINAPI SetPropInfo(LPCSTR pszName, const void *pInfo) = 0;
    virtual HRESULT WINAPI GetProp(LPCSTR pszName, DWORD dwFlags, void *pValue) = 0;
    virtual HRESULT WINAPI SetProp(LPCSTR pszName, DWORD dwFlags, const void *pValue) = 0;
    virtual HRESULT WINAPI AppendProp(LPCSTR pszName, DWORD dwFlags, void *pValue) = 0;
    virtual HRESULT WINAPI DeleteProp(LPCSTR pszName) = 0;
    virtual HRESULT WINAPI CopyProps(ULONG cNames, LPCSTR *prgszName, void *pPropertySet) = 0;
    virtual HRESULT WINAPI MoveProps(ULONG cNames, LPCSTR *prgszName, void *pPropertySet) = 0;
    virtual HRESULT WINAPI DeleteExcept(ULONG cNames, LPCSTR *prgszName) = 0;
    virtual HRESULT WINAPI QueryProp(LPCSTR pszName, LPCSTR pszCriteria, BYTE fSubString, BYTE fCaseSensitive) = 0;
    virtual HRESULT WINAPI GetCharset(HANDLE *phCharset) = 0;
    virtual HRESULT WINAPI SetCharset(HANDLE hCharset, DWORD applytype) = 0;
    virtual HRESULT WINAPI GetParameters(LPCSTR pszName, ULONG *pcParams, MIMEPARAMINFO_ **pprgParam) = 0;
    virtual HRESULT WINAPI IsContentType(LPCSTR pszPriType, LPCSTR pszSubType) = 0;
    virtual HRESULT WINAPI BindToObject(const GUID &riid, void **ppvObject) = 0;
    virtual HRESULT WINAPI Clone(void **ppPropertySet) = 0;
    virtual HRESULT WINAPI SetOption(DWORD oid, const void *pValue) = 0;
    virtual HRESULT WINAPI GetOption(DWORD oid, void *pValue) = 0;
    virtual HRESULT WINAPI EnumProps(DWORD dwFlags, void **ppEnum) = 0;
};

struct IMimeBody_sat : IMimePropertySet_sat {
    /* IMimeBody (15 methods) */
    virtual HRESULT WINAPI IsType(DWORD bodytype) = 0;
    virtual HRESULT WINAPI SetDisplayName(LPCSTR pszDisplay) = 0;
    virtual HRESULT WINAPI GetDisplayName(LPSTR *ppszDisplay) = 0;
    virtual HRESULT WINAPI GetOffsets(BODYOFFSETS_ *pOffsets) = 0;
    virtual HRESULT WINAPI GetCurrentEncoding(DWORD *pietEncoding) = 0;
    virtual HRESULT WINAPI SetCurrentEncoding(DWORD ietEncoding) = 0;
    virtual HRESULT WINAPI GetEstimatedSize(DWORD ietEncoding, ULONG *pcbSize) = 0;
    virtual HRESULT WINAPI GetDataHere(DWORD ietEncoding, IStream_sat *pStream) = 0;
    virtual HRESULT WINAPI GetData(DWORD ietEncoding, IStream_sat **ppStream) = 0;
    virtual HRESULT WINAPI SetData(DWORD ietEncoding, LPCSTR pszPriType, LPCSTR pszSubType, const GUID &riid, LPVOID pvObject) = 0;
    virtual HRESULT WINAPI EmptyData() = 0;
    virtual HRESULT WINAPI CopyTo(void *pBody) = 0;
    virtual HRESULT WINAPI GetTransmitInfo(void *pTransmitInfo) = 0;
    virtual HRESULT WINAPI SaveToFile(DWORD ietEncoding, LPCSTR pszFilePath) = 0;
    virtual HRESULT WINAPI GetHandle(HANDLE *phBody) = 0;
};

struct MimeBodyImpl final : IMimeBody_sat {
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<uint8_t> data_;
    std::vector<std::pair<std::string, std::string>> headers_;
    tt::ComBox<IStream_sat> src_stream_;
    std::string pri_type_, sub_type_, cte_str_;
    DWORD encoding_ = 4; /* IET_7BIT */
    HANDLE charset_ = nullptr;
    HANDLE handle_ = nullptr;
    BODYOFFSETS_ offsets_{};
    bool has_offsets_ = false;
    bool dirty_ = false;
    bool has_data_ = false;
    bool is_attachment_ = false;
    std::unordered_map<DWORD, MimeOptionVal> options_;
    ~MimeBodyImpl() {
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p) {
        auto *self = static_cast<MimeBodyImpl *>(p);
        if (!self || tt_unwind_ending) return;
        if (tt::ComBoxNode<IStream_sat> *n = self->src_stream_.detach()) {
            tt::UnwindUndo retry(self, destroy, false, true);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            n->release();
            retry.end();
        }
        delete self;
    }
    static WINAPI [[gnu::noinline, gnu::cold]] void destroy_ms(MimeBodyImpl *self) { destroy(self); }
    static std::string trim_ws(const std::string &s) {
        size_t a = 0, b = s.size();
        while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) a++;
        while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) b--;
        return s.substr(a, b - a);
    }
    static std::vector<std::pair<std::string, std::string>> parse_params(const std::string &val) {
        std::vector<std::pair<std::string, std::string>> out;
        size_t p = val.find(';');
        while (p != std::string::npos && p < val.size()) {
            p++;
            while (p < val.size() && (val[p] == ' ' || val[p] == '\t')) p++;
            size_t eq = val.find('=', p);
            if (eq == std::string::npos) break;
            std::string k = trim_ws(val.substr(p, eq - p));
            p = eq + 1;
            while (p < val.size() && (val[p] == ' ' || val[p] == '\t')) p++;
            std::string v;
            if (p < val.size() && val[p] == '"') {
                p++;
                while (p < val.size() && val[p] != '"') {
                    if (val[p] == '\\' && p + 1 < val.size()) p++;
                    v.push_back(val[p++]);
                }
                if (p < val.size() && val[p] == '"') p++;
                p = val.find(';', p);
            } else {
                size_t semi = val.find(';', p);
                v = trim_ws(val.substr(p, semi == std::string::npos ? std::string::npos : semi - p));
                p = semi;
            }
            if (!k.empty()) out.emplace_back(std::move(k), std::move(v));
        }
        return out;
    }
    struct ParsedHeaders {
        std::vector<std::pair<std::string, std::string>> headers;
        std::string pri_type, sub_type, cte_str;
        HANDLE charset = nullptr;
        bool has_charset = false;
        DWORD encoding = 0;
        bool has_encoding = false;
    };
    static void parse_headers_offlock(const std::string &hdrs, ParsedHeaders *out) {
        out->headers.clear();
        out->pri_type.clear();
        out->sub_type.clear();
        out->cte_str.clear();
        out->charset = nullptr;
        out->has_charset = false;
        out->encoding = 0;
        out->has_encoding = false;
        size_t p = 0;
        while (p < hdrs.size()) {
            size_t eol = hdrs.find('\n', p);
            if (eol == std::string::npos) eol = hdrs.size();
            std::string line = hdrs.substr(p, eol - p);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            p = eol + 1;
            if (line.empty()) break;
            if ((line[0] == ' ' || line[0] == '\t') && !out->headers.empty()) {
                out->headers.back().second.push_back(' ');
                out->headers.back().second += trim_ws(line);
                continue;
            }
            size_t col = line.find(':');
            if (col == std::string::npos) continue;
            std::string name = trim_ws(line.substr(0, col));
            std::string val = trim_ws(line.substr(col + 1));
            out->headers.emplace_back(std::move(name), std::move(val));
        }
        for (const auto &kv : out->headers) {
            if (!strcasecmp(kv.first.c_str(), "Content-Type")) {
                size_t semi = kv.second.find(';');
                std::string ct = trim_ws(kv.second.substr(0, semi));
                size_t sl = ct.find('/');
                if (sl != std::string::npos) {
                    out->pri_type = trim_ws(ct.substr(0, sl));
                    out->sub_type = trim_ws(ct.substr(sl + 1));
                }
                for (const auto &pr : parse_params(kv.second)) {
                    if (!strcasecmp(pr.first.c_str(), "charset")) {
                        if (const CharsetEntry *ce = find_charset_by_name(pr.second.c_str())) {
                            out->charset = (HANDLE)(uintptr_t)ce->handle;
                            out->has_charset = true;
                        }
                    }
                }
            } else if (!strcasecmp(kv.first.c_str(), "Content-Transfer-Encoding")) {
                out->cte_str = trim_ws(kv.second);
                if (!strcasecmp(out->cte_str.c_str(), "base64")) { out->encoding = 1; out->has_encoding = true; }
                else if (!strcasecmp(out->cte_str.c_str(), "quoted-printable")) { out->encoding = 3; out->has_encoding = true; }
                else if (!strcasecmp(out->cte_str.c_str(), "7bit")) { out->encoding = 4; out->has_encoding = true; }
                else if (!strcasecmp(out->cte_str.c_str(), "8bit")) { out->encoding = 5; out->has_encoding = true; }
                else if (!strcasecmp(out->cte_str.c_str(), "binary")) { out->encoding = 0; out->has_encoding = true; }
            }
        }
        if (out->pri_type.empty()) { out->pri_type = "text"; out->sub_type = "plain"; }
    }
    void apply_parsed_headers_locked(ParsedHeaders &&ph) noexcept {
        headers_ = std::move(ph.headers);
        pri_type_ = std::move(ph.pri_type);
        sub_type_ = std::move(ph.sub_type);
        cte_str_ = std::move(ph.cte_str);
        if (ph.has_charset) charset_ = ph.charset;
        if (ph.has_encoding) encoding_ = ph.encoding;
    }
    void parse_headers_locked(const std::string &hdrs) {
        ParsedHeaders ph;
        parse_headers_offlock(hdrs, &ph);
        apply_parsed_headers_locked(std::move(ph));
    }
    std::string find_boundary_locked() const {
        for (const auto &kv : headers_) {
            if (!strcasecmp(kv.first.c_str(), "Content-Type")) {
                for (const auto &pr : parse_params(kv.second)) {
                    if (!strcasecmp(pr.first.c_str(), "boundary")) return pr.second;
                }
            }
        }
        return {};
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        HRESULT err = E_POINTER;
        const GUID *piid = sat_probe_qi(riid, ppv, &err);
        if (!piid) return err;
        if (*piid == IID_IUnknown || *piid == IID_IPersist_ || *piid == IID_IPersistStreamInit_ ||
            *piid == IID_IMimePropertySet_ || *piid == IID_IMimeBody_)
            return tt::com_publish(ppv, static_cast<IMimeBody_sat *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = ref_.fetch_sub(1) - 1; if (!r) destroy_ms(this); return r; }
    HRESULT WINAPI GetClassID(GUID *p) override {
        if (!p || !tt_poke_copy(p, &IID_IMimeBody_, sizeof(GUID))) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI IsDirty() override {
        tt::ScopedLock lk2(mu_); bool d = dirty_; lk2.unlock();
        return d ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Load(IStream_sat *pStm) override {
        if (!sat_stream_vtable_ok(pStm, 3)) return E_INVALIDARG;
        tt::CallRefs refs; AddRef(); refs.hold(this);
        auto *hdrs = new (std::nothrow) std::string();
        if (!hdrs) return E_OUTOFMEMORY;
        refs.hold(hdrs, [](void *p) { delete static_cast<std::string *>(p); });
        char c = 0;
        for (;;) {
            size_t got = 0;
            HRESULT hr = tt_istream_read_exact(pStm, &c, 1, &got, S_FALSE);
            if (FAILED(hr)) return hr;
            if (got == 0) break;
            if (!tt::try_str_reserve(*hdrs, hdrs->size() + 1)) return E_OUTOFMEMORY;
            hdrs->push_back(c);
            size_t n = hdrs->size();
            if ((n >= 4 && hdrs->compare(n - 4, 4, "\r\n\r\n") == 0) ||
                (n >= 2 && hdrs->compare(n - 2, 2, "\n\n") == 0)) break;
        }
        ParsedHeaders ph;
        parse_headers_offlock(*hdrs, &ph);
        tt::SysvScopedLock lk2(mu_);
        apply_parsed_headers_locked(std::move(ph));
        dirty_ = false;
        lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI Save(IStream_sat *pStm, BOOL fClearDirty) override {
        if (!sat_stream_vtable_ok(pStm, 4)) return E_INVALIDARG;
        if (fClearDirty) { tt::SysvScopedLock lk2(mu_); dirty_ = false; lk2.unlock(); }
        return S_OK;
    }
    HRESULT WINAPI GetSizeMax(ULONGLONG *pcbSize) override {
        if (!pcbSize || !tt_mem_writable(pcbSize, sizeof(ULONGLONG))) return E_POINTER;
        tt::ScopedLock lk2(mu_); ULONGLONG sz = data_.size(); lk2.unlock();
        return p4_poke_u64(pcbSize, sz) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI InitNew() override {
        tt::ComBox<IStream_sat> old;
        tt::SysvScopedLock lk2(mu_);
        data_.clear(); headers_.clear(); pri_type_.clear(); sub_type_.clear(); cte_str_.clear();
        old = std::move(src_stream_);
        encoding_ = 4; /* IET_7BIT */ dirty_ = false; has_data_ = false;
        lk2.unlock();
        old.reset();
        return S_OK;
    }
    HRESULT WINAPI GetPropInfo(LPCSTR pszName, void *pInfo) override {
        if (!pszName || !pInfo || !tt_mem_writable(pInfo, sizeof(MIMEPROPINFO_))) return E_INVALIDARG;
        std::string req;
        DWORD pid = 0;
        HRESULT err = E_INVALIDARG;
        if (!mime_resolve_prop_name(pszName, req, &pid, &err)) return err;
        bool found = false;
        DWORD row = 0;
        HANDLE cs = nullptr;
        tt::SysvScopedLock lk2(mu_);
        cs = charset_ ? charset_ : (HANDLE)(uintptr_t)g_default_charset_handle.load();
        for (size_t i = 0; i < headers_.size(); ++i) {
            if (!strcasecmp(headers_[i].first.c_str(), req.c_str())) { found = true; row = (DWORD)i; break; }
        }
        if (!found && (!strcasecmp(req.c_str(), "att:pri-content-type") || !strcasecmp(req.c_str(), "att:sub-content-type")))
            found = !pri_type_.empty();
        lk2.unlock();
        if (!found) return MIME_E_NOT_FOUND_;
        MIMEPROPINFO_ info{};
        if (!tt_peek_copy(&info, pInfo, sizeof(info))) return E_INVALIDARG;
        DWORD mask = info.dwMask;
        if (mask & 0x01 /* PIM_CHARSET */)      info.hCharset = cs;
        if (mask & 0x02 /* PIM_ENCODINGTYPE */) info.ietEncoding = 0;
        if (mask & 0x04 /* PIM_ROWNUMBER */)    info.dwRowNumber = row;
        if (mask & 0x08 /* PIM_FLAGS */)        info.dwFlags = 0x10000000u;
        if (mask & 0x10 /* PIM_PROPID */)       info.dwPropId = pid;
        if (mask & 0x20 /* PIM_VALUES */)       info.cValues = 1;
        if (mask & 0x40 /* PIM_VTDEFAULT */)    info.vtDefault = 30;
        if (mask & 0x80 /* PIM_VTCURRENT */)    info.vtCurrent = 30;
        return tt_poke_copy(pInfo, &info, sizeof(info)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI SetPropInfo(LPCSTR pszName, const void *pInfo) override {
        if (!pszName || !pInfo || !tt_mem_readable(pInfo, sizeof(MIMEPROPINFO_))) return E_INVALIDARG;
        std::string req;
        DWORD pid = 0;
        HRESULT err = E_INVALIDARG;
        if (!mime_resolve_prop_name(pszName, req, &pid, &err)) return err;
        MIMEPROPINFO_ info{};
        if (!tt_peek_copy(&info, pInfo, sizeof(info))) return E_INVALIDARG;
        tt::SysvScopedLock lk2(mu_);
        bool found = false;
        for (const auto &kv : headers_) {
            if (!strcasecmp(kv.first.c_str(), req.c_str())) { found = true; break; }
        }
        if (found) {
            if (info.dwMask & 0x01 /* PIM_CHARSET */) charset_ = info.hCharset;
            if (info.dwMask & 0x02 /* PIM_ENCODINGTYPE */) encoding_ = info.ietEncoding;
            dirty_ = true;
        }
        lk2.unlock();
        return found ? S_OK : MIME_E_NOT_FOUND_;
    }
    HRESULT WINAPI GetProp(LPCSTR pszName, DWORD, void *pValue) override {
        if (!pszName || !pValue || !tt_mem_writable(pValue, sizeof(MIME_PROPVARIANT_))) return E_INVALIDARG;
        std::string req;
        DWORD pid = 0;
        HRESULT err = E_INVALIDARG;
        if (!mime_resolve_prop_name(pszName, req, &pid, &err)) return err;
        MIME_PROPVARIANT_ req_pv{};
        if (!tt_peek_copy(&req_pv, pValue, sizeof(req_pv))) return E_INVALIDARG;
        std::string found;
        bool ok = false;
        tt::SysvScopedLock lk2(mu_);
        if (pid == 47 || !strcasecmp(req.c_str(), "att:pri-content-type")) { found = pri_type_; ok = !found.empty(); }
        else if (pid == 48 || !strcasecmp(req.c_str(), "att:sub-content-type")) { found = sub_type_; ok = !found.empty(); }
        else {
            for (const auto &kv : headers_) {
                if (!strcasecmp(kv.first.c_str(), req.c_str())) { found = kv.second; ok = true; break; }
            }
            if (!ok && pid == 18 /* PID_HDR_CNTTYPE */ && !pri_type_.empty() && !sub_type_.empty()) {
                found = pri_type_ + "/" + sub_type_; ok = true;
            }
            if (!ok && !strcasecmp(req.c_str(), "Content-Transfer-Encoding") && !cte_str_.empty()) {
                found = cte_str_; ok = true;
            }
        }
        lk2.unlock();
        if (!ok) return MIME_E_NOT_FOUND_;
        MIME_PROPVARIANT_ pv{};
        if (req_pv.vt == 31 /* VT_LPWSTR */) {
            std::vector<BYTE> wbytes;
            if (!mime_convert_bytes(tt_acp, 1200, (const BYTE *)found.data(), found.size() + 1, wbytes))
                return E_FAIL;
            WCHAR *wp = (WCHAR *)tt_CoTaskMemAlloc(wbytes.size() + 2);
            if (!wp) return E_OUTOFMEMORY;
            memset(wp, 0, wbytes.size() + 2);
            if (!wbytes.empty()) memcpy(wp, wbytes.data(), wbytes.size());
            pv.vt = 31;
            pv.pwszVal = wp;
        } else {
            char *dup = mime_dup_str(found);
            if (!dup) return E_OUTOFMEMORY;
            pv.vt = 30; /* VT_LPSTR */
            pv.pszVal = dup;
        }
        if (!tt_poke_copy(pValue, &pv, sizeof(pv))) {
            if (pv.vt == 31 && pv.pwszVal) tt_CoTaskMemFree(pv.pwszVal);
            else if (pv.vt == 30 && pv.pszVal) tt_CoTaskMemFree(pv.pszVal);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI SetProp(LPCSTR pszName, DWORD, const void *pValue) override {
        MIME_PROPVARIANT_ pv{};
        if (!pszName || !pValue || !tt_peek_copy(&pv, pValue, sizeof(pv))) return E_INVALIDARG;
        std::string name;
        DWORD pid = 0;
        HRESULT err = E_INVALIDARG;
        if (!mime_resolve_prop_name(pszName, name, &pid, &err)) return err;
        std::string val;
        if (pv.vt == 30 && pv.pszVal) {
            bool oom = false;
            if (!tt_peek_guest_astr(pv.pszVal, val, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        } else if (pv.vt == 31 && pv.pwszVal) {
            std::u16string wv;
            bool oom = false;
            if (!tt_peek_guest_wstr(pv.pwszVal, wv, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
            if (!wv.empty()) {
                std::vector<BYTE> ab;
                if (!mime_convert_bytes(1200, tt_acp, reinterpret_cast<const BYTE *>(wv.data()), wv.size() * 2, ab))
                    return E_FAIL;
                if (!tt::try_str_reserve(val, ab.size())) return E_OUTOFMEMORY;
                val.assign(reinterpret_cast<const char *>(ab.data()), ab.size());
            }
        }
        tt::SysvScopedLock lk2(mu_);
        bool updated = false;
        for (auto &kv : headers_) {
            if (!strcasecmp(kv.first.c_str(), name.c_str())) { kv.second = std::move(val); updated = true; break; }
        }
        if (!updated) {
            if (!tt::try_vec_grow(headers_, headers_.size() + 1u)) { lk2.unlock(); return E_OUTOFMEMORY; }
            headers_.emplace_back(std::move(name), std::move(val));
        }
        dirty_ = true;
        lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI AppendProp(LPCSTR, DWORD, void *) override { return S_OK; }
    HRESULT WINAPI DeleteProp(LPCSTR pszName) override {
        std::string name;
        DWORD pid = 0;
        HRESULT err = E_INVALIDARG;
        if (!mime_resolve_prop_name(pszName, name, &pid, &err)) return err;
        bool erased = false;
        tt::SysvScopedLock lk2(mu_);
        for (auto it = headers_.begin(); it != headers_.end(); ) {
            if (!strcasecmp(it->first.c_str(), name.c_str())) {
                it = headers_.erase(it);
                erased = true;
                dirty_ = true;
            } else {
                ++it;
            }
        }
        if (pid == 18 && (!pri_type_.empty() || !sub_type_.empty())) {
            pri_type_.clear();
            sub_type_.clear();
            erased = true;
            dirty_ = true;
        } else if (pid == 19 && !cte_str_.empty()) {
            cte_str_.clear();
            erased = true;
            dirty_ = true;
        }
        lk2.unlock();
        return erased ? S_OK : MIME_E_NOT_FOUND_;
    }
    HRESULT copy_props_impl(ULONG cNames, LPCSTR *prgszName, void *pPropertySet, std::vector<std::string> *moved_out) {
        if (!pPropertySet || !tt_probe_com_iface(pPropertySet, 13, true)) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        using KvVec = std::vector<std::pair<std::string, std::string>>;
        auto *to_copy = new (std::nothrow) KvVec();
        if (!to_copy) return E_OUTOFMEMORY;
        refs.hold(to_copy, [](void *p) { delete static_cast<KvVec *>(p); });
        {
            std::vector<std::pair<std::string, DWORD>> req;
            if (cNames > 0) {
                size_t bytes = 0;
                if (!prgszName || !tt::checked_mul((size_t)cNames, sizeof(LPCSTR), &bytes) ||
                    !tt_mem_readable(prgszName, bytes))
                    return E_INVALIDARG;
                if (!tt::try_vec_grow(req, cNames)) return E_OUTOFMEMORY;
                for (ULONG i = 0; i < cNames; i++) {
                    LPCSTR raw = nullptr;
                    if (!tt_peek_copy(&raw, prgszName + i, sizeof(raw))) return E_INVALIDARG;
                    std::string name;
                    DWORD pid = 0;
                    HRESULT err = E_INVALIDARG;
                    if (!mime_resolve_prop_name(raw, name, &pid, &err)) return err;
                    req.emplace_back(std::move(name), pid);
                }
            }
            std::string pri_snap, sub_snap, cte_snap;
            {
                tt::SysvScopedLock lk2(mu_);
                if (!tt::try_str_reserve(pri_snap, pri_type_.size()) ||
                    !tt::try_str_reserve(sub_snap, sub_type_.size()) ||
                    !tt::try_str_reserve(cte_snap, cte_str_.size()))
                    return E_OUTOFMEMORY;
                pri_snap = pri_type_;
                sub_snap = sub_type_;
                cte_snap = cte_str_;
                if (cNames == 0) {
                    if (!tt::try_vec_grow(*to_copy, headers_.size())) return E_OUTOFMEMORY;
                    for (const auto &kv : headers_) {
                        std::string k, v;
                        if (!tt::try_str_reserve(k, kv.first.size()) ||
                            !tt::try_str_reserve(v, kv.second.size()))
                            return E_OUTOFMEMORY;
                        k = kv.first; v = kv.second;
                        to_copy->emplace_back(std::move(k), std::move(v));
                    }
                } else {
                    if (!tt::try_vec_grow(*to_copy, req.size())) return E_OUTOFMEMORY;
                    for (const auto &r : req) {
                        for (const auto &kv : headers_) {
                            if (!strcasecmp(kv.first.c_str(), r.first.c_str())) {
                                std::string k, v;
                                if (!tt::try_str_reserve(k, kv.first.size()) ||
                                    !tt::try_str_reserve(v, kv.second.size()))
                                    return E_OUTOFMEMORY;
                                k = kv.first; v = kv.second;
                                to_copy->emplace_back(std::move(k), std::move(v));
                                break;
                            }
                        }
                    }
                }
            }
            auto has_hdr = [&](const char *n) {
                for (const auto &kv : *to_copy) if (!strcasecmp(kv.first.c_str(), n)) return true;
                return false;
            };
            if (cNames == 0) {
                if (!has_hdr("Content-Type") && !pri_snap.empty() && !sub_snap.empty())
                    to_copy->emplace_back("Content-Type", pri_snap + "/" + sub_snap);
                if (!has_hdr("Content-Transfer-Encoding") && !cte_snap.empty())
                    to_copy->emplace_back("Content-Transfer-Encoding", cte_snap);
            } else {
                for (const auto &r : req) {
                    bool found = false;
                    for (const auto &kv : *to_copy) {
                        if (!strcasecmp(kv.first.c_str(), r.first.c_str())) { found = true; break; }
                    }
                    if (!found && r.second == 18 && !pri_snap.empty() && !sub_snap.empty())
                        to_copy->emplace_back("Content-Type", pri_snap + "/" + sub_snap);
                    else if (!found && r.second == 19 && !cte_snap.empty())
                        to_copy->emplace_back("Content-Transfer-Encoding", cte_snap);
                }
            }
        }
        auto *gpv = static_cast<MIME_PROPVARIANT_ *>(tt_heap_alloc(sizeof(MIME_PROPVARIANT_), true));
        if (!gpv) return E_OUTOFMEMORY;
        refs.hold(gpv, tt_heap_free);
        auto *dst = static_cast<IMimePropertySet_sat *>(pPropertySet);
        for (const auto &kv : *to_copy) {
            char *gname = sat_guest_strdup_a(refs, kv.first);
            char *gval = gname ? sat_guest_strdup_a(refs, kv.second) : nullptr;
            if (!gname || !gval) return E_OUTOFMEMORY;
            memset(gpv, 0, sizeof(*gpv));
            gpv->vt = 30; /* VT_LPSTR */
            gpv->pszVal = gval;
            HRESULT hr = E_FAIL;
            { tt::AppCall app; hr = dst->SetProp(gname, 0, gpv); }
            refs.undo(gval);
            refs.undo(gname);
            if (FAILED(hr)) return hr;
            if (moved_out) moved_out->push_back(kv.first);
        }
        return S_OK;
    }
    HRESULT WINAPI CopyProps(ULONG cNames, LPCSTR *prgszName, void *pPropertySet) override {
        return copy_props_impl(cNames, prgszName, pPropertySet, nullptr);
    }
    HRESULT WINAPI MoveProps(ULONG cNames, LPCSTR *prgszName, void *pPropertySet) override {
        tt::CallRefs refs; AddRef(); refs.hold(this);
        auto *moved = new (std::nothrow) std::vector<std::string>();
        if (!moved) return E_OUTOFMEMORY;
        refs.hold(moved, [](void *p) { delete static_cast<std::vector<std::string> *>(p); });
        HRESULT hr = copy_props_impl(cNames, prgszName, pPropertySet, moved);
        if (FAILED(hr)) return hr;
        if (pPropertySet == static_cast<void *>(this)) return S_OK;
        if (!moved->empty()) {
            tt::SysvScopedLock lk2(mu_);
            for (const auto &name : *moved) {
                for (auto it = headers_.begin(); it != headers_.end(); ) {
                    if (!strcasecmp(it->first.c_str(), name.c_str())) { it = headers_.erase(it); dirty_ = true; }
                    else ++it;
                }
                if (!strcasecmp(name.c_str(), "Content-Type")) { pri_type_.clear(); sub_type_.clear(); dirty_ = true; }
                else if (!strcasecmp(name.c_str(), "Content-Transfer-Encoding")) { cte_str_.clear(); dirty_ = true; }
            }
            lk2.unlock();
        }
        return S_OK;
    }
    HRESULT WINAPI DeleteExcept(ULONG cNames, LPCSTR *prgszName) override {
        std::vector<std::pair<std::string, DWORD>> keep;
        if (cNames > 0) {
            size_t bytes = 0;
            if (!prgszName || !tt::checked_mul((size_t)cNames, sizeof(LPCSTR), &bytes) ||
                !tt_mem_readable(prgszName, bytes))
                return E_INVALIDARG;
            if (!tt::try_vec_grow(keep, cNames)) return E_OUTOFMEMORY;
            for (ULONG i = 0; i < cNames; i++) {
                LPCSTR raw = nullptr;
                if (!tt_peek_copy(&raw, prgszName + i, sizeof(raw))) return E_INVALIDARG;
                std::string name;
                DWORD pid = 0;
                HRESULT err = E_INVALIDARG;
                if (!mime_resolve_prop_name(raw, name, &pid, &err)) return err;
                keep.emplace_back(std::move(name), pid);
            }
        }
        auto kept = [&](const char *n, DWORD pid) {
            for (const auto &k : keep) {
                if ((pid && k.second == pid) || !strcasecmp(k.first.c_str(), n)) return true;
            }
            return false;
        };
        tt::SysvScopedLock lk2(mu_);
        for (auto it = headers_.begin(); it != headers_.end(); ) {
            if (!kept(it->first.c_str(), 0)) { it = headers_.erase(it); dirty_ = true; }
            else ++it;
        }
        if (!kept("Content-Type", 18) && (!pri_type_.empty() || !sub_type_.empty())) {
            pri_type_.clear(); sub_type_.clear(); dirty_ = true;
        }
        if (!kept("Content-Transfer-Encoding", 19) && !cte_str_.empty()) {
            cte_str_.clear(); dirty_ = true;
        }
        lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI QueryProp(LPCSTR, LPCSTR, BYTE, BYTE) override { return S_FALSE; }
    HRESULT WINAPI GetCharset(HANDLE *ph) override {
        if (!ph || !tt_mem_writable(ph, sizeof(HANDLE))) return E_INVALIDARG;
        tt::ScopedLock lk2(mu_);
        HANDLE h = charset_ ? charset_ : (HANDLE)(uintptr_t)g_default_charset_handle.load();
        lk2.unlock();
        return p4_poke_ptr(ph, h) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI SetCharset(HANDLE h, DWORD) override {
        tt::ScopedLock lk2(mu_); charset_ = h; lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI GetParameters(LPCSTR pszName, ULONG *pcParams, MIMEPARAMINFO_ **pprgParam) override {
        if ((pcParams && !tt_mem_writable(pcParams, sizeof(ULONG))) ||
            (pprgParam && !tt_mem_writable(pprgParam, sizeof(void *)))) return E_INVALIDARG;
        if (pprgParam && !zero_out(pprgParam)) return E_INVALIDARG;
        if (pcParams && !p4_poke_u32(pcParams, 0u)) return E_INVALIDARG;
        if (!pszName) return E_INVALIDARG;
        std::string name;
        bool oom = false;
        if (!tt_peek_guest_astr(pszName, name, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        std::string hdr_val;
        bool found = false;
        tt::SysvScopedLock lk2(mu_);
        for (const auto &kv : headers_) {
            if (!strcasecmp(kv.first.c_str(), name.c_str())) {
                if (!tt::try_str_reserve(hdr_val, kv.second.size())) { lk2.unlock(); return E_OUTOFMEMORY; }
                hdr_val = kv.second;
                found = true;
                break;
            }
        }
        lk2.unlock();
        if (!found) return MIME_E_NOT_FOUND_;
        auto params = parse_params(hdr_val);
        if (!strcasecmp(name.c_str(), "Content-Type")) {
            bool has_cs = false;
            for (const auto &pr : params) if (!strcasecmp(pr.first.c_str(), "charset")) { has_cs = true; break; }
            if (!has_cs) {
                tt::SysvScopedLock lk3(mu_);
                HANDLE hcs = charset_ ? charset_ : (HANDLE)(uintptr_t)g_default_charset_handle.load();
                lk3.unlock();
                const CharsetEntry *ce = find_charset_by_handle(hcs);
                params.emplace_back("charset", ce ? ce->name : "windows-1252");
            }
        }
        if (params.empty()) return S_OK;
        ULONG cnt = (ULONG)params.size();
        if (!pprgParam) {
            if (pcParams && !p4_poke_u32(pcParams, cnt)) return E_INVALIDARG;
            return S_OK;
        } /* count-only: no allocation */
        size_t arr_sz = sizeof(MIMEPARAMINFO_) * params.size();
        MIMEPARAMINFO_ *arr = (MIMEPARAMINFO_ *)tt_CoTaskMemAlloc(arr_sz);
        if (!arr) return E_OUTOFMEMORY;
        memset(arr, 0, arr_sz);
        for (size_t i = 0; i < params.size(); i++) {
            arr[i].pszName = mime_dup_str(params[i].first);
            arr[i].pszData = mime_dup_str(params[i].second);
            if (!arr[i].pszName || !arr[i].pszData) {
                for (size_t j = 0; j <= i; j++) {
                    if (arr[j].pszName) tt_CoTaskMemFree(arr[j].pszName);
                    if (arr[j].pszData) tt_CoTaskMemFree(arr[j].pszData);
                }
                tt_CoTaskMemFree(arr);
                return E_OUTOFMEMORY;
            }
        }
        if ((pcParams && !p4_poke_u32(pcParams, cnt)) ||
            !p4_poke_ptr(pprgParam, arr)) {
            if (pcParams) (void)p4_poke_u32(pcParams, 0u);
            for (size_t j = 0; j < params.size(); j++) {
                if (arr[j].pszName) tt_CoTaskMemFree(arr[j].pszName);
                if (arr[j].pszData) tt_CoTaskMemFree(arr[j].pszData);
            }
            tt_CoTaskMemFree(arr);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI IsContentType(LPCSTR pszPriType, LPCSTR pszSubType) override {
        std::string req_pri, req_sub;
        bool oom = false;
        if (pszPriType && !tt_peek_guest_astr(pszPriType, req_pri, false, &oom))
            return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (pszSubType && !tt_peek_guest_astr(pszSubType, req_sub, false, &oom))
            return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        std::string pri, sub;
        {
            tt::SysvScopedLock lk2(mu_);
            if (!tt::try_str_reserve(pri, pri_type_.size()) ||
                !tt::try_str_reserve(sub, sub_type_.size()))
                return E_OUTOFMEMORY;
            pri = pri_type_;
            sub = sub_type_;
        }
        if (pszPriType && strcasecmp(pri.c_str(), req_pri.c_str()) != 0) return S_FALSE;
        if (pszSubType && strcasecmp(sub.c_str(), req_sub.c_str()) != 0) return S_FALSE;
        return (!pri.empty() || !sub.empty()) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI BindToObject(const GUID &riid, void **ppv) override { return QueryInterface(riid, ppv); }
    HRESULT WINAPI Clone(void **pp) override {
        if (!pp || !tt::com_clear(pp)) return E_INVALIDARG;
        auto *c = new (std::nothrow) MimeBodyImpl();
        if (!c) return E_OUTOFMEMORY;
        bool oom = false;
        {
            tt::SysvScopedLock lk2(mu_);
            if (!tt::try_vec_grow(c->data_, data_.size()) ||
                !tt::try_vec_grow(c->headers_, headers_.size()) ||
                !tt::try_str_reserve(c->pri_type_, pri_type_.size()) ||
                !tt::try_str_reserve(c->sub_type_, sub_type_.size()) ||
                !tt::try_str_reserve(c->cte_str_, cte_str_.size())) {
                oom = true;
            } else {
                c->data_ = data_;
                c->pri_type_ = pri_type_;
                c->sub_type_ = sub_type_;
                c->cte_str_ = cte_str_;
                for (const auto &kv : headers_) {
                    std::string k, v;
                    if (!tt::try_str_reserve(k, kv.first.size()) ||
                        !tt::try_str_reserve(v, kv.second.size())) {
                        oom = true;
                        break;
                    }
                    k = kv.first; v = kv.second;
                    c->headers_.emplace_back(std::move(k), std::move(v));
                }
                if (!oom) {
                    for (const auto &okv : options_) {
                        MimeOptionVal ov{};
                        if (!tt::try_str_reserve(ov.str, okv.second.str.size()) ||
                            !tt::try_str_reserve(ov.wstr, okv.second.wstr.size())) {
                            oom = true;
                            break;
                        }
                        ov.pv = okv.second.pv;
                        ov.str = okv.second.str;
                        ov.wstr = okv.second.wstr;
                        ov.has_str = okv.second.has_str;
                        if (!tt::try_hash_insert_probe(c->options_)) { oom = true; break; }
                        c->options_.emplace(okv.first, std::move(ov));
                    }
                }
                if (!oom) {
                    c->src_stream_ = src_stream_;
                    c->encoding_ = encoding_;
                    c->charset_ = charset_;
                    c->offsets_ = offsets_;
                    c->has_offsets_ = has_offsets_;
                    c->dirty_ = dirty_;
                    c->has_data_ = has_data_;
                    c->is_attachment_ = is_attachment_;
                }
            }
        }
        if (oom) { c->Release(); return E_OUTOFMEMORY; }
        if (!p4_poke_ptr(pp, static_cast<IMimePropertySet_sat *>(c))) {
            c->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI SetOption(DWORD oid, const void *pValue) override {
        return mime_set_option(mu_, options_, oid, pValue);
    }
    HRESULT WINAPI GetOption(DWORD oid, void *pValue) override {
        return mime_get_option(mu_, options_, oid, pValue);
    }
    HRESULT WINAPI EnumProps(DWORD, void **pp) override {
        if (!pp || !tt::com_clear(pp)) return E_INVALIDARG;
        std::vector<std::pair<std::string, DWORD>> snap;
        {
            tt::SysvScopedLock lk2(mu_);
            if (!tt::try_vec_grow(snap, headers_.size())) return E_OUTOFMEMORY;
            for (const auto &kv : headers_) {
                std::string k;
                if (!tt::try_str_reserve(k, kv.first.size())) return E_OUTOFMEMORY;
                k = kv.first;
                snap.emplace_back(std::move(k), mime_name_to_pid(kv.first.c_str()));
            }
        }
        auto *en = new (std::nothrow) MimeEnumPropertiesImpl(std::move(snap));
        if (!en) return E_OUTOFMEMORY;
        if (!p4_poke_ptr(pp, static_cast<IMimeEnumProperties_sat *>(en))) {
            en->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    /* IMimeBody */
    HRESULT WINAPI IsType(DWORD bodytype) override {
        tt::ScopedLock lk2(mu_);
        bool hd = has_data_;
        bool att = is_attachment_;
        lk2.unlock();
        if (bodytype == 2 /* IBT_EMPTY */) return hd ? S_FALSE : S_OK;
        if (bodytype == 1 /* IBT_ATTACHMENT */) return att ? S_OK : S_FALSE;
        return S_FALSE;
    }
    HRESULT WINAPI SetDisplayName(LPCSTR) override { return S_OK; }
    HRESULT WINAPI GetDisplayName(LPSTR *p) override {
        if (p && !tt::com_clear(p)) return E_POINTER;
        return MIME_E_NO_DATA_;
    }
    HRESULT WINAPI GetOffsets(BODYOFFSETS_ *pOffsets) override {
        if (!pOffsets || !tt_mem_writable(pOffsets, sizeof(BODYOFFSETS_))) return E_INVALIDARG;
        tt::SysvScopedLock lk2(mu_);
        bool ok = has_offsets_;
        BODYOFFSETS_ off = offsets_;
        lk2.unlock();
        if (!ok) { (void)tt_poke_zero(pOffsets, sizeof(*pOffsets)); return MIME_E_NO_DATA_; }
        return tt_poke_copy(pOffsets, &off, sizeof(off)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetCurrentEncoding(DWORD *piet) override {
        if (!piet || !tt_mem_writable(piet, sizeof(DWORD))) return E_INVALIDARG;
        tt::ScopedLock lk2(mu_); DWORD enc = encoding_; lk2.unlock();
        return p4_poke_u32(piet, enc) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI SetCurrentEncoding(DWORD iet) override {
        tt::ScopedLock lk2(mu_); encoding_ = iet; lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI GetEstimatedSize(DWORD, ULONG *pcb) override {
        if (!pcb || !tt_mem_writable(pcb, sizeof(ULONG))) return E_INVALIDARG;
        tt::ScopedLock lk2(mu_); ULONG sz = (ULONG)data_.size(); lk2.unlock();
        return p4_poke_u32(pcb, sz) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetDataHere(DWORD, IStream_sat *) override { return MIME_E_NO_DATA_; }
    HRESULT WINAPI GetData(DWORD ietEncoding, IStream_sat **pp) override {
        if (!tt::com_clear(pp)) return E_INVALIDARG;
        tt::CallRefs refs;
        auto *raw = new (std::nothrow) tt::TryBuf();
        if (!raw) return E_OUTOFMEMORY;
        refs.hold(raw, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
        tt::ComBoxNode<IStream_sat> *src_node = nullptr;
        DWORD cur_enc = 4;
        bool hd = false;
        bool copy_ok = true;
        tt::SysvScopedLock lk2(mu_);
        src_node = src_stream_.node();
        if (src_node) src_node->pin();
        if (!src_node || !src_node->ptr) copy_ok = raw->append(data_.data(), data_.size());
        cur_enc = encoding_;
        hd = has_data_;
        lk2.unlock();
        if (src_node) refs.hold(src_node, [](void *p) { if (!tt_unwind_ending) static_cast<tt::ComBoxNode<IStream_sat> *>(p)->release(); });
        if (!copy_ok) return E_OUTOFMEMORY;
        IStream_sat *src = src_node ? src_node->ptr : nullptr;
        if (!hd && !src) return MIME_E_NO_DATA_;
        if (src && (ietEncoding == cur_enc || ietEncoding == 10 /* IET_CURRENT */)) {
            if (!tt_probe_com_slots(src, { 12 }, true)) return E_POINTER;
            STATSTG_SAT st{};
            uint64_t sz = 0;
            if (SUCCEEDED(tt_istream_stat(src, &st, sizeof(st), 1 /* STATFLAG_NONAME */, true))) sz = st.cbSize;
            uint64_t end_pos = 0;
            if (sz == 0) {
                if (!tt_probe_com_slots(src, { 5 }, true)) return E_POINTER;
                if (SUCCEEDED(tt_istream_seek(src, 0, 2 /* STREAM_SEEK_END */, &end_pos, true))) sz = end_pos;
            }
            auto *sub = MimeSubStreamImpl::create(src, sz);
            if (!sub) return E_OUTOFMEMORY;
            if (!p4_poke_ptr(pp, static_cast<IStream_sat *>(sub))) { sub->Release(); return E_INVALIDARG; }
            return S_OK;
        }
        if (src) {
            if (!tt_probe_com_slots(src, { 3, 5 }, true)) return E_POINTER;
            (void)tt_istream_seek(src, 0, 0, nullptr, true);
            HRESULT hr = tt_istream_read_all(src, *raw);
            if (FAILED(hr)) return hr;
        }
        auto *vs = new (std::nothrow) VirtualStreamImpl();
        if (!vs) return E_OUTOFMEMORY;
        if ((!src && (ietEncoding == cur_enc || ietEncoding == 10 /* IET_CURRENT */)) ||
            (cur_enc != 1 /* IET_BASE64 */ && cur_enc != 3 /* IET_QP */ && ietEncoding != 1 /* IET_BASE64 */)) {
            if (!vs->buf_.copy_bytes(raw->data(), raw->size())) { vs->Release(); return E_OUTOFMEMORY; }
        } else {
            const uint8_t *rp = reinterpret_cast<const uint8_t *>(raw->data());
            std::vector<uint8_t> decoded;
            const uint8_t *src_p = rp;
            size_t src_n = raw->size();
            if (cur_enc == 1 /* IET_BASE64 */) {
                if (!mime_decode_base64(rp, raw->size(), decoded)) { vs->Release(); return E_OUTOFMEMORY; }
                src_p = decoded.data(); src_n = decoded.size();
            } else if (cur_enc == 3 /* IET_QP */) {
                if (!mime_decode_qp(rp, raw->size(), decoded)) { vs->Release(); return E_OUTOFMEMORY; }
                src_p = decoded.data(); src_n = decoded.size();
            }
            if (ietEncoding == 1 /* IET_BASE64 */) {
                std::string enc;
                if (!mime_encode_base64(src_p, src_n, enc)) { vs->Release(); return E_OUTOFMEMORY; }
                if (!vs->buf_.copy_bytes(enc.data(), enc.size())) { vs->Release(); return E_OUTOFMEMORY; }
            } else {
                if (!vs->buf_.copy_bytes(src_p, src_n)) { vs->Release(); return E_OUTOFMEMORY; }
            }
        }
        vs->body_ = true;
        if (!p4_poke_ptr(pp, static_cast<IStream_sat *>(vs))) { vs->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI SetData(DWORD ietEncoding, LPCSTR pszPriType, LPCSTR pszSubType, const GUID &riid, LPVOID pvObject) override {
        if (!pvObject) return E_INVALIDARG;
        const GUID *piid = tt_refiid_ptr(riid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        struct SetDataArgs { std::string pri, sub; };
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        auto *args = new (std::nothrow) SetDataArgs();
        if (!args) return E_OUTOFMEMORY;
        refs.hold(args, [](void *p) { delete static_cast<SetDataArgs *>(p); });
        bool oom = false;
        if (pszPriType && !tt_peek_guest_astr(pszPriType, args->pri, false, &oom))
            return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (pszSubType && !tt_peek_guest_astr(pszSubType, args->sub, false, &oom))
            return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (!(*piid == IID_IStream_)) return E_NOINTERFACE;
        auto *s = static_cast<IStream_sat *>(pvObject);
        if (!tt_probe_com_slots(s, {3, 5, 12}, true)) return E_INVALIDARG; /* Read, Seek, Stat */
        tt::ComBoxNode<IStream_sat> *new_node = tt::ComBoxNode<IStream_sat>::retain(s);
        if (!new_node) return E_OUTOFMEMORY;
        tt::ComBox<IStream_sat> new_stm(new_node);
        tt::ComBox<IStream_sat> old_stm;
        tt::SysvScopedLock lk2(mu_);
        encoding_ = ietEncoding;
        if (pszPriType) pri_type_ = std::move(args->pri);
        if (pszSubType) sub_type_ = std::move(args->sub);
        old_stm = std::move(src_stream_);
        src_stream_ = std::move(new_stm);
        data_.clear();
        has_data_ = true;
        dirty_ = true;
        lk2.unlock();
        old_stm.reset();
        return S_OK;
    }
    HRESULT WINAPI EmptyData() override {
        tt::ComBox<IStream_sat> old;
        tt::ScopedLock lk2(mu_); data_.clear(); old = std::move(src_stream_); has_data_ = false; lk2.unlock();
        old.reset();
        return S_OK;
    }
    HRESULT WINAPI CopyTo(void *pBody) override {
        if (!pBody || !tt_probe_com_iface(pBody, 39, true)) return E_INVALIDARG;
        if (pBody == static_cast<void *>(this)) return S_OK;
        tt::CallRefs refs; AddRef(); refs.hold(this);
        HRESULT hr = CopyProps(0, nullptr, pBody);
        if (FAILED(hr)) return hr;
        bool has_d = false;
        DWORD enc = 4;
        char *g_pri = nullptr, *g_sub = nullptr;
        {
            std::string pri, sub;
            tt::SysvScopedLock lk2(mu_);
            has_d = has_data_;
            enc = encoding_;
            pri = pri_type_;
            sub = sub_type_;
            lk2.unlock();
            if (has_d) {
                if (!pri.empty()) { g_pri = sat_guest_strdup_a(refs, pri); if (!g_pri) return E_OUTOFMEMORY; }
                if (!sub.empty()) { g_sub = sat_guest_strdup_a(refs, sub); if (!g_sub) return E_OUTOFMEMORY; }
            }
        }
        auto *dst = static_cast<IMimeBody_sat *>(pBody);
        if (has_d) {
            IStream_sat *stm = nullptr;
            hr = GetData(enc, &stm);
            if (FAILED(hr)) return hr;
            refs.hold(stm);
            auto *g_iid = static_cast<GUID *>(tt_heap_alloc(sizeof(GUID), false));
            if (!g_iid) return E_OUTOFMEMORY;
            *g_iid = IID_IStream_;
            refs.hold(g_iid, tt_heap_free);
            {
                tt::AppCall app;
                hr = dst->SetData(enc, g_pri, g_sub, *g_iid, stm);
            }
            return hr;
        }
        { tt::AppCall app; hr = dst->EmptyData(); }
        return hr;
    }
    HRESULT WINAPI GetTransmitInfo(void *pTransmitInfo) override {
        if (!pTransmitInfo || !tt_mem_writable(pTransmitInfo, sizeof(MIMETRANSMITINFO_))) return E_INVALIDARG;
        MIMETRANSMITINFO_ ti{};
        tt::SysvScopedLock lk2(mu_);
        ti.hCharset = charset_ ? charset_ : (HANDLE)(uintptr_t)g_default_charset_handle.load();
        ti.ietCurrent = encoding_;
        lk2.unlock();
        return tt_poke_copy(pTransmitInfo, &ti, sizeof(ti)) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI SaveToFile(DWORD ietEncoding, LPCSTR pszFilePath) override {
        if (!pszFilePath) return E_INVALIDARG;
        size_t len = 0;
        if (!sat_peek_len_a(pszFilePath, &len) || len == 0) return E_INVALIDARG;
        tt::CallRefs refs;
        AddRef();
        refs.hold(this);
        struct MimeSaveCtx {
            std::string path;
            std::u16string wpath;
            std::string local_unix;
            std::string beside;
            int lfd = -1;
            HANDLE hf = INVALID_HANDLE_VALUE;
            bool existed = false;
            bool committed = false;
            ~MimeSaveCtx() {
                if (lfd >= 0) close(lfd);
                if (!committed && !beside.empty()) unlink(beside.c_str());
                if (hf != INVALID_HANDLE_VALUE) {
                    static void *s_close;
                    auto pClose = (BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s_close, "kernel32", "CloseHandle");
                    if (pClose) pClose(hf);
                    if (!committed && !existed && !wpath.empty()) {
                        static void *s_del;
                        auto pDel = (BOOL (WINAPI *)(const WCHAR *))tt_cached_builtin(&s_del, "kernel32", "DeleteFileW");
                        if (pDel) pDel(reinterpret_cast<const WCHAR *>(wpath.c_str()));
                    }
                }
            }
        };
        auto *ctx = new (std::nothrow) MimeSaveCtx();
        if (!ctx) return E_OUTOFMEMORY;
        refs.hold(ctx, [](void *p) { delete static_cast<MimeSaveCtx *>(p); });
        {
            char *tmp = new (std::nothrow) char[len];
            if (!tmp) return E_OUTOFMEMORY;
            if (!tt_probe_peek_copy(tmp, pszFilePath, len)) { delete[] tmp; return E_INVALIDARG; }
            ctx->path.assign(tmp, len);
            delete[] tmp;
        }
        IStream_sat *stm = nullptr;
        HRESULT hr = GetData(ietEncoding, &stm);
        if (FAILED(hr)) return hr;
        refs.hold(stm);
        if (!tt_probe_com_slots(stm, { 3 }, false)) return E_FAIL;

        static constexpr ULONG kChunk = 65536;
        auto *buf = static_cast<uint8_t *>(tt_heap_alloc(kChunk, false));
        if (!buf) return E_OUTOFMEMORY;
        refs.hold(buf, tt_heap_free);

        {
            tt::U16 wp(ctx->path.c_str());
            if (!wp.c_str()) return E_OUTOFMEMORY;
            ctx->wpath.assign(reinterpret_cast<const char16_t *>(wp.c_str()));
        }
        const WCHAR *wp_cstr = reinterpret_cast<const WCHAR *>(ctx->wpath.c_str());
        static void *s_gfa;
        auto pGfa = (DWORD (WINAPI *)(const WCHAR *))tt_cached_builtin(&s_gfa, "kernel32", "GetFileAttributesW");
        DWORD existing_attrs = pGfa ? pGfa(wp_cstr) : 0xFFFFFFFFu;
        bool may_beside = (existing_attrs != 0xFFFFFFFFu) &&
                          !(existing_attrs & (0x1u /* READONLY */ | 0x2u /* HIDDEN */ | 0x4u /* SYSTEM */ | 0x10u /* DIRECTORY */));
        if (may_beside) {
            tt::KeepErrno keep_errno;
            if (char *up = tt_win_to_unix(ctx->path.c_str())) {
                ctx->local_unix = up;
                free(up);
                if (DWORD se = tt_save_share_check(ctx->local_unix.c_str()))
                    return (HRESULT)(0x80070000u | (se & 0xFFFFu));
                ctx->lfd = tt_save_beside(ctx->local_unix, ctx->beside);
            }
        }
        if (ctx->lfd < 0) {
            static void *s_open;
            auto pOpen = (HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE))
                tt_cached_builtin(&s_open, "kernel32", "CreateFileW");
            if (!pOpen) return E_OUTOFMEMORY;
            ctx->hf = pOpen(wp_cstr, 0x40000000u /* GENERIC_WRITE */, 7, nullptr,
                            4 /* OPEN_ALWAYS */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
            if (ctx->hf == INVALID_HANDLE_VALUE) {
                DWORD e = tt_get_last_error();
                return (HRESULT)(0x80070000u | (e & 0xFFFFu));
            }
            ctx->existed = (tt_get_last_error() == 183u /* ERROR_ALREADY_EXISTS */);
        }

        for (;;) {
            size_t got = 0;
            HRESULT rhr = tt_istream_read_exact(stm, buf, kChunk, &got, S_FALSE);
            if (FAILED(rhr)) return rhr;
            if (got > 0) {
                if (ctx->lfd >= 0) {
                    tt::KeepErrno keep_errno;
                    if (!tt_write_all_fd(ctx->lfd, buf, got)) {
                        DWORD e = tt_errno_to_win(errno);
                        return (HRESULT)(0x80070000u | (e & 0xFFFFu));
                    }
                } else {
                    DWORD e = tt_save_write(ctx->hf, (const char *)buf, got, 0);
                    if (e) return (HRESULT)(0x80070000u | (e & 0xFFFFu));
                }
            }
            if (got == 0 || rhr == S_FALSE) break;
        }

        if (ctx->lfd >= 0) {
            tt::KeepErrno keep_errno;
            int se = tt_fd_sync(ctx->lfd, false);
            int cl = tt_fd_close_error(ctx->lfd);
            DWORD ce = se ? tt_errno_to_win(se) : (cl ? tt_errno_to_win(cl) : 0u);
            int fd = ctx->lfd;
            ctx->lfd = -1;
            if (close(fd) != 0 && !ce) ce = tt_errno_to_win(errno);
            if (!ce) ce = tt_save_share_check(ctx->local_unix.c_str());
            if (!ce && rename(ctx->beside.c_str(), ctx->local_unix.c_str()) != 0)
                ce = tt_errno_to_win(errno);
            if (!ce) {
                size_t sl = ctx->local_unix.rfind('/');
                std::string dir = (sl == std::string::npos) ? "." : (sl == 0 ? "/" : ctx->local_unix.substr(0, sl));
                int dfd;
                do dfd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
                while (dfd < 0 && errno == EINTR);
                if (dfd >= 0) {
                    (void)tt_fd_sync(dfd, false);
                    close(dfd);
                }
            }
            if (ce) return (HRESULT)(0x80070000u | (ce & 0xFFFFu));
            ctx->committed = true;
        } else {
            static void *s_type, *s_eof;
            auto pType = (DWORD (WINAPI *)(HANDLE))tt_cached_builtin(&s_type, "kernel32", "GetFileType");
            auto pEof = (BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s_eof, "kernel32", "SetEndOfFile");
            DWORD ce = tt_handle_close_error(ctx->hf);
            if (!ce && pType && pType(ctx->hf) == 1 /* FILE_TYPE_DISK */ && pEof && !pEof(ctx->hf))
                ce = tt_get_last_error();
            if (ce) return (HRESULT)(0x80070000u | (ce & 0xFFFFu));
            ctx->committed = true;
        }
        return S_OK;
    }
    HRESULT WINAPI GetHandle(HANDLE *phBody) override {
        if (!phBody || !tt_mem_writable(phBody, sizeof(HANDLE))) return E_INVALIDARG;
        tt::ScopedLock lk2(mu_);
        HANDLE h = handle_;
        lk2.unlock();
        if (!p4_poke_ptr(phBody, h)) return E_INVALIDARG;
        return h ? S_OK : MIME_E_NO_DATA_;
    }
};

struct THUMBBLOB_SAT {
    ULONG cbSize;
    BYTE *pBlobData;
};

struct ADDRESSPROPS_SAT {
    DWORD dwProps;
    HANDLE hAddress;
    DWORD ietFriendly;
    HANDLE hCharset;
    DWORD dwAdrType;
    LPSTR pszFriendly;
    LPWSTR pwszReserved;
    LPSTR pszEmail;
    DWORD certstate;
    THUMBBLOB_SAT tbSigning;
    THUMBBLOB_SAT tbEncryption;
    DWORD dwCookie;
    DWORD dwReserved1;
    DWORD dwReserved2;
};
static_assert(sizeof(ADDRESSPROPS_SAT) == (TT_64 ? 120 : 64), "ADDRESSPROPS layout");

struct ADDRESSLIST_SAT {
    ULONG cAdrs;
    ADDRESSPROPS_SAT *prgAdr;
};
static_assert(sizeof(ADDRESSLIST_SAT) == (TT_64 ? 16 : 8), "ADDRESSLIST layout");

struct MimeAddressEntry {
    HANDLE handle = nullptr;
    DWORD addrtype = 0;
    DWORD encoding = 4;
    std::string friendly;
    std::string email;
};

static void mime_free_addr_props(ADDRESSPROPS_SAT &ap)
{
    if (ap.pszFriendly) { tt_CoTaskMemFree(ap.pszFriendly); ap.pszFriendly = nullptr; }
    if (ap.pszEmail) { tt_CoTaskMemFree(ap.pszEmail); ap.pszEmail = nullptr; }
}

static HRESULT mime_fill_addr_props(const MimeAddressEntry &e, DWORD want_props, ADDRESSPROPS_SAT *out,
                                    tt::CallRefs *refs = nullptr)
{
    memset(out, 0, sizeof(*out));
    DWORD mask = want_props ? want_props : 0xFFFFFFFFu;
    DWORD got = 0;
    if (mask & 0x00000002u /* IAP_HANDLE */) { out->hAddress = e.handle; got |= 0x00000002u; }
    if (mask & 0x00000004u /* IAP_ADRTYPE */) { out->dwAdrType = e.addrtype; got |= 0x00000004u; }
    if (mask & 0x00000800u /* IAP_ENCODING */) { out->ietFriendly = e.encoding; got |= 0x00000800u; }
    if ((mask & 0x00000008u /* IAP_FRIENDLY */) && !e.friendly.empty()) {
        out->pszFriendly = mime_dup_str(e.friendly);
        if (!out->pszFriendly) return E_OUTOFMEMORY;
        if (refs) refs->hold(out->pszFriendly, p4_cotask_free_cb);
        got |= 0x00000008u;
    }
    if ((mask & 0x00000020u /* IAP_EMAIL */) && !e.email.empty()) {
        out->pszEmail = mime_dup_str(e.email);
        if (!out->pszEmail) {
            if (!refs) mime_free_addr_props(*out);
            return E_OUTOFMEMORY;
        }
        if (refs) refs->hold(out->pszEmail, p4_cotask_free_cb);
        got |= 0x00000020u;
    }
    out->dwProps = got;
    return S_OK;
}

static void mime_parse_rfc822_str(const std::string &s, std::string &friendly, std::string &email)
{
    size_t lt = s.find('<'), gt = s.find('>');
    if (lt != std::string::npos && gt != std::string::npos && gt > lt) {
        friendly = MimeBodyImpl::trim_ws(s.substr(0, lt));
        if (friendly.size() >= 2 && friendly.front() == '"' && friendly.back() == '"')
            friendly = friendly.substr(1, friendly.size() - 2);
        email = MimeBodyImpl::trim_ws(s.substr(lt + 1, gt - lt - 1));
    } else {
        friendly.clear();
        email = MimeBodyImpl::trim_ws(s);
    }
}

struct IMimeEnumAddressTypes_sat : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG cFetch, ADDRESSPROPS_SAT *prgAdr, ULONG *pcFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG cItems) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IMimeEnumAddressTypes_sat **ppEnum) = 0;
    virtual HRESULT WINAPI Count(ULONG *pcItems) = 0;
};

struct MimeEnumAddressTypesImpl final : IMimeEnumAddressTypes_sat {
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<MimeAddressEntry> items_;
    DWORD want_props_ = 0xFFFFFFFFu;
    size_t idx_ = 0;
    explicit MimeEnumAddressTypesImpl(std::vector<MimeAddressEntry> items, DWORD want_props = 0xFFFFFFFFu)
        : items_(std::move(items)), want_props_(want_props) {}
    ~MimeEnumAddressTypesImpl() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        HRESULT err = E_POINTER;
        const GUID *piid = sat_probe_qi(riid, ppv, &err);
        if (!piid) return err;
        if (*piid == IID_IUnknown || *piid == IID_IMimeEnumAddressTypes_)
            return tt::com_publish(ppv, static_cast<IMimeEnumAddressTypes_sat *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = ref_.fetch_sub(1) - 1; if (!r) tt_com_delete_ms(this); return r; }
    static bool try_copy_addr(const MimeAddressEntry &src, MimeAddressEntry &dst) noexcept {
        if (!tt::try_str_reserve(dst.friendly, src.friendly.size()) ||
            !tt::try_str_reserve(dst.email, src.email.size()))
            return false;
        dst.handle = src.handle;
        dst.addrtype = src.addrtype;
        dst.encoding = src.encoding;
        dst.friendly = src.friendly;
        dst.email = src.email;
        return true;
    }
    HRESULT WINAPI Next(ULONG cFetch, ADDRESSPROPS_SAT *prgAdr, ULONG *pcFetched) override {
        if (pcFetched && !tt_mem_writable(pcFetched, sizeof(ULONG))) return E_INVALIDARG;
        if (cFetch > 0 && (!prgAdr || !tt_probe_write_array(prgAdr, cFetch, sizeof(ADDRESSPROPS_SAT))))
            return E_INVALIDARG;
        if (pcFetched && !p4_poke_u32(pcFetched, 0u)) return E_INVALIDARG;
        tt::SelfPin<MimeEnumAddressTypesImpl> self_pin(this);
        tt::BoxVec<MimeAddressEntry> batch;
        tt::BoxVec<ADDRESSPROPS_SAT> built;
        auto *rb = new (std::nothrow) MimeCursorRollback{ &mu_, &idx_, 0, 0 };
        if (!batch.v || !built.v || !rb) { delete rb; return E_OUTOFMEMORY; }
        bool oom = false;
        size_t start = 0, take = 0, end = 0;
        {
            tt::SysvScopedLock lk2(mu_);
            start = idx_;
            size_t avail = idx_ < items_.size() ? (items_.size() - idx_) : 0;
            take = std::min<size_t>(cFetch, avail);
            if (take > 0 && (!tt::try_vec_grow(*batch.v, take) || !tt::try_vec_grow(*built.v, take))) {
                oom = true;
            } else {
                for (size_t i = 0; i < take; i++) {
                    MimeAddressEntry c{};
                    if (!try_copy_addr(items_[idx_ + i], c)) { oom = true; break; }
                    batch.v->push_back(std::move(c));
                }
                if (!oom) {
                    idx_ += take;
                    end = idx_;
                }
            }
        }
        if (oom) { delete rb; return E_OUTOFMEMORY; }
        if (!take) { delete rb; return cFetch == 0 ? S_OK : S_FALSE; }
        rb->start = start;
        rb->end = end;
        tt::CallRefs refs;
        refs.hold(rb, MimeCursorRollback::rollback);
        for (size_t i = 0; i < batch.v->size(); i++) {
            ADDRESSPROPS_SAT ap{};
            HRESULT hr = mime_fill_addr_props((*batch.v)[i], want_props_, &ap, &refs);
            if (FAILED(hr)) return hr;
            built.v->push_back(ap);
        }
        ULONG fetched = (ULONG)built.v->size();
        const size_t copy_bytes = built.v->size() * sizeof(ADDRESSPROPS_SAT);
        bool ok = !pcFetched || p4_poke_u32(pcFetched, fetched);
        bool wrote_out = false;
        if (ok && copy_bytes) {
            wrote_out = true;
            ok = tt_poke_copy(prgAdr, built.v->data(), copy_bytes);
        }
        if (!ok) {
            refs.give(rb);
            MimeCursorRollback::rollback(rb);
            if (wrote_out) tt_poke_zero_rollback(prgAdr, copy_bytes);
            if (pcFetched) (void)p4_poke_u32(pcFetched, 0u);
            return E_INVALIDARG;
        }
        refs.give(rb);
        delete rb;
        for (const auto &a : *built.v) {
            if (a.pszFriendly) refs.give(a.pszFriendly);
            if (a.pszEmail) refs.give(a.pszEmail);
        }
        return built.v->size() == cFetch ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG cItems) override {
        tt::ScopedLock lk2(mu_);
        size_t rem = idx_ < items_.size() ? items_.size() - idx_ : 0;
        HRESULT hr = cItems <= rem ? S_OK : S_FALSE;
        idx_ += std::min<size_t>(cItems, rem);
        lk2.unlock();
        return hr;
    }
    HRESULT WINAPI Reset() override { tt::ScopedLock lk2(mu_); idx_ = 0; lk2.unlock(); return S_OK; }
    HRESULT WINAPI Clone(IMimeEnumAddressTypes_sat **ppEnum) override {
        if (!ppEnum || !tt::com_clear(ppEnum)) return E_INVALIDARG;
        std::vector<MimeAddressEntry> copy;
        size_t cur = 0;
        DWORD wp = 0;
        {
            tt::SysvScopedLock lk2(mu_);
            if (!tt::try_vec_grow(copy, items_.size())) return E_OUTOFMEMORY;
            for (const auto &it : items_) {
                MimeAddressEntry c{};
                if (!try_copy_addr(it, c)) return E_OUTOFMEMORY;
                copy.push_back(std::move(c));
            }
            cur = idx_;
            wp = want_props_;
        }
        auto *c = new (std::nothrow) MimeEnumAddressTypesImpl(std::move(copy), wp);
        if (!c) return E_OUTOFMEMORY;
        c->idx_ = cur;
        if (!p4_poke_ptr(ppEnum, static_cast<IMimeEnumAddressTypes_sat *>(c))) {
            c->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI Count(ULONG *pcItems) override {
        if (!pcItems || !tt_mem_writable(pcItems, sizeof(ULONG))) return E_INVALIDARG;
        tt::ScopedLock lk2(mu_); ULONG n = (ULONG)items_.size(); lk2.unlock();
        return p4_poke_u32(pcItems, n) ? S_OK : E_INVALIDARG;
    }
};

struct IMimeAddressTable_sat : tt::IUnknown {
    virtual HRESULT WINAPI Append(DWORD addrtype, DWORD encoding, LPCSTR friendly, LPCSTR email, HANDLE *address) = 0;
    virtual HRESULT WINAPI Insert(ADDRESSPROPS_SAT *addressprop, HANDLE *address) = 0;
    virtual HRESULT WINAPI SetProps(HANDLE address, ADDRESSPROPS_SAT *addressprop) = 0;
    virtual HRESULT WINAPI GetProps(HANDLE address, ADDRESSPROPS_SAT *addressprop) = 0;
    virtual HRESULT WINAPI GetSender(ADDRESSPROPS_SAT *addressprop) = 0;
    virtual HRESULT WINAPI CountTypes(DWORD addrtype, ULONG *count) = 0;
    virtual HRESULT WINAPI GetTypes(DWORD addrtype, DWORD dwProps, ADDRESSLIST_SAT *list) = 0;
    virtual HRESULT WINAPI EnumTypes(DWORD addrtype, DWORD props, void **types) = 0;
    virtual HRESULT WINAPI Delete(HANDLE hAddress) = 0;
    virtual HRESULT WINAPI DeleteTypes(DWORD addrtype) = 0;
    virtual HRESULT WINAPI GetFormat(DWORD addrtype, DWORD addrformat, LPSTR *format) = 0;
    virtual HRESULT WINAPI AppendRfc822(DWORD addrtype, DWORD encoding, LPCSTR rfcaddr) = 0;
    virtual HRESULT WINAPI ParseRfc822(DWORD addrtype, DWORD encoding, LPCSTR rfcaddr, ADDRESSLIST_SAT *list) = 0;
    virtual HRESULT WINAPI Clone(void **table) = 0;
    virtual HRESULT WINAPI BindToObject(const GUID &riid, void **obj) = 0;
};

struct MimeAddressTableImpl final : IMimeAddressTable_sat {
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<MimeAddressEntry> entries_;
    uintptr_t next_h_ = 1;
    ~MimeAddressTableImpl() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        HRESULT err = E_POINTER;
        const GUID *piid = sat_probe_qi(riid, ppv, &err);
        if (!piid) return err;
        if (*piid == IID_IUnknown || *piid == IID_IMimeAddressTable_)
            return tt::com_publish(ppv, static_cast<IMimeAddressTable_sat *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = ref_.fetch_sub(1) - 1; if (!r) tt_com_delete_ms(this); return r; }
    HRESULT WINAPI Append(DWORD addrtype, DWORD encoding, LPCSTR friendly, LPCSTR email, HANDLE *address) override {
        if (address && !tt_mem_writable(address, sizeof(HANDLE))) return E_INVALIDARG;
        std::string sf, se;
        bool oom = false;
        if (friendly && !tt_peek_guest_astr(friendly, sf, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (email && !tt_peek_guest_astr(email, se, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (sf.empty() && se.empty()) return E_INVALIDARG;
        tt::SysvScopedLock lk2(mu_);
        if (!tt::try_vec_grow(entries_, entries_.size() + 1u)) { lk2.unlock(); return E_OUTOFMEMORY; }
        HANDLE h = (HANDLE)(next_h_++);
        entries_.push_back({ h, addrtype, encoding, std::move(sf), std::move(se) });
        lk2.unlock();
        if (address && !p4_poke_ptr(address, h)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI Insert(ADDRESSPROPS_SAT *p, HANDLE *address) override {
        ADDRESSPROPS_SAT in{};
        if (!p || !tt_peek_copy(&in, p, sizeof(in))) return E_INVALIDARG;
        if (address && !tt_mem_writable(address, sizeof(HANDLE))) return E_INVALIDARG;
        std::string sf, se;
        bool oom = false;
        if ((in.dwProps & 0x08u) && in.pszFriendly && !tt_peek_guest_astr(in.pszFriendly, sf, false, &oom))
            return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if ((in.dwProps & 0x20u) && in.pszEmail && !tt_peek_guest_astr(in.pszEmail, se, false, &oom))
            return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        DWORD at = (in.dwProps & 0x04u) ? in.dwAdrType : 1u;
        DWORD enc = (in.dwProps & 0x800u) ? in.ietFriendly : 4u;
        tt::SysvScopedLock lk2(mu_);
        if (!tt::try_vec_grow(entries_, entries_.size() + 1u)) { lk2.unlock(); return E_OUTOFMEMORY; }
        HANDLE h = (HANDLE)(next_h_++);
        entries_.push_back({ h, at, enc, std::move(sf), std::move(se) });
        lk2.unlock();
        if (address && !p4_poke_ptr(address, h)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI SetProps(HANDLE h, ADDRESSPROPS_SAT *p) override {
        ADDRESSPROPS_SAT in{};
        if (!p || !tt_peek_copy(&in, p, sizeof(in))) return E_INVALIDARG;
        std::string sf, se;
        bool set_f = (in.dwProps & 0x08u) != 0;
        bool set_e = (in.dwProps & 0x20u) != 0;
        bool oom = false;
        if (set_f && in.pszFriendly && !tt_peek_guest_astr(in.pszFriendly, sf, false, &oom))
            return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (set_e && in.pszEmail && !tt_peek_guest_astr(in.pszEmail, se, false, &oom))
            return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        tt::SysvScopedLock lk2(mu_);
        bool ok = false;
        for (auto &e : entries_) {
            if (e.handle == h) {
                if (in.dwProps & 0x04u) e.addrtype = in.dwAdrType;
                if (in.dwProps & 0x800u) e.encoding = in.ietFriendly;
                if (set_f) e.friendly = std::move(sf);
                if (set_e) e.email = std::move(se);
                ok = true;
                break;
            }
        }
        lk2.unlock();
        return ok ? S_OK : MIME_E_NOT_FOUND_;
    }
    HRESULT WINAPI GetProps(HANDLE h, ADDRESSPROPS_SAT *p) override {
        if (!p || !tt_mem_readable(p, sizeof(ADDRESSPROPS_SAT)) || !tt_mem_writable(p, sizeof(ADDRESSPROPS_SAT)))
            return E_INVALIDARG;
        DWORD want = 0;
        if (!tt_peek_copy(&want, &p->dwProps, sizeof(want))) return E_INVALIDARG;
        MimeAddressEntry found;
        bool ok = false;
        tt::SysvScopedLock lk2(mu_);
        for (const auto &e : entries_) {
            if (e.handle == h) {
                if (!MimeEnumAddressTypesImpl::try_copy_addr(e, found)) { lk2.unlock(); return E_OUTOFMEMORY; }
                ok = true;
                break;
            }
        }
        lk2.unlock();
        if (!ok) return MIME_E_NOT_FOUND_;
        ADDRESSPROPS_SAT out{};
        HRESULT hr = mime_fill_addr_props(found, want, &out);
        if (FAILED(hr)) return hr;
        if (!tt_poke_copy(p, &out, sizeof(out))) { mime_free_addr_props(out); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI GetSender(ADDRESSPROPS_SAT *p) override {
        if (!p || !tt_mem_readable(p, sizeof(ADDRESSPROPS_SAT)) || !tt_mem_writable(p, sizeof(ADDRESSPROPS_SAT)))
            return E_INVALIDARG;
        DWORD want = 0;
        if (!tt_peek_copy(&want, &p->dwProps, sizeof(want))) return E_INVALIDARG;
        MimeAddressEntry found;
        bool ok = false;
        tt::SysvScopedLock lk2(mu_);
        for (const auto &e : entries_) {
            if (e.addrtype & 3u) {
                if (!MimeEnumAddressTypesImpl::try_copy_addr(e, found)) { lk2.unlock(); return E_OUTOFMEMORY; }
                ok = true;
                break;
            }
        }
        lk2.unlock();
        if (!ok) return MIME_E_NOT_FOUND_;
        ADDRESSPROPS_SAT out{};
        HRESULT hr = mime_fill_addr_props(found, want, &out);
        if (FAILED(hr)) return hr;
        if (!tt_poke_copy(p, &out, sizeof(out))) { mime_free_addr_props(out); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI CountTypes(DWORD addrtype, ULONG *count) override {
        if (!count || !tt_mem_writable(count, sizeof(ULONG))) return E_INVALIDARG;
        ULONG n = 0;
        tt::ScopedLock lk2(mu_);
        for (const auto &e : entries_) if (addrtype == 0xFFFFFFFFu || (e.addrtype & addrtype)) n++;
        lk2.unlock();
        return p4_poke_u32(count, n) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetTypes(DWORD addrtype, DWORD dwProps, ADDRESSLIST_SAT *list) override {
        ADDRESSLIST_SAT zero{};
        if (!list || !tt_poke_copy(list, &zero, sizeof(zero))) return E_INVALIDARG;
        std::vector<MimeAddressEntry> matched;
        {
            tt::SysvScopedLock lk2(mu_);
            for (const auto &e : entries_) {
                if (addrtype == 0xFFFFFFFFu || (e.addrtype & addrtype)) {
                    MimeAddressEntry c{};
                    if (!MimeEnumAddressTypesImpl::try_copy_addr(e, c) ||
                        !tt::try_vec_grow(matched, matched.size() + 1u))
                        return E_OUTOFMEMORY;
                    matched.push_back(std::move(c));
                }
            }
        }
        if (matched.empty()) return S_OK;
        size_t bytes = 0;
        if (!tt::checked_mul(matched.size(), sizeof(ADDRESSPROPS_SAT), &bytes)) return E_OUTOFMEMORY;
        auto *arr = static_cast<ADDRESSPROPS_SAT *>(tt_CoTaskMemAlloc(bytes));
        if (!arr) return E_OUTOFMEMORY;
        memset(arr, 0, bytes);
        for (size_t i = 0; i < matched.size(); i++) {
            HRESULT hr = mime_fill_addr_props(matched[i], dwProps, &arr[i]);
            if (FAILED(hr)) {
                for (size_t j = 0; j < i; j++) mime_free_addr_props(arr[j]);
                tt_CoTaskMemFree(arr);
                return hr;
            }
        }
        ADDRESSLIST_SAT res{ (ULONG)matched.size(), arr };
        if (!tt_poke_copy(list, &res, sizeof(res))) {
            for (size_t j = 0; j < matched.size(); j++) mime_free_addr_props(arr[j]);
            tt_CoTaskMemFree(arr);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI EnumTypes(DWORD addrtype, DWORD props, void **types) override {
        if (!types || !tt::com_clear(types)) return E_INVALIDARG;
        std::vector<MimeAddressEntry> matched;
        {
            tt::SysvScopedLock lk2(mu_);
            for (const auto &e : entries_) {
                if (addrtype == 0xFFFFFFFFu || (e.addrtype & addrtype)) {
                    MimeAddressEntry c{};
                    if (!MimeEnumAddressTypesImpl::try_copy_addr(e, c) ||
                        !tt::try_vec_grow(matched, matched.size() + 1u))
                        return E_OUTOFMEMORY;
                    matched.push_back(std::move(c));
                }
            }
        }
        auto *en = new (std::nothrow) MimeEnumAddressTypesImpl(std::move(matched), props);
        if (!en) return E_OUTOFMEMORY;
        if (!p4_poke_ptr(types, static_cast<IMimeEnumAddressTypes_sat *>(en))) {
            en->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI Delete(HANDLE h) override {
        tt::SysvScopedLock lk2(mu_);
        size_t before = entries_.size();
        entries_.erase(std::remove_if(entries_.begin(), entries_.end(),
            [h](const MimeAddressEntry &e) { return e.handle == h; }), entries_.end());
        bool removed = entries_.size() < before;
        lk2.unlock();
        return removed ? S_OK : MIME_E_NOT_FOUND_;
    }
    HRESULT WINAPI DeleteTypes(DWORD addrtype) override {
        tt::SysvScopedLock lk2(mu_);
        entries_.erase(std::remove_if(entries_.begin(), entries_.end(),
            [addrtype](const MimeAddressEntry &e) { return addrtype == 0xFFFFFFFFu || (e.addrtype & addrtype) != 0; }),
            entries_.end());
        lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI GetFormat(DWORD addrtype, DWORD, LPSTR *format) override {
        if (!format || !tt::com_clear(format)) return E_INVALIDARG;
        std::string out;
        {
            tt::SysvScopedLock lk2(mu_);
            size_t need = 0;
            bool any = false;
            for (const auto &e : entries_) {
                if (addrtype != 0xFFFFFFFFu && !(e.addrtype & addrtype)) continue;
                size_t add = (!e.friendly.empty() && !e.email.empty())
                    ? (e.friendly.size() + e.email.size() + 5u)
                    : (!e.email.empty() ? e.email.size() : e.friendly.size());
                if ((any && __builtin_add_overflow(need, (size_t)2u, &need)) ||
                    __builtin_add_overflow(need, add, &need))
                    return E_OUTOFMEMORY;
                any = true;
            }
            if (need > 0 && !tt::try_str_reserve(out, need)) return E_OUTOFMEMORY;
            for (const auto &e : entries_) {
                if (addrtype != 0xFFFFFFFFu && !(e.addrtype & addrtype)) continue;
                if (!out.empty()) out.append(", ");
                if (!e.friendly.empty() && !e.email.empty()) {
                    out.push_back('"'); out.append(e.friendly); out.append("\" <");
                    out.append(e.email); out.push_back('>');
                } else {
                    out.append(!e.email.empty() ? e.email : e.friendly);
                }
            }
        }
        if (out.empty()) return MIME_E_NO_DATA_;
        char *dup = mime_dup_str(out);
        if (!dup) return E_OUTOFMEMORY;
        if (!p4_poke_ptr(format, dup)) {
            tt_CoTaskMemFree(dup);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI AppendRfc822(DWORD addrtype, DWORD encoding, LPCSTR rfcaddr) override {
        std::string raw;
        bool oom = false;
        if (!rfcaddr || !tt_peek_guest_astr(rfcaddr, raw, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (raw.empty()) return E_INVALIDARG;
        std::string friendly, email;
        mime_parse_rfc822_str(raw, friendly, email);
        return Append(addrtype, encoding, friendly.empty() ? nullptr : friendly.c_str(), email.c_str(), nullptr);
    }
    HRESULT WINAPI ParseRfc822(DWORD addrtype, DWORD encoding, LPCSTR rfcaddr, ADDRESSLIST_SAT *list) override {
        ADDRESSLIST_SAT zero{};
        if (!list || !tt_poke_copy(list, &zero, sizeof(zero))) return E_INVALIDARG;
        std::string raw;
        bool oom = false;
        if (!rfcaddr || !tt_peek_guest_astr(rfcaddr, raw, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (raw.empty()) return E_INVALIDARG;
        std::string friendly, email;
        mime_parse_rfc822_str(raw, friendly, email);
        if (friendly.empty() && email.empty()) return E_INVALIDARG;
        MimeAddressEntry e{ nullptr, addrtype, encoding, std::move(friendly), std::move(email) };
        auto *arr = static_cast<ADDRESSPROPS_SAT *>(tt_CoTaskMemAlloc(sizeof(ADDRESSPROPS_SAT)));
        if (!arr) return E_OUTOFMEMORY;
        HRESULT hr = mime_fill_addr_props(e, 0xFFFFFFFFu, arr);
        if (FAILED(hr)) { tt_CoTaskMemFree(arr); return hr; }
        ADDRESSLIST_SAT res{ 1, arr };
        if (!tt_poke_copy(list, &res, sizeof(res))) {
            mime_free_addr_props(arr[0]);
            tt_CoTaskMemFree(arr);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI Clone(void **table) override {
        if (!table || !tt::com_clear(table)) return E_INVALIDARG;
        auto *c = new (std::nothrow) MimeAddressTableImpl();
        if (!c) return E_OUTOFMEMORY;
        tt::SysvScopedLock lk2(mu_);
        c->entries_ = entries_;
        c->next_h_ = next_h_;
        lk2.unlock();
        if (!p4_poke_ptr(table, static_cast<IMimeAddressTable_sat *>(c))) {
            c->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI BindToObject(const GUID &riid, void **obj) override { return QueryInterface(riid, obj); }
};

struct IMimeEnumMessageParts_sat : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG cParts, tt::IUnknown **prgpMessage, ULONG *pcFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG cParts) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IMimeEnumMessageParts_sat **ppEnum) = 0;
    virtual HRESULT WINAPI Count(ULONG *pcParts) = 0;
};

struct MimeEnumMessagePartsImpl final : IMimeEnumMessageParts_sat {
    using PartNode = tt::ComBoxNode<tt::IUnknown>;
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<PartNode *> items_;
    size_t idx_ = 0;
    MimeEnumMessagePartsImpl() = default;
    ~MimeEnumMessagePartsImpl() { pthread_mutex_destroy(&mu_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p) {
        auto *self = static_cast<MimeEnumMessagePartsImpl *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->items_.empty()) {
            tt::UnwindUndo retry(self, destroy, false, true);
            while (!self->items_.empty()) {
                PartNode *n = self->items_.back();
                self->items_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (n) n->release();
            }
            retry.end();
        }
        delete self;
    }
    static WINAPI [[gnu::noinline, gnu::cold]] void destroy_ms(MimeEnumMessagePartsImpl *self) { destroy(self); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        HRESULT err = E_POINTER;
        const GUID *piid = sat_probe_qi(riid, ppv, &err);
        if (!piid) return err;
        if (*piid == IID_IUnknown || *piid == IID_IMimeEnumMessageParts_)
            return tt::com_publish(ppv, static_cast<IMimeEnumMessageParts_sat *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = ref_.fetch_sub(1) - 1; if (!r) destroy_ms(this); return r; }
    HRESULT WINAPI Next(ULONG cParts, tt::IUnknown **prgpMessage, ULONG *pcFetched) override {
        if (pcFetched && !tt_mem_writable(pcFetched, sizeof(ULONG))) return E_INVALIDARG;
        if (cParts > 0 && (!prgpMessage || !tt_probe_write_array(prgpMessage, cParts, sizeof(tt::IUnknown *))))
            return E_INVALIDARG;
        if (pcFetched && !p4_poke_u32(pcFetched, 0u)) return E_INVALIDARG;
        tt::SelfPin<MimeEnumMessagePartsImpl> self_pin(this);
        tt::BoxVec<tt::ComBox<tt::IUnknown>> batch;
        tt::BoxVec<tt::IUnknown *> out_ptrs;
        auto *rb = new (std::nothrow) MimeCursorRollback{ &mu_, &idx_, 0, 0 };
        if (!batch.v || !out_ptrs.v || !rb) { delete rb; return E_OUTOFMEMORY; }
        bool oom = false;
        size_t start = 0, take = 0, end = 0;
        {
            tt::SysvScopedLock lk2(mu_);
            start = idx_;
            size_t avail = idx_ < items_.size() ? items_.size() - idx_ : 0;
            take = std::min<size_t>(cParts, avail);
            if (take && (!tt::try_vec_grow(*batch.v, take) || !tt::try_vec_grow(*out_ptrs.v, take))) {
                oom = true;
            } else {
                for (size_t i = 0; i < take; i++) {
                    PartNode *n = items_[idx_++];
                    if (n) n->pin();
                    batch.v->emplace_back(n);
                }
                end = idx_;
            }
        }
        if (oom) { delete rb; return E_OUTOFMEMORY; }
        if (!take) { delete rb; return cParts == 0 ? S_OK : S_FALSE; }
        rb->start = start;
        rb->end = end;
        tt::CallRefs refs;
        refs.hold(rb, MimeCursorRollback::rollback);
        for (size_t i = 0; i < batch.v->size(); i++) {
            tt::IUnknown *u = (*batch.v)[i].get();
            if (u) {
                if (!tt::com_addref_safe(u)) return E_FAIL;
                refs.hold(u, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            }
            out_ptrs.v->push_back(u);
        }
        tt::BoxVec<tt::ComBox<tt::IUnknown>>::drain(batch.v);
        ULONG fetched = (ULONG)out_ptrs.v->size();
        const size_t copy_bytes = out_ptrs.v->size() * sizeof(tt::IUnknown *);
        bool ok = !pcFetched || p4_poke_u32(pcFetched, fetched);
        bool wrote_out = false;
        if (ok && copy_bytes) {
            wrote_out = true;
            ok = tt_poke_copy(prgpMessage, out_ptrs.v->data(), copy_bytes);
        }
        if (!ok) {
            refs.give(rb);
            MimeCursorRollback::rollback(rb);
            if (wrote_out) tt_poke_zero_rollback(prgpMessage, copy_bytes);
            if (pcFetched) (void)p4_poke_u32(pcFetched, 0u);
            return E_INVALIDARG;
        }
        refs.give(rb);
        delete rb;
        for (tt::IUnknown *u : *out_ptrs.v) {
            if (u) refs.give(u);
        }
        return fetched == cParts ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG cParts) override {
        tt::ScopedLock lk2(mu_);
        size_t rem = idx_ < items_.size() ? items_.size() - idx_ : 0;
        HRESULT hr = cParts <= rem ? S_OK : S_FALSE;
        idx_ += std::min<size_t>(cParts, rem);
        lk2.unlock();
        return hr;
    }
    HRESULT WINAPI Reset() override { tt::ScopedLock lk2(mu_); idx_ = 0; lk2.unlock(); return S_OK; }
    HRESULT WINAPI Clone(IMimeEnumMessageParts_sat **ppEnum) override {
        if (!ppEnum || !tt::com_clear(ppEnum)) return E_INVALIDARG;
        tt::SelfPin<MimeEnumMessagePartsImpl> self_pin(this);
        tt::BoxVec<tt::ComBox<tt::IUnknown>> snap;
        if (!snap.v) return E_OUTOFMEMORY;
        size_t cur = 0;
        bool oom = false;
        {
            tt::SysvScopedLock lk2(mu_);
            if (!tt::try_vec_grow(*snap.v, items_.size())) {
                oom = true;
            } else {
                for (PartNode *n : items_) {
                    if (n) n->pin();
                    snap.v->emplace_back(n);
                }
                cur = idx_;
            }
        }
        if (oom) return E_OUTOFMEMORY;
        tt::BoxVec<tt::ComBox<tt::IUnknown>> copy;
        if (!copy.v || !tt::try_vec_grow(*copy.v, snap.v->size())) return E_OUTOFMEMORY;
        for (auto &box : *snap.v) {
            tt::IUnknown *p = box.get();
            if (p) {
                if (!tt::com_addref_safe(p)) return E_FAIL;
                PartNode *n = PartNode::adopt(p);
                if (!n) return E_OUTOFMEMORY;
                copy.v->emplace_back(n);
            }
        }
        tt::BoxVec<tt::ComBox<tt::IUnknown>>::drain(snap.v);
        auto *c = new (std::nothrow) MimeEnumMessagePartsImpl();
        if (!c) return E_OUTOFMEMORY;
        if (!tt::try_vec_grow(c->items_, copy.v->size())) { c->Release(); return E_OUTOFMEMORY; }
        for (auto &box : *copy.v) c->items_.push_back(box.detach());
        copy.v->clear();
        c->idx_ = cur;
        if (!p4_poke_ptr(ppEnum, static_cast<IMimeEnumMessageParts_sat *>(c))) {
            c->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI Count(ULONG *pcParts) override {
        if (!pcParts || !tt_mem_writable(pcParts, sizeof(ULONG))) return E_INVALIDARG;
        tt::ScopedLock lk2(mu_); ULONG n = (ULONG)items_.size(); lk2.unlock();
        return p4_poke_u32(pcParts, n) ? S_OK : E_INVALIDARG;
    }
};

struct IMimeMessageParts_sat : tt::IUnknown {
    virtual HRESULT WINAPI CombineParts(void **ppMessage) = 0;
    virtual HRESULT WINAPI AddPart(void *pPart) = 0;
    virtual HRESULT WINAPI SetMaxParts(ULONG cParts) = 0;
    virtual HRESULT WINAPI CountParts(ULONG *pcParts) = 0;
    virtual HRESULT WINAPI EnumParts(void **ppEnum) = 0;
};

struct MimeMessagePartsImpl final : IMimeMessageParts_sat {
    using PartNode = tt::ComBoxNode<tt::IUnknown>;
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<PartNode *> parts_;
    ULONG max_parts_ = 0;
    ~MimeMessagePartsImpl() { pthread_mutex_destroy(&mu_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p) {
        auto *self = static_cast<MimeMessagePartsImpl *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->parts_.empty()) {
            tt::UnwindUndo retry(self, destroy, false, true);
            while (!self->parts_.empty()) {
                PartNode *n = self->parts_.back();
                self->parts_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (n) n->release();
            }
            retry.end();
        }
        delete self;
    }
    static WINAPI [[gnu::noinline, gnu::cold]] void destroy_ms(MimeMessagePartsImpl *self) { destroy(self); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        HRESULT err = E_POINTER;
        const GUID *piid = sat_probe_qi(riid, ppv, &err);
        if (!piid) return err;
        if (*piid == IID_IUnknown || *piid == IID_IMimeMessageParts_)
            return tt::com_publish(ppv, static_cast<IMimeMessageParts_sat *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = ref_.fetch_sub(1) - 1; if (!r) destroy_ms(this); return r; }
    HRESULT WINAPI CombineParts(void **ppMessage) override {
        if (!ppMessage || !tt::com_clear(ppMessage)) return E_INVALIDARG;
        tt::SelfPin<MimeMessagePartsImpl> self_pin(this);
        tt::ComBoxPin<tt::IUnknown> first_pin;
        {
            tt::SysvScopedLock lk2(mu_);
            if (!parts_.empty() && parts_[0]) {
                parts_[0]->pin();
                first_pin.set(parts_[0]);
            }
        }
        if (!first_pin) return MIME_E_NO_DATA_;
        tt::IUnknown *first = first_pin.get();
        tt::CallRefs refs;
        if (!tt::com_addref_safe(first)) return E_FAIL;
        refs.hold(first, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
        first_pin.reset();
        if (!p4_poke_ptr(ppMessage, first)) return E_INVALIDARG;
        refs.give(first);
        return S_OK;
    }
    HRESULT WINAPI AddPart(void *pPart) override {
        if (!pPart) return E_INVALIDARG;
        auto *u = static_cast<tt::IUnknown *>(pPart);
        if (!tt_probe_com_slots(u, {1, 2}, false)) return E_INVALIDARG;
        tt::SelfPin<MimeMessagePartsImpl> self_pin(this);
        if (!tt::com_addref_safe(u)) return E_INVALIDARG;
        tt::ComBoxPin<tt::IUnknown> node(PartNode::adopt(u));
        if (!node) return E_OUTOFMEMORY;
        bool reject = false, oom = false;
        {
            tt::SysvScopedLock lk2(mu_);
            if (max_parts_ > 0 && parts_.size() >= max_parts_) reject = true;
            else if (!tt::try_vec_grow(parts_, parts_.size() + 1)) oom = true;
            else parts_.push_back(node.detach());
        }
        if (reject) return E_FAIL;
        if (oom) return E_OUTOFMEMORY;
        return S_OK;
    }
    HRESULT WINAPI SetMaxParts(ULONG cParts) override {
        tt::ScopedLock lk2(mu_); max_parts_ = cParts; lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI CountParts(ULONG *pcParts) override {
        if (!pcParts || !tt_mem_writable(pcParts, sizeof(ULONG))) return E_INVALIDARG;
        tt::ScopedLock lk2(mu_); ULONG n = (ULONG)parts_.size(); lk2.unlock();
        return p4_poke_u32(pcParts, n) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI EnumParts(void **ppEnum) override {
        if (!ppEnum || !tt::com_clear(ppEnum)) return E_INVALIDARG;
        tt::SelfPin<MimeMessagePartsImpl> self_pin(this);
        tt::BoxVec<tt::ComBox<tt::IUnknown>> snap;
        if (!snap.v) return E_OUTOFMEMORY;
        bool oom = false;
        {
            tt::SysvScopedLock lk2(mu_);
            if (!tt::try_vec_grow(*snap.v, parts_.size())) {
                oom = true;
            } else {
                for (PartNode *n : parts_) {
                    if (n) n->pin();
                    snap.v->emplace_back(n);
                }
            }
        }
        if (oom) return E_OUTOFMEMORY;
        tt::BoxVec<tt::ComBox<tt::IUnknown>> copy;
        if (!copy.v || !tt::try_vec_grow(*copy.v, snap.v->size())) return E_OUTOFMEMORY;
        for (auto &box : *snap.v) {
            tt::IUnknown *p = box.get();
            if (p) {
                if (!tt::com_addref_safe(p)) return E_FAIL;
                PartNode *n = PartNode::adopt(p);
                if (!n) return E_OUTOFMEMORY;
                copy.v->emplace_back(n);
            }
        }
        tt::BoxVec<tt::ComBox<tt::IUnknown>>::drain(snap.v);
        auto *en = new (std::nothrow) MimeEnumMessagePartsImpl();
        if (!en) return E_OUTOFMEMORY;
        if (!tt::try_vec_grow(en->items_, copy.v->size())) { en->Release(); return E_OUTOFMEMORY; }
        for (auto &box : *copy.v) en->items_.push_back(box.detach());
        copy.v->clear();
        if (!p4_poke_ptr(ppEnum, static_cast<IMimeEnumMessageParts_sat *>(en))) {
            en->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
};

static HRESULT mime_create_root_moniker(void **ppMoniker)
{
    if (!ppMoniker || !tt::com_clear(ppMoniker)) return E_INVALIDARG;
    using cum_t = HRESULT (WINAPI *)(void *, const WCHAR *, void **);
    static void *slot = nullptr;
    auto fn = (cum_t)tt_cached_builtin(&slot, "urlmon", "CreateURLMoniker");
    if (!fn) return E_FAIL;
    static const char16_t kUrl[] = u"mhtml:mid://00000001/";
    return fn(nullptr, reinterpret_cast<const WCHAR *>(kUrl), ppMoniker);
}

struct IMimeMessageTree_sat : tt::IUnknown {
    /* IPersist */
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    /* IPersistStreamInit */
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(IStream_sat *pStm) = 0;
    virtual HRESULT WINAPI Save(IStream_sat *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(ULONGLONG *pcbSize) = 0;
    virtual HRESULT WINAPI InitNew() = 0;
    /* IMimeMessageTree (29 methods) */
    virtual HRESULT WINAPI GetMessageSource(IStream_sat **ppStream, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetMessageSize(ULONG *pcbSize, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI LoadOffsetTable(IStream_sat *pStream) = 0;
    virtual HRESULT WINAPI SaveOffsetTable(IStream_sat *pStream, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetFlags(DWORD *pdwFlags) = 0;
    virtual HRESULT WINAPI Commit(DWORD dwFlags) = 0;
    virtual HRESULT WINAPI HandsOffStorage() = 0;
    virtual HRESULT WINAPI BindToObject(HANDLE hBody, const GUID &riid, void **ppvObject) = 0;
    virtual HRESULT WINAPI SaveBody(HANDLE hBody, DWORD dwFlags, IStream_sat *pStream) = 0;
    virtual HRESULT WINAPI InsertBody(DWORD location, HANDLE hPivot, HANDLE *phBody) = 0;
    virtual HRESULT WINAPI GetBody(DWORD location, HANDLE hPivot, HANDLE *phBody) = 0;
    virtual HRESULT WINAPI DeleteBody(HANDLE hBody, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI MoveBody(HANDLE hBody, DWORD location) = 0;
    virtual HRESULT WINAPI CountBodies(HANDLE hParent, BYTE fRecurse, ULONG *pcBodies) = 0;
    virtual HRESULT WINAPI FindFirst(void *pFindBody, HANDLE *phBody) = 0;
    virtual HRESULT WINAPI FindNext(void *pFindBody, HANDLE *phBody) = 0;
    virtual HRESULT WINAPI ResolveURL(HANDLE hRelated, LPCSTR pszBase, LPCSTR pszURL, DWORD dwFlags, HANDLE *phBody) = 0;
    virtual HRESULT WINAPI ToMultipart(HANDLE hBody, LPCSTR pszSubType, HANDLE *phMultipart) = 0;
    virtual HRESULT WINAPI GetBodyOffsets(HANDLE hBody, BODYOFFSETS_ *pOffsets) = 0;
    virtual HRESULT WINAPI GetCharset(HANDLE *phCharset) = 0;
    virtual HRESULT WINAPI SetCharset(HANDLE hCharset, DWORD applytype) = 0;
    virtual HRESULT WINAPI IsBodyType(HANDLE hBody, DWORD bodytype) = 0;
    virtual HRESULT WINAPI IsContentType(HANDLE hBody, LPCSTR pszPriType, LPCSTR pszSubType) = 0;
    virtual HRESULT WINAPI QueryBodyProp(HANDLE hBody, LPCSTR pszName, LPCSTR pszCriteria, BYTE fSubString, BYTE fCaseSensitive) = 0;
    virtual HRESULT WINAPI GetBodyProp(HANDLE hBody, LPCSTR pszName, DWORD dwFlags, void *pValue) = 0;
    virtual HRESULT WINAPI SetBodyProp(HANDLE hBody, LPCSTR pszName, DWORD dwFlags, const void *pValue) = 0;
    virtual HRESULT WINAPI DeleteBodyProp(HANDLE hBody, LPCSTR pszName) = 0;
    virtual HRESULT WINAPI SetOption(DWORD oid, const void *pValue) = 0;
    virtual HRESULT WINAPI GetOption(DWORD oid, void *pValue) = 0;
};

struct IMimeMessage_sat : IMimeMessageTree_sat {
    /* IMimeMessage (18 methods) */
    virtual HRESULT WINAPI CreateWebPage(IStream_sat *pRootStm, void *pOptions, void *pCallback, void **ppMoniker) = 0;
    virtual HRESULT WINAPI GetProp(LPCSTR pszName, DWORD dwFlags, void *pValue) = 0;
    virtual HRESULT WINAPI SetProp(LPCSTR pszName, DWORD dwFlags, const void *pValue) = 0;
    virtual HRESULT WINAPI DeleteProp(LPCSTR pszName) = 0;
    virtual HRESULT WINAPI QueryProp(LPCSTR pszName, LPCSTR pszCriteria, BYTE fSubString, BYTE fCaseSensitive) = 0;
    virtual HRESULT WINAPI GetTextBody(DWORD dwTxtType, DWORD ietEncoding, IStream_sat **pStream, HANDLE *phBody) = 0;
    virtual HRESULT WINAPI SetTextBody(DWORD dwTxtType, DWORD ietEncoding, HANDLE hAlternative, IStream_sat *pStream, HANDLE *phBody) = 0;
    virtual HRESULT WINAPI AttachObject(const GUID &riid, void *pvObject, HANDLE *phBody) = 0;
    virtual HRESULT WINAPI AttachFile(LPCSTR pszFilePath, IStream_sat *pstmFile, HANDLE *phBody) = 0;
    virtual HRESULT WINAPI AttachURL(LPCSTR pszBase, LPCSTR pszURL, DWORD dwFlags, IStream_sat *pstmURL, LPSTR *ppszCIDURL, HANDLE *phBody) = 0;
    virtual HRESULT WINAPI GetAttachments(ULONG *pcAttach, HANDLE **pprghAttach) = 0;
    virtual HRESULT WINAPI GetAddressTable(void **ppTable) = 0;
    virtual HRESULT WINAPI GetSender(void *pAddress) = 0;
    virtual HRESULT WINAPI GetAddressTypes(DWORD dwAdrTypes, DWORD dwProps, void *pList) = 0;
    virtual HRESULT WINAPI GetAddressFormat(DWORD dwAdrTypes, DWORD format, LPSTR *ppszFormat) = 0;
    virtual HRESULT WINAPI EnumAddressTypes(DWORD dwAdrTypes, DWORD dwProps, void **ppEnum) = 0;
    virtual HRESULT WINAPI SplitMessage(ULONG cbMaxPart, void **ppParts) = 0;
    virtual HRESULT WINAPI GetRootMoniker(void **ppMoniker) = 0;
};

struct MimeMessageImpl final : IMimeMessage_sat {
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    tt::TryBuf raw_;
    struct BodyHold {
        MimeBodyImpl *p = nullptr;
        BodyHold() = default;
        BodyHold(std::nullptr_t) {}
        explicit BodyHold(MimeBodyImpl *raw) : p(raw) {}
        BodyHold(const BodyHold &o) : p(o.p) { if (p) p->AddRef(); }
        BodyHold(BodyHold &&o) noexcept : p(o.p) { o.p = nullptr; }
        ~BodyHold() { reset(); }
        BodyHold &operator=(const BodyHold &o) {
            if (p != o.p) { if (o.p) o.p->AddRef(); reset(o.p); }
            return *this;
        }
        BodyHold &operator=(BodyHold &&o) noexcept {
            if (this != &o) { MimeBodyImpl *n = o.p; o.p = nullptr; reset(n); }
            return *this;
        }
        void reset(MimeBodyImpl *raw = nullptr) { MimeBodyImpl *old = p; p = raw; if (old) old->Release(); }
        MimeBodyImpl *get() const { return p; }
        MimeBodyImpl *operator->() const { return p; }
        explicit operator bool() const { return p != nullptr; }
    };
    static BodyHold adopt_body(MimeBodyImpl *b) { return BodyHold(b); }
    std::vector<BodyHold> bodies_;
    std::unordered_map<DWORD, MimeOptionVal> options_;
    uintptr_t next_body_h_ = 2;
    bool dirty_ = false;
    MimeMessageImpl() { InitNew(); }
    ~MimeMessageImpl() {
        bodies_.clear();
        pthread_mutex_destroy(&mu_);
    }
    BodyHold find_body_locked(HANDLE h) const {
        if (bodies_.empty()) return nullptr;
        if (h == (HANDLE)(intptr_t)-1 /* HBODY_ROOT */) return bodies_[0];
        for (const auto &b : bodies_) if (b && b->handle_ == h) return b;
        return nullptr;
    }
    static size_t find_hdr_end(std::string_view s, size_t start, size_t end, size_t *body_start) {
        for (size_t i = start; i < end; i++) {
            if (i + 3 < end && s[i] == '\r' && s[i + 1] == '\n' && s[i + 2] == '\r' && s[i + 3] == '\n') {
                *body_start = i + 4; return i + 2;
            }
            if (i + 1 < end && s[i] == '\n' && s[i + 1] == '\n') {
                *body_start = i + 2; return i + 1;
            }
        }
        *body_start = end; return end;
    }
    void parse_message_bodies(const uint8_t *raw, size_t raw_len, std::vector<BodyHold> &out) {
        std::string_view text(reinterpret_cast<const char *>(raw), raw_len);
        size_t bstart = 0;
        size_t hend = find_hdr_end(text, 0, text.size(), &bstart);
        auto *root = new (std::nothrow) MimeBodyImpl();
        if (!root) return;
        root->handle_ = (HANDLE)(uintptr_t)1;
        root->parse_headers_locked(std::string(text.substr(0, hend)));
        root->offsets_ = { 0, 0, (DWORD)bstart, (DWORD)text.size() };
        root->has_offsets_ = true;
        if (bstart < raw_len) {
            root->data_.assign(raw + bstart, raw + raw_len);
            root->has_data_ = true;
        }
        std::string boundary = root->find_boundary_locked();
        out.push_back(adopt_body(root));
        if (boundary.empty()) return;
        std::string delim = "--" + boundary;
        size_t pos = text.find(delim, bstart);
        while (pos != std::string_view::npos) {
            size_t after = pos + delim.size();
            if (after + 1 < text.size() && text[after] == '-' && text[after + 1] == '-') break;
            size_t hdr_start = after;
            if (hdr_start < text.size() && text[hdr_start] == '\r') hdr_start++;
            if (hdr_start < text.size() && text[hdr_start] == '\n') hdr_start++;
            size_t next = text.find(delim, hdr_start);
            size_t part_end = (next == std::string_view::npos) ? text.size() : next;
            size_t body_end = part_end;
            /* never strip into the opening delimiter's line ending (empty part) */
            if (body_end >= hdr_start + 2 && text[body_end - 2] == '\r' && text[body_end - 1] == '\n') body_end -= 2;
            else if (body_end >= hdr_start + 1 && text[body_end - 1] == '\n') body_end -= 1;
            size_t pbstart = hdr_start;
            size_t phend = find_hdr_end(text, hdr_start, body_end, &pbstart);
            auto *child = new (std::nothrow) MimeBodyImpl();
            if (!child) break;
            child->handle_ = (HANDLE)(uintptr_t)(out.size() + 1);
            child->is_attachment_ = (out.size() > 1);
            child->parse_headers_locked(std::string(text.substr(hdr_start, phend - hdr_start)));
            child->offsets_ = { (DWORD)pos, (DWORD)hdr_start, (DWORD)pbstart, (DWORD)body_end };
            child->has_offsets_ = true;
            if (pbstart < body_end) {
                child->data_.assign(raw + pbstart, raw + body_end);
                child->has_data_ = true;
            }
            out.push_back(adopt_body(child));
            pos = next;
        }
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        HRESULT err = E_POINTER;
        const GUID *piid = sat_probe_qi(riid, ppv, &err);
        if (!piid) return err;
        if (*piid == IID_IUnknown || *piid == IID_IPersist_ || *piid == IID_IPersistStreamInit_ ||
            *piid == IID_IMimeMessage_ || *piid == IID_IMimeMessageTree_)
            return tt::com_publish(ppv, static_cast<IMimeMessage_sat *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = ref_.fetch_sub(1) - 1; if (!r) tt_com_delete_ms(this); return r; }
    HRESULT WINAPI GetClassID(GUID *p) override {
        if (!p || !tt_poke_copy(p, &CLSID_IMimeMessage_, sizeof(GUID))) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI IsDirty() override {
        tt::ScopedLock lk2(mu_); bool d = dirty_; lk2.unlock();
        return d ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Load(IStream_sat *pStm) override {
        if (!sat_stream_vtable_ok(pStm, 3)) return E_INVALIDARG;
        tt::CallRefs refs; AddRef(); refs.hold(this);
        auto *loaded = new (std::nothrow) tt::TryBuf();
        if (!loaded) return E_OUTOFMEMORY;
        refs.hold(loaded, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
        HRESULT hr = tt_istream_read_all(pStm, *loaded);
        if (FAILED(hr)) return hr;
        std::vector<BodyHold> parsed, old_bodies;
        parse_message_bodies(reinterpret_cast<const uint8_t *>(loaded->data()), loaded->size(), parsed);
        tt::SysvScopedLock lk2(mu_);
        raw_ = std::move(*loaded);
        old_bodies.swap(bodies_);
        bodies_ = std::move(parsed);
        dirty_ = false;
        lk2.unlock();
        old_bodies.clear();
        return S_OK;
    }
    HRESULT WINAPI Save(IStream_sat *pStm, BOOL fClearDirty) override {
        if (!sat_stream_vtable_ok(pStm, 4)) return E_INVALIDARG;
        tt::CallRefs refs; AddRef(); refs.hold(this);
        auto *snap = new (std::nothrow) tt::TryBuf();
        if (!snap) return E_OUTOFMEMORY;
        refs.hold(snap, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
        {
            tt::SysvScopedLock lk2(mu_);
            bool ok = snap->append(raw_.data(), raw_.size());
            lk2.unlock();
            if (!ok) return E_OUTOFMEMORY;
        }
        HRESULT hr = S_OK;
        if (snap->size() > 0)
            hr = tt_istream_write_exact(pStm, snap->data(), snap->size());
        if (SUCCEEDED(hr) && fClearDirty) { tt::SysvScopedLock lk2(mu_); dirty_ = false; lk2.unlock(); }
        return hr;
    }
    HRESULT WINAPI GetSizeMax(ULONGLONG *pcbSize) override {
        if (!pcbSize || !tt_mem_writable(pcbSize, sizeof(ULONGLONG))) return E_POINTER;
        tt::ScopedLock lk2(mu_); ULONGLONG sz = raw_.size(); lk2.unlock();
        return p4_poke_u64(pcbSize, sz) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI InitNew() override {
        std::vector<BodyHold> old_bodies, next_bodies;
        auto *root = new (std::nothrow) MimeBodyImpl();
        if (root) {
            root->handle_ = (HANDLE)(uintptr_t)1;
            BodyHold rh = adopt_body(root);
            if (!tt::try_vec_grow(next_bodies, 1)) return E_OUTOFMEMORY;
            next_bodies.push_back(std::move(rh));
        }
        tt::SysvScopedLock lk2(mu_);
        raw_ = tt::TryBuf();
        old_bodies.swap(bodies_);
        bodies_.swap(next_bodies);
        dirty_ = false;
        lk2.unlock();
        old_bodies.clear();
        return S_OK;
    }
    /* IMimeMessageTree */
    HRESULT WINAPI GetMessageSource(IStream_sat **pp, DWORD) override {
        if (pp && !tt::com_clear(pp)) return E_POINTER;
        return MIME_E_NO_DATA_;
    }
    HRESULT WINAPI GetMessageSize(ULONG *p, DWORD) override {
        if (!p || !tt_mem_writable(p, sizeof(ULONG))) return E_INVALIDARG;
        tt::ScopedLock lk2(mu_); ULONG sz = (ULONG)raw_.size(); lk2.unlock();
        return p4_poke_u32(p, sz) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI LoadOffsetTable(IStream_sat *pStm) override {
        if (!sat_stream_vtable_ok(pStm, 3)) return E_INVALIDARG;
        tt::CallRefs refs; AddRef(); refs.hold(this);
        DWORD count = 0;
        HRESULT hr = tt_istream_read_exact(pStm, &count, sizeof(count), nullptr, E_FAIL);
        if (FAILED(hr)) return E_FAIL;
        auto *offs = new (std::nothrow) std::vector<BODYOFFSETS_>();
        if (!offs) return E_OUTOFMEMORY;
        refs.hold(offs, [](void *p) { delete static_cast<std::vector<BODYOFFSETS_> *>(p); });
        for (DWORD i = 0; i < count; i++) {
            BODYOFFSETS_ bo{};
            hr = tt_istream_read_exact(pStm, &bo, sizeof(bo), nullptr, E_FAIL);
            if (FAILED(hr)) return E_FAIL;
            if (!tt::try_vec_grow(*offs, offs->size() + 1)) return E_OUTOFMEMORY;
            offs->push_back(bo);
        }
        tt::SysvScopedLock lk2(mu_);
        for (size_t i = 0; i < offs->size() && i < bodies_.size(); i++) {
            bodies_[i]->offsets_ = (*offs)[i];
            bodies_[i]->has_offsets_ = true;
        }
        lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI SaveOffsetTable(IStream_sat *pStm, DWORD) override {
        if (!sat_stream_vtable_ok(pStm, 4)) return E_INVALIDARG;
        tt::CallRefs refs; AddRef(); refs.hold(this);
        auto *offs = new (std::nothrow) std::vector<BODYOFFSETS_>();
        if (!offs) return E_OUTOFMEMORY;
        refs.hold(offs, [](void *p) { delete static_cast<std::vector<BODYOFFSETS_> *>(p); });
        tt::SysvScopedLock lk2(mu_);
        if (!tt::try_vec_grow(*offs, bodies_.size())) return E_OUTOFMEMORY;
        for (const auto &b : bodies_) offs->push_back(b->offsets_);
        lk2.unlock();
        DWORD count = (DWORD)offs->size();
        HRESULT hr = tt_istream_write_exact(pStm, &count, sizeof(count));
        if (FAILED(hr)) return hr;
        for (const auto &o : *offs) {
            hr = tt_istream_write_exact(pStm, &o, sizeof(BODYOFFSETS_));
            if (FAILED(hr)) return hr;
        }
        return S_OK;
    }
    HRESULT WINAPI GetFlags(DWORD *p) override {
        if (p && !p4_poke_u32(p, 0u)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI Commit(DWORD) override { return S_OK; }
    HRESULT WINAPI HandsOffStorage() override { return S_OK; }
    HRESULT WINAPI BindToObject(HANDLE hBody, const GUID &riid, void **ppv) override {
        HRESULT err = E_POINTER;
        const GUID *piid = sat_probe_qi(riid, ppv, &err);
        if (!piid) return err;
        BodyHold b;
        tt::SysvScopedLock lk2(mu_);
        if (bodies_.empty()) {
            auto *root = new (std::nothrow) MimeBodyImpl();
            if (root) {
                BodyHold rh = adopt_body(root);
                if (tt::try_vec_grow(bodies_, 1)) {
                    root->handle_ = (HANDLE)(uintptr_t)1;
                    bodies_.push_back(std::move(rh));
                }
            }
        }
        b = find_body_locked(hBody);
        lk2.unlock();
        if (!b) return MIME_E_NOT_FOUND_;
        return b->QueryInterface(*piid, ppv);
    }
    HRESULT WINAPI SaveBody(HANDLE hBody, DWORD, IStream_sat *pStm) override {
        if (!sat_stream_vtable_ok(pStm, 4)) return E_INVALIDARG;
        BodyHold b;
        tt::SysvScopedLock lk2(mu_);
        b = find_body_locked(hBody);
        lk2.unlock();
        if (!b) return MIME_E_NOT_FOUND_;
        tt::CallRefs refs;
        MimeBodyImpl *bp = b.get();
        bp->AddRef();
        refs.hold(bp);
        b.reset();
        void *ghdrs = nullptr;
        size_t hdr_len = 0;
        {
            std::string hdrs;
            {
                tt::SysvScopedLock lk3(bp->mu_);
                size_t need = 2u;
                for (const auto &kv : bp->headers_) {
                    if (__builtin_add_overflow(need, kv.first.size(), &need) ||
                        __builtin_add_overflow(need, kv.second.size(), &need) ||
                        __builtin_add_overflow(need, (size_t)4u, &need))
                        return E_OUTOFMEMORY;
                }
                if (!tt::try_str_reserve(hdrs, need)) return E_OUTOFMEMORY;
                for (const auto &kv : bp->headers_) {
                    hdrs.append(kv.first); hdrs.append(": "); hdrs.append(kv.second); hdrs.append("\r\n");
                }
                hdrs.append("\r\n");
            }
            hdr_len = hdrs.size();
            ghdrs = tt_heap_alloc(hdr_len, false);
            if (!ghdrs) return E_OUTOFMEMORY;
            memcpy(ghdrs, hdrs.data(), hdr_len);
            refs.hold(ghdrs, tt_heap_free);
        }
        HRESULT hr = tt_istream_write_exact(pStm, ghdrs, hdr_len);
        if (FAILED(hr)) return hr;
        IStream_sat *ds = nullptr;
        if (SUCCEEDED(bp->GetData(10 /* IET_CURRENT */, &ds)) && ds) {
            refs.hold(ds);
            uint8_t buf[4096];
            for (;;) {
                size_t got = 0;
                HRESULT rhr = tt_istream_read_exact(ds, buf, sizeof(buf), &got, S_FALSE);
                if (FAILED(rhr)) return rhr;
                if (got > 0) {
                    hr = tt_istream_write_exact(pStm, buf, got);
                    if (FAILED(hr)) return hr;
                }
                if (got == 0 || rhr == S_FALSE) break;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI InsertBody(DWORD location, HANDLE hPivot, HANDLE *ph) override {
        if (!ph || !tt::com_clear(ph)) return E_INVALIDARG;
        auto *nb = new (std::nothrow) MimeBodyImpl();
        if (!nb) return E_OUTOFMEMORY;
        tt::SysvScopedLock lk2(mu_);
        if (!tt::try_vec_grow(bodies_, bodies_.size() + 1)) {
            lk2.unlock();
            nb->Release();
            return E_OUTOFMEMORY;
        }
        HANDLE h = (HANDLE)(next_body_h_++);
        nb->handle_ = h;
        size_t pos = bodies_.size();
        if (location == 0 /* IBL_ROOT */ && bodies_.empty()) pos = 0;
        else if (location == 2 /* IBL_FIRST */) pos = bodies_.empty() ? 0 : 1;
        else if (location == 4 /* IBL_NEXT */ || location == 5 /* IBL_PREVIOUS */) {
            for (size_t i = 0; i < bodies_.size(); i++) {
                if (bodies_[i]->handle_ == hPivot) {
                    pos = (location == 4) ? (i + 1) : i;
                    break;
                }
            }
        }
        if (pos > bodies_.size()) pos = bodies_.size();
        bodies_.insert(bodies_.begin() + (ptrdiff_t)pos, adopt_body(nb));
        dirty_ = true;
        lk2.unlock();
        if (!p4_poke_ptr(ph, h)) {
            BodyHold dropped;
            {
                tt::SysvScopedLock lk3(mu_);
                for (auto it = bodies_.begin(); it != bodies_.end(); ++it) {
                    if ((*it) && (*it)->handle_ == h) {
                        dropped = std::move(*it);
                        bodies_.erase(it);
                        break;
                    }
                }
            }
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI GetBody(DWORD location, HANDLE hPivot, HANDLE *ph) override {
        if (!ph || !tt::com_clear(ph)) return E_INVALIDARG;
        HANDLE out_h = nullptr;
        tt::ScopedLock lk2(mu_);
        HRESULT hr = MIME_E_NOT_FOUND_;
        if (!bodies_.empty()) {
            size_t pidx = (size_t)-1;
            if (hPivot == (HANDLE)(intptr_t)-1) pidx = 0;
            else for (size_t i = 0; i < bodies_.size(); i++) if (bodies_[i]->handle_ == hPivot) { pidx = i; break; }
            switch (location) {
            case 0 /* IBL_ROOT */: out_h = bodies_[0]->handle_; hr = S_OK; break;
            case 1 /* IBL_PARENT */: if (pidx > 0 && pidx < bodies_.size()) { out_h = bodies_[0]->handle_; hr = S_OK; } break;
            case 2 /* IBL_FIRST */: if (pidx == 0 && bodies_.size() > 1) { out_h = bodies_[1]->handle_; hr = S_OK; } break;
            case 3 /* IBL_LAST */: if (pidx == 0 && bodies_.size() > 1) { out_h = bodies_.back()->handle_; hr = S_OK; } break;
            case 4 /* IBL_NEXT */: if (pidx >= 1 && pidx + 1 < bodies_.size()) { out_h = bodies_[pidx + 1]->handle_; hr = S_OK; } break;
            case 5 /* IBL_PREVIOUS */: if (pidx >= 2 && pidx < bodies_.size()) { out_h = bodies_[pidx - 1]->handle_; hr = S_OK; } break;
            default: break;
            }
        }
        lk2.unlock();
        if (SUCCEEDED(hr) && !p4_poke_ptr(ph, out_h)) return E_INVALIDARG;
        return hr;
    }
    HRESULT WINAPI DeleteBody(HANDLE hBody, DWORD) override {
        tt::ScopedLock lk2(mu_);
        for (size_t i = 0; i < bodies_.size(); i++) {
            if (bodies_[i]->handle_ == hBody) {
                BodyHold old = std::move(bodies_[i]);
                bodies_.erase(bodies_.begin() + (ptrdiff_t)i);
                dirty_ = true;
                lk2.unlock();
                old.reset();
                return S_OK;
            }
        }
        lk2.unlock();
        return MIME_E_NOT_FOUND_;
    }
    HRESULT WINAPI MoveBody(HANDLE hBody, DWORD location) override {
        tt::SysvScopedLock lk2(mu_);
        size_t idx = (size_t)-1;
        for (size_t i = 0; i < bodies_.size(); i++) {
            if (bodies_[i]->handle_ == hBody) { idx = i; break; }
        }
        if (idx == (size_t)-1) { lk2.unlock(); return MIME_E_NOT_FOUND_; }
        BodyHold item = std::move(bodies_[idx]);
        bodies_.erase(bodies_.begin() + (ptrdiff_t)idx);
        size_t dst = bodies_.size();
        if (location == 0 /* IBL_ROOT */) dst = 0;
        else if (location == 2 /* IBL_FIRST */) dst = bodies_.empty() ? 0 : 1;
        else if (location == 3 /* IBL_LAST */) dst = bodies_.size();
        if (dst > bodies_.size()) dst = bodies_.size();
        bodies_.insert(bodies_.begin() + (ptrdiff_t)dst, std::move(item));
        dirty_ = true;
        lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI CountBodies(HANDLE hBody, BYTE, ULONG *pc) override {
        if (!pc || !tt_mem_writable(pc, sizeof(ULONG))) return E_INVALIDARG;
        tt::ScopedLock lk2(mu_);
        ULONG n = (hBody == (HANDLE)(intptr_t)-1 || (!bodies_.empty() && hBody == bodies_[0]->handle_)) ? (ULONG)bodies_.size() : (find_body_locked(hBody) ? 1u : 0u);
        lk2.unlock();
        return p4_poke_u32(pc, n) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI FindFirst(void *pFind, HANDLE *ph) override {
        if (!pFind || !ph || !tt_mem_writable(pFind, sizeof(MIME_FINDBODY_)) || !tt_mem_writable(ph, sizeof(HANDLE)))
            return E_INVALIDARG;
        if (!tt::com_clear(ph)) return E_INVALIDARG;
        MIME_FINDBODY_ fb{};
        if (!tt_peek_copy(&fb, pFind, sizeof(fb))) return E_INVALIDARG;
        fb.dwReserved = 0;
        if (!tt_poke_copy(pFind, &fb, sizeof(fb))) return E_INVALIDARG;
        return FindNext(pFind, ph);
    }
    HRESULT WINAPI FindNext(void *pFind, HANDLE *ph) override {
        if (!pFind || !ph || !tt_mem_writable(pFind, sizeof(MIME_FINDBODY_)) || !tt_mem_writable(ph, sizeof(HANDLE)))
            return E_INVALIDARG;
        if (!tt::com_clear(ph)) return E_INVALIDARG;
        MIME_FINDBODY_ fb{};
        if (!tt_peek_copy(&fb, pFind, sizeof(fb))) return E_INVALIDARG;
        std::vector<BodyHold> snap;
        {
            tt::SysvScopedLock lk2(mu_);
            if (fb.dwReserved < bodies_.size()) {
                if (!tt::try_vec_grow(snap, bodies_.size() - fb.dwReserved)) return E_OUTOFMEMORY;
                for (size_t i = fb.dwReserved; i < bodies_.size(); i++) snap.push_back(bodies_[i]);
            }
        }
        HRESULT hr = MIME_E_NOT_FOUND_;
        for (size_t j = 0; j < snap.size(); j++) {
            if (snap[j]->IsContentType(fb.pszPriType, fb.pszSubType) == S_OK) {
                HANDLE h_out = snap[j]->handle_;
                fb.dwReserved += (DWORD)(j + 1);
                if (!p4_poke_ptr(ph, h_out) || !tt_poke_copy(pFind, &fb, sizeof(fb)))
                    return E_INVALIDARG;
                hr = S_OK;
                break;
            }
        }
        return hr;
    }
    HRESULT WINAPI ResolveURL(HANDLE, LPCSTR, LPCSTR, DWORD, HANDLE *ph) override {
        if (ph && !tt::com_clear(ph)) return E_POINTER;
        return MIME_E_NOT_FOUND_;
    }
    HRESULT WINAPI ToMultipart(HANDLE hBody, LPCSTR pszSubType, HANDLE *ph) override {
        if (ph && !tt::com_clear(ph)) return E_INVALIDARG;
        std::string sub = "mixed";
        if (pszSubType) {
            std::string tmp;
            bool oom = false;
            if (!tt_peek_guest_astr(pszSubType, tmp, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
            if (!tmp.empty()) sub = std::move(tmp);
        }
        BodyHold b;
        tt::SysvScopedLock lk2(mu_);
        b = find_body_locked(hBody);
        lk2.unlock();
        if (!b) return MIME_E_NOT_FOUND_;
        std::string pri = "multipart";
        tt::SysvScopedLock lk3(b->mu_);
        b->pri_type_ = std::move(pri);
        b->sub_type_ = std::move(sub);
        b->dirty_ = true;
        HANDLE rh = b->handle_;
        lk3.unlock();
        if (ph && !p4_poke_ptr(ph, rh)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI GetBodyOffsets(HANDLE hBody, BODYOFFSETS_ *p) override {
        if (!p || !tt_mem_writable(p, sizeof(BODYOFFSETS_))) return E_INVALIDARG;
        BodyHold b;
        tt::SysvScopedLock lk2(mu_);
        b = find_body_locked(hBody);
        lk2.unlock();
        if (!b) { (void)tt_poke_zero(p, sizeof(*p)); return MIME_E_NO_DATA_; }
        return b->GetOffsets(p);
    }
    HRESULT WINAPI GetCharset(HANDLE *ph) override {
        if (!ph || !p4_poke_ptr(ph, (HANDLE)(uintptr_t)g_default_charset_handle.load()))
            return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI SetCharset(HANDLE, DWORD) override { return S_OK; }
    HRESULT WINAPI IsBodyType(HANDLE, DWORD) override { return S_FALSE; }
    HRESULT WINAPI IsContentType(HANDLE hBody, LPCSTR pri, LPCSTR sub) override {
        BodyHold b;
        tt::ScopedLock lk2(mu_);
        b = find_body_locked(hBody);
        lk2.unlock();
        if (!b) return S_FALSE;
        return b->IsContentType(pri, sub);
    }
    HRESULT WINAPI QueryBodyProp(HANDLE, LPCSTR, LPCSTR, BYTE, BYTE) override { return S_FALSE; }
    HRESULT WINAPI GetBodyProp(HANDLE hBody, LPCSTR pszName, DWORD dwFlags, void *pValue) override {
        BodyHold b;
        tt::ScopedLock lk2(mu_);
        b = find_body_locked(hBody);
        lk2.unlock();
        if (!b) return MIME_E_NOT_FOUND_;
        return b->GetProp(pszName, dwFlags, pValue);
    }
    HRESULT WINAPI SetBodyProp(HANDLE hBody, LPCSTR pszName, DWORD dwFlags, const void *pValue) override {
        BodyHold b;
        tt::ScopedLock lk2(mu_);
        b = find_body_locked(hBody);
        lk2.unlock();
        if (!b) return MIME_E_NOT_FOUND_;
        return b->SetProp(pszName, dwFlags, pValue);
    }
    HRESULT WINAPI DeleteBodyProp(HANDLE hBody, LPCSTR pszName) override {
        BodyHold b;
        tt::SysvScopedLock lk2(mu_);
        b = find_body_locked(hBody);
        lk2.unlock();
        if (!b) return MIME_E_NOT_FOUND_;
        return b->DeleteProp(pszName);
    }
    HRESULT WINAPI SetOption(DWORD oid, const void *pValue) override {
        return mime_set_option(mu_, options_, oid, pValue);
    }
    HRESULT WINAPI GetOption(DWORD oid, void *pValue) override {
        return mime_get_option(mu_, options_, oid, pValue);
    }
    /* IMimeMessage */
    HRESULT WINAPI CreateWebPage(IStream_sat *, void *, void *, void **pp) override {
        return mime_create_root_moniker(pp);
    }
    HRESULT WINAPI GetProp(LPCSTR pszName, DWORD dwFlags, void *pValue) override { return GetBodyProp((HANDLE)(intptr_t)-1, pszName, dwFlags, pValue); }
    HRESULT WINAPI SetProp(LPCSTR pszName, DWORD dwFlags, const void *pValue) override { return SetBodyProp((HANDLE)(intptr_t)-1, pszName, dwFlags, pValue); }
    HRESULT WINAPI DeleteProp(LPCSTR pszName) override { return DeleteBodyProp((HANDLE)(intptr_t)-1, pszName); }
    HRESULT WINAPI QueryProp(LPCSTR, LPCSTR, BYTE, BYTE) override { return S_FALSE; }
    HRESULT WINAPI GetTextBody(DWORD dwTxtType, DWORD ietEncoding, IStream_sat **ps, HANDLE *ph) override {
        if ((ps && !tt_mem_writable(ps, sizeof(void *))) ||
            (ph && !tt_mem_writable(ph, sizeof(HANDLE)))) return E_INVALIDARG;
        if (ps && !zero_out(ps)) return E_INVALIDARG;
        if (ph && !zero_out(ph)) return E_INVALIDARG;
        const char *want_sub = (dwTxtType == 1 /* TXT_HTML */) ? "html" : "plain";
        BodyHold found;
        tt::SysvScopedLock lk2(mu_);
        for (const auto &b : bodies_) {
            if (b && b->IsContentType("text", want_sub) == S_OK) { found = b; break; }
        }
        lk2.unlock();
        if (!found) return MIME_E_NO_DATA_;
        IStream_sat *stm = nullptr;
        if (ps) {
            HRESULT hr = found->GetData(ietEncoding, &stm);
            if (FAILED(hr)) return hr;
        }
        if (ph && !p4_poke_ptr(ph, found->handle_)) {
            if (stm) stm->Release();
            return E_INVALIDARG;
        }
        if (ps && !p4_poke_ptr(ps, stm)) {
            if (ph) (void)tt::com_clear(ph);
            if (stm) stm->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI SetTextBody(DWORD dwTxtType, DWORD ietEncoding, HANDLE, IStream_sat *pStream, HANDLE *ph) override {
        if (ph && !tt::com_clear(ph)) return E_INVALIDARG;
        if (!tt_probe_com_slots(pStream, {3, 5, 12}, true)) return E_INVALIDARG;
        const char *sub = (dwTxtType == 1 /* TXT_HTML */) ? "html" : "plain";
        HANDLE bh = nullptr;
        HRESULT hr = InsertBody(3 /* IBL_LAST */, (HANDLE)(intptr_t)-1, &bh);
        if (FAILED(hr)) return hr;
        BodyHold b;
        tt::SysvScopedLock lk2(mu_);
        b = find_body_locked(bh);
        lk2.unlock();
        if (!b) { DeleteBody(bh, 0); return E_FAIL; }
        hr = b->SetData(ietEncoding, "text", sub, IID_IStream_, pStream);
        if (FAILED(hr)) { DeleteBody(bh, 0); return hr; }
        if (ph && !p4_poke_ptr(ph, bh)) { DeleteBody(bh, 0); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI AttachObject(const GUID &riid, void *pvObject, HANDLE *ph) override {
        if (ph && !tt::com_clear(ph)) return E_INVALIDARG;
        if (!pvObject) return E_INVALIDARG;
        HANDLE bh = nullptr;
        HRESULT hr = InsertBody(3 /* IBL_LAST */, (HANDLE)(intptr_t)-1, &bh);
        if (FAILED(hr)) return hr;
        BodyHold b;
        tt::SysvScopedLock lk2(mu_);
        b = find_body_locked(bh);
        lk2.unlock();
        if (!b) { DeleteBody(bh, 0); return E_FAIL; }
        hr = b->SetData(0 /* IET_BINARY */, "application", "octet-stream", riid, pvObject);
        if (FAILED(hr)) { DeleteBody(bh, 0); return hr; }
        tt::SysvScopedLock lk3(b->mu_); b->is_attachment_ = true; lk3.unlock();
        if (ph && !p4_poke_ptr(ph, bh)) { DeleteBody(bh, 0); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI AttachFile(LPCSTR pszFilePath, IStream_sat *pstmFile, HANDLE *ph) override {
        if (ph && !tt::com_clear(ph)) return E_INVALIDARG;
        std::string fpath;
        bool oom = false;
        if (pszFilePath && !tt_peek_guest_astr(pszFilePath, fpath, false, &oom))
            return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        IStream_sat *use_stm = pstmFile;
        VirtualStreamImpl *owned = nullptr;
        if (!use_stm) {
            if (fpath.empty()) return E_INVALIDARG;
            char *upath = tt_win_to_unix(fpath.c_str());
            if (!upath) return E_FAIL;
            int fd = tt_open_regular_ro(upath);
            free(upath);
            if (fd < 0) return (HRESULT)0x80070002u; /* ERROR_FILE_NOT_FOUND */
            tt::TryBuf bytes;
            uint8_t *chunk = new (std::nothrow) uint8_t[65536];
            if (!chunk) { close(fd); return E_OUTOFMEMORY; }
            HRESULT rhr = S_OK;
            for (;;) {
                ssize_t r = tt_read_some_fd(fd, chunk, 65536);
                if (r < 0) { rhr = (HRESULT)0x80070002u; break; }
                if (r == 0) break;
                if (!bytes.append(chunk, (size_t)r)) { rhr = E_OUTOFMEMORY; break; }
            }
            delete[] chunk;
            close(fd);
            if (FAILED(rhr)) return rhr;
            owned = new (std::nothrow) VirtualStreamImpl();
            if (!owned) return E_OUTOFMEMORY;
            if (!owned->buf_.copy_bytes(bytes.data(), bytes.size())) { owned->Release(); return E_OUTOFMEMORY; }
            use_stm = owned;
        }
        HANDLE bh = nullptr;
        HRESULT hr = AttachObject(IID_IStream_, use_stm, &bh);
        if (owned) owned->Release();
        if (FAILED(hr)) return hr;
        if (!fpath.empty()) {
            BodyHold b;
            tt::SysvScopedLock lk2(mu_); b = find_body_locked(bh); lk2.unlock();
            if (b) {
                std::string hn = "Content-Disposition";
                std::string hv = "attachment; filename=\"" + fpath + "\"";
                tt::SysvScopedLock lk3(b->mu_);
                if (!tt::try_vec_grow(b->headers_, b->headers_.size() + 1u)) {
                    lk3.unlock();
                    DeleteBody(bh, 0);
                    return E_OUTOFMEMORY;
                }
                b->headers_.emplace_back(std::move(hn), std::move(hv));
                lk3.unlock();
            }
        }
        if (ph && !p4_poke_ptr(ph, bh)) { DeleteBody(bh, 0); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI AttachURL(LPCSTR, LPCSTR pszURL, DWORD, IStream_sat *pstmURL, LPSTR *pc, HANDLE *ph) override {
        if (pc && !tt_mem_writable(pc, sizeof(LPSTR))) return E_INVALIDARG;
        if (ph && !tt_mem_writable(ph, sizeof(HANDLE))) return E_INVALIDARG;
        if (pc && !tt::com_clear(pc)) return E_INVALIDARG;
        if (ph && !tt::com_clear(ph)) return E_INVALIDARG;
        std::string url;
        bool oom = false;
        if (!pszURL || !tt_peek_guest_astr(pszURL, url, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (url.empty()) return E_INVALIDARG;
        HANDLE bh = nullptr;
        HRESULT hr = InsertBody(3 /* IBL_LAST */, (HANDLE)(intptr_t)-1, &bh);
        if (FAILED(hr)) return hr;
        BodyHold b;
        tt::SysvScopedLock lk2(mu_); b = find_body_locked(bh); lk2.unlock();
        if (!b) { DeleteBody(bh, 0); return E_FAIL; }
        if (pstmURL) {
            hr = b->SetData(0, "application", "octet-stream", IID_IStream_, pstmURL);
            if (FAILED(hr)) { DeleteBody(bh, 0); return hr; }
        }
        char cid[64];
        snprintf(cid, sizeof(cid), "cid:part-%llu@titania.local", (unsigned long long)(uintptr_t)bh);
        std::string cl_name = "Content-Location";
        std::string cid_name = "Content-ID";
        std::string cid_val = std::string("<") + (cid + 4) + ">";
        {
            tt::SysvScopedLock lk3(b->mu_);
            if (!tt::try_vec_grow(b->headers_, b->headers_.size() + 2u)) {
                lk3.unlock();
                DeleteBody(bh, 0);
                return E_OUTOFMEMORY;
            }
            b->headers_.emplace_back(std::move(cl_name), std::move(url));
            b->headers_.emplace_back(std::move(cid_name), std::move(cid_val));
            b->is_attachment_ = true;
        }
        char *dup = nullptr;
        if (pc) {
            dup = mime_dup_str(cid);
            if (!dup) { DeleteBody(bh, 0); return E_OUTOFMEMORY; }
            if (!p4_poke_ptr(pc, dup)) { tt_CoTaskMemFree(dup); DeleteBody(bh, 0); return E_INVALIDARG; }
        }
        if (ph && !p4_poke_ptr(ph, bh)) {
            if (pc) { (void)tt::com_clear(pc); tt_CoTaskMemFree(dup); }
            DeleteBody(bh, 0);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI GetAttachments(ULONG *pc, HANDLE **pp) override {
        if ((pc && !tt_mem_writable(pc, sizeof(ULONG))) ||
            (pp && !tt_mem_writable(pp, sizeof(void *)))) return E_INVALIDARG;
        if (pp && !zero_out(pp)) return E_INVALIDARG;
        if (pc && !p4_poke_u32(pc, 0u)) return E_INVALIDARG;
        std::vector<HANDLE> att;
        {
            tt::SysvScopedLock lk2(mu_);
            if (bodies_.size() > 1u) {
                if (!tt::try_vec_grow(att, bodies_.size() - 1u)) return E_OUTOFMEMORY;
                for (size_t i = 1; i < bodies_.size(); i++) att.push_back(bodies_[i]->handle_);
            }
        }
        if (att.empty()) return S_OK;
        ULONG cnt = (ULONG)att.size();
        if (!pp) {
            if (pc && !p4_poke_u32(pc, cnt)) return E_INVALIDARG;
            return S_OK;
        } /* count-only: no allocation */
        HANDLE *arr = (HANDLE *)tt_CoTaskMemAlloc(sizeof(HANDLE) * att.size());
        if (!arr) return E_OUTOFMEMORY;
        memcpy(arr, att.data(), sizeof(HANDLE) * att.size());
        if ((pc && !p4_poke_u32(pc, cnt)) ||
            !p4_poke_ptr(pp, arr)) {
            if (pc) (void)p4_poke_u32(pc, 0u);
            tt_CoTaskMemFree(arr);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI GetAddressTable(void **pp) override {
        if (!tt::com_clear(pp)) return E_INVALIDARG;
        auto *tbl = new (std::nothrow) MimeAddressTableImpl();
        if (!tbl) return E_OUTOFMEMORY;
        std::vector<std::pair<std::string, std::string>> hdrs;
        bool oom = false;
        {
            tt::SysvScopedLock lk2(mu_);
            if (!bodies_.empty() && bodies_[0]) {
                tt::SysvScopedLock lk3(bodies_[0]->mu_);
                if (!tt::try_vec_grow(hdrs, bodies_[0]->headers_.size())) {
                    oom = true;
                } else {
                    for (const auto &kv : bodies_[0]->headers_) {
                        std::string k, v;
                        if (!tt::try_str_reserve(k, kv.first.size()) ||
                            !tt::try_str_reserve(v, kv.second.size())) {
                            oom = true;
                            break;
                        }
                        k = kv.first; v = kv.second;
                        hdrs.emplace_back(std::move(k), std::move(v));
                    }
                }
            }
        }
        if (oom) { tbl->Release(); return E_OUTOFMEMORY; }
        for (const auto &kv : hdrs) {
            DWORD at = 0;
            if (!strcasecmp(kv.first.c_str(), "From")) at = 0x01;
            else if (!strcasecmp(kv.first.c_str(), "Sender")) at = 0x02;
            else if (!strcasecmp(kv.first.c_str(), "To")) at = 0x04;
            else if (!strcasecmp(kv.first.c_str(), "Cc")) at = 0x08;
            else if (!strcasecmp(kv.first.c_str(), "Bcc")) at = 0x10;
            if (at && !kv.second.empty()) tbl->AppendRfc822(at, 4, kv.second.c_str());
        }
        if (!p4_poke_ptr(pp, static_cast<IMimeAddressTable_sat *>(tbl))) {
            tbl->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI GetSender(void *) override { return MIME_E_NOT_FOUND_; }
    HRESULT WINAPI GetAddressTypes(DWORD dwAdrTypes, DWORD dwProps, void *pList) override {
        if (!pList || !tt_mem_writable(pList, sizeof(ADDRESSLIST_SAT))) return E_INVALIDARG;
        void *tbl_v = nullptr;
        HRESULT hr = GetAddressTable(&tbl_v);
        if (FAILED(hr)) return hr;
        auto *tbl = static_cast<IMimeAddressTable_sat *>(tbl_v);
        hr = tbl->GetTypes(dwAdrTypes, dwProps, static_cast<ADDRESSLIST_SAT *>(pList));
        tbl->Release();
        return hr;
    }
    HRESULT WINAPI GetAddressFormat(DWORD, DWORD, LPSTR *p) override {
        if (p && !tt::com_clear(p)) return E_POINTER;
        return MIME_E_NO_DATA_;
    }
    HRESULT WINAPI EnumAddressTypes(DWORD dwAdrTypes, DWORD dwProps, void **pp) override {
        if (!pp || !tt::com_clear(pp)) return E_INVALIDARG;
        void *tbl_v = nullptr;
        HRESULT hr = GetAddressTable(&tbl_v);
        if (FAILED(hr)) return hr;
        auto *tbl = static_cast<IMimeAddressTable_sat *>(tbl_v);
        hr = tbl->EnumTypes(dwAdrTypes, dwProps, pp);
        tbl->Release();
        return hr;
    }
    HRESULT WINAPI SplitMessage(ULONG cbMaxPart, void **pp) override {
        if (!pp || !tt::com_clear(pp)) return E_INVALIDARG;
        if (cbMaxPart == 0) return E_INVALIDARG;
        auto *parts = new (std::nothrow) MimeMessagePartsImpl();
        if (!parts) return E_OUTOFMEMORY;
        parts->AddPart(static_cast<tt::IUnknown *>(this));
        if (!p4_poke_ptr(pp, static_cast<IMimeMessageParts_sat *>(parts))) {
            parts->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI GetRootMoniker(void **pp) override { return mime_create_root_moniker(pp); }
};

struct InetCommObject final : tt::IUnknown {
    std::atomic<ULONG> ref_{1};
    GUID iid_;
    explicit InetCommObject(const GUID &iid) : iid_(iid) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        HRESULT err = E_POINTER;
        const GUID *piid = sat_probe_qi(riid, ppv, &err);
        if (!piid) return err;
        if (*piid == IID_IUnknown || *piid == iid_)
            return tt::com_publish(ppv, static_cast<tt::IUnknown *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = ref_.fetch_sub(1) - 1; if (!r) tt_com_delete_ms(this); return r; }
};

static bool is_known_inetcomm_clsid(const GUID &clsid)
{
    return clsid == CLSID_IHTTPMailTransport_ || clsid == CLSID_IIMAPTransport_ ||
           clsid == CLSID_IMimeAllocator_     || clsid == CLSID_IMimeBody_ ||
           clsid == CLSID_IMimeMessage_       || clsid == CLSID_IMimeSecurity_ ||
           clsid == CLSID_INNTPTransport_     || clsid == CLSID_IPOP3Transport_ ||
           clsid == CLSID_IPropFindRequest_   || clsid == CLSID_IPropPatchRequest_ ||
           clsid == CLSID_IRASTransport_      || clsid == CLSID_IRangeList_ ||
           clsid == CLSID_ISMTPTransport_     || clsid == CLSID_ISMTPTransport2_ ||
           clsid == CLSID_IVirtualStream_     || clsid == CLSID_MimeHtmlProtocol_;
}

static HRESULT create_inetcomm_service(const GUID &iid, void **ppv)
{
    if (!ppv || !tt::com_clear(ppv)) return E_POINTER;
    if (iid == IID_IMimeInternational_) {
        MimeInternationalImpl *o = new (std::nothrow) MimeInternationalImpl();
        if (!o) return E_OUTOFMEMORY;
        HRESULT hr = o->QueryInterface(iid, ppv);
        o->Release();
        return hr;
    }
    if (iid == IID_IMimePropertySchema_) {
        MimePropertySchemaImpl *o = new (std::nothrow) MimePropertySchemaImpl();
        if (!o) return E_OUTOFMEMORY;
        HRESULT hr = o->QueryInterface(iid, ppv);
        o->Release();
        return hr;
    }
    InetCommObject *o = new (std::nothrow) InetCommObject(iid);
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, ppv);
    o->Release();
    return hr;
}

static bool u16_starts_with_ci(const std::u16string &s, const char *pfx)
{
    size_t n = strlen(pfx);
    if (s.size() < n) return false;
    for (size_t i = 0; i < n; ++i) {
        char16_t c = s[i];
        if (c >= 'A' && c <= 'Z') c = (char16_t)(c + ('a' - 'A'));
        if (c != (char16_t)(unsigned char)pfx[i]) return false;
    }
    return true;
}

static bool sat_read_u16(LPCWSTR ws, std::u16string &out)
{
    return tt_peek_guest_wstr(ws, out);
}

struct IInternetProtocol_sat : tt::IUnknown {
    virtual HRESULT WINAPI Start(LPCWSTR szUrl, void *pOIProtSink, void *pOIBindInfo, DWORD grfPI, ULONG_PTR dwReserved) = 0;
    virtual HRESULT WINAPI Continue(void *pProtocolData) = 0;
    virtual HRESULT WINAPI Abort(HRESULT hrReason, DWORD dwOptions) = 0;
    virtual HRESULT WINAPI Terminate(DWORD dwOptions) = 0;
    virtual HRESULT WINAPI Suspend() = 0;
    virtual HRESULT WINAPI Resume() = 0;
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Seek(int64_t dlibMove, DWORD dwOrigin, uint64_t *plibNewPosition) = 0;
    virtual HRESULT WINAPI LockRequest(DWORD dwOptions) = 0;
    virtual HRESULT WINAPI UnlockRequest() = 0;
};

struct IInternetProtocolInfo_sat : tt::IUnknown {
    virtual HRESULT WINAPI ParseUrl(LPCWSTR pwzUrl, DWORD ParseAction, DWORD dwParseFlags, LPWSTR pwzResult, DWORD cchResult, DWORD *pcchResult, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI CombineUrl(LPCWSTR pwzBaseUrl, LPCWSTR pwzRelativeUrl, DWORD dwCombineFlags, LPWSTR pwzResult, DWORD cchResult, DWORD *pcchResult, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI CompareUrl(LPCWSTR pwzUrl1, LPCWSTR pwzUrl2, DWORD dwCompareFlags) = 0;
    virtual HRESULT WINAPI QueryInfo(LPCWSTR pwzUrl, DWORD QueryOption, DWORD dwQueryFlags, void *pBuffer, DWORD cbBuffer, DWORD *pcbBuf, DWORD dwReserved) = 0;
};

struct IInternetBindInfo_sat : tt::IUnknown {
    virtual HRESULT WINAPI GetBindInfo(DWORD *grfBINDF, void *pbindinfo) = 0;
    virtual HRESULT WINAPI GetBindString(ULONG ulStringType, LPWSTR *ppwzStr, ULONG cEl, ULONG *pcElFetched) = 0;
};

struct IInternetProtocolSink_sat : tt::IUnknown {
    virtual HRESULT WINAPI Switch(void *pProtocolData) = 0;
    virtual HRESULT WINAPI ReportProgress(ULONG ulStatusCode, LPCWSTR szStatusText) = 0;
    virtual HRESULT WINAPI ReportData(DWORD grfBSCF, ULONG ulProgress, ULONG ulProgressMax) = 0;
    virtual HRESULT WINAPI ReportResult(HRESULT hrResult, DWORD dwError, LPCWSTR szResult) = 0;
};

struct MimeHtmlProtocolImpl final : tt::AggCom<MimeHtmlProtocolImpl, IInternetProtocol_sat> {
    static constexpr HRESULT INET_E_USE_DEFAULT_PROTOCOLHANDLER_ = (HRESULT)0x800C0011;
    static constexpr HRESULT INET_E_RESOURCE_NOT_FOUND_          = (HRESULT)0x800C0005;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<uint8_t> read_buf_;
    size_t read_pos_ = 0;

    struct InfoIface final : IInternetProtocolInfo_sat {
        MimeHtmlProtocolImpl *owner_;
        explicit InfoIface(MimeHtmlProtocolImpl *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override { return owner_->QueryInterface(riid, ppv); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI ParseUrl(LPCWSTR pwzUrl, DWORD ParseAction, DWORD, LPWSTR pwzResult, DWORD cchResult, DWORD *pcchResult, DWORD) override {
            if (pcchResult && !tt_mem_writable(pcchResult, sizeof(DWORD))) return E_POINTER;
            if (ParseAction == 1 /* PARSE_CANONICALIZE */) return INET_E_USE_DEFAULT_PROTOCOLHANDLER_;
            if (ParseAction == 17 /* PARSE_SECURITY_DOMAIN */) return E_FAIL;
            if (ParseAction == 3 /* PARSE_SECURITY_URL */) {
                std::u16string url;
                if (!sat_read_u16(pwzUrl, url)) return E_INVALIDARG;
                if (!u16_starts_with_ci(url, "mhtml:")) return E_FAIL;
                std::u16string inner = url.substr(6);
                if (u16_starts_with_ci(inner, "mhtml:")) return E_FAIL;
                size_t bang = inner.find('!');
                if (bang != std::u16string::npos) inner.resize(bang);
                if (u16_starts_with_ci(inner, "file://") && !u16_starts_with_ci(inner, "file:///")) {
                    std::u16string tail = inner.substr(7);
                    for (char16_t &c : tail) if (c == '\\') c = '/';
                    if (tail.size() >= 2 && ((tail[0] >= 'A' && tail[0] <= 'Z') || (tail[0] >= 'a' && tail[0] <= 'z')) && tail[1] == ':')
                        inner = u"file:///" + tail;
                    else
                        inner = u"file://" + tail;
                }
                DWORD out_len = (DWORD)(inner.size() + 1u);
                if (pcchResult && !p4_poke_u32(pcchResult, out_len)) return E_POINTER;
                if (!pwzResult || cchResult <= inner.size()) return S_FALSE;
                size_t bytes = 0;
                if (!tt::checked_mul(inner.size() + 1u, sizeof(WCHAR), &bytes) || !tt_probe_poke_copy(pwzResult, inner.c_str(), bytes)) return E_POINTER;
                return S_OK;
            }
            return INET_E_USE_DEFAULT_PROTOCOLHANDLER_;
        }
        HRESULT WINAPI CombineUrl(LPCWSTR pwzBaseUrl, LPCWSTR pwzRelativeUrl, DWORD, LPWSTR pwzResult, DWORD cchResult, DWORD *pcchResult, DWORD) override {
            if (pcchResult && !tt_mem_writable(pcchResult, sizeof(DWORD))) return E_POINTER;
            std::u16string base, rel;
            if (!sat_read_u16(pwzBaseUrl, base) || !sat_read_u16(pwzRelativeUrl, rel)) return E_INVALIDARG;
            if (!u16_starts_with_ci(base, "mhtml:")) {
                if (pcchResult && !p4_poke_u32(pcchResult, 0u)) return E_POINTER;
                return E_FAIL;
            }
            std::u16string base_doc = u"mhtml:" + base.substr(6);
            size_t bang = base_doc.find('!');
            if (bang != std::u16string::npos) base_doc.resize(bang);
            std::u16string res;
            if (rel.empty()) {
                res = base_doc;
            } else if (u16_starts_with_ci(rel, "mhtml:")) {
                std::u16string tail = rel.substr(6);
                if (tail.find('!') != std::u16string::npos) res = u"mhtml:" + tail;
                else res = tail;
            } else {
                res = base_doc + u"!x-usc:" + rel;
            }
            if (!pwzResult || cchResult <= res.size()) {
                if (pcchResult && !p4_poke_u32(pcchResult, 0u)) return E_POINTER;
                return E_FAIL;
            }
            size_t bytes = 0;
            if (!tt::checked_mul(res.size() + 1u, sizeof(WCHAR), &bytes) || !tt_probe_poke_copy(pwzResult, res.c_str(), bytes)) return E_POINTER;
            if (pcchResult && !p4_poke_u32(pcchResult, (DWORD)res.size())) return E_POINTER;
            return S_OK;
        }
        HRESULT WINAPI CompareUrl(LPCWSTR, LPCWSTR, DWORD) override { return INET_E_USE_DEFAULT_PROTOCOLHANDLER_; }
        HRESULT WINAPI QueryInfo(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD *, DWORD) override { return INET_E_USE_DEFAULT_PROTOCOLHANDLER_; }
    };

    InfoIface info_{ this };

    MimeHtmlProtocolImpl() = default;
    ~MimeHtmlProtocolImpl() { pthread_mutex_destroy(&mu_); }

    HRESULT inner_qi(const GUID &riid, void **ppv) {
        HRESULT err = E_POINTER;
        const GUID *piid = sat_probe_qi(riid, ppv, &err);
        if (!piid) return err;
        if (*piid == IID_IInternetProtocolInfo_) {
            if (outer() && !tt::com_outer_slot_ok(outer(), 1)) return E_FAIL;
            return tt::com_publish(ppv, static_cast<IInternetProtocolInfo_sat *>(&info_), this);
        }
        return qi(*piid, ppv, { &IID_IInternetProtocolRoot_, &IID_IInternetProtocol_ });
    }

    HRESULT WINAPI Start(LPCWSTR szUrl, void *pOIProtSink, void *pOIBindInfo, DWORD, ULONG_PTR) override {
        tt::CallRefs refs;
        auto *url = new (std::nothrow) std::u16string();
        if (!url) return E_OUTOFMEMORY;
        refs.hold(url, [](void *p) { delete static_cast<std::u16string *>(p); });
        if (!sat_read_u16(szUrl, *url) || !u16_starts_with_ci(*url, "mhtml:"))
            return INET_E_RESOURCE_NOT_FOUND_;
        auto *sink = static_cast<IInternetProtocolSink_sat *>(pOIProtSink);
        auto *binfo = static_cast<IInternetBindInfo_sat *>(pOIBindInfo);
        if (!sat_unk_vtable_ok(sink) || !sat_stream_vtable_ok(sink, 4) ||
            !sat_stream_vtable_ok(sink, 5) || !sat_stream_vtable_ok(sink, 6) ||
            !sat_stream_vtable_ok(binfo, 3))
            return E_INVALIDARG;

        AddRef();
        refs.hold(this);
        if (!tt::com_addref_safe(sink)) return E_INVALIDARG;
        refs.hold(sink, [](void *p) { tt::com_release_safe(static_cast<IInternetProtocolSink_sat *>(p)); });

        DWORD grfBINDF = 0;
        alignas(8) uint8_t bindinfo_buf[TT_64 ? 128 : 84]{};
        ULONG cb_bi = sizeof(bindinfo_buf);
        memcpy(bindinfo_buf, &cb_bi, sizeof(cb_bi));
        HRESULT hr;
        { tt::AppCall app; hr = binfo->GetBindInfo(&grfBINDF, bindinfo_buf); }
        if (FAILED(hr)) return hr;
        using fn_release_bind_info = void (WINAPI *)(void *);
        if (auto pReleaseBindInfo = (fn_release_bind_info)P4_CACHED_BUILTIN("urlmon", "ReleaseBindInfo"))
            pReleaseBindInfo(bindinfo_buf);

        WCHAR *g_mime = nullptr, *g_fpath = nullptr;
        {
            std::u16string inner = url->substr(6);
            std::u16string doc_url = inner, part_url;
            size_t bang = inner.find('!');
            if (bang != std::u16string::npos) {
                doc_url = inner.substr(0, bang);
                part_url = inner.substr(bang + 1);
                if (u16_starts_with_ci(part_url, "x-usc:")) part_url = part_url.substr(6);
            }
            std::u16string fpath;
            bool is_file = false;
            if (!tt_file_url_to_win_path(doc_url, &fpath, nullptr, &is_file) || !is_file)
                return INET_E_RESOURCE_NOT_FOUND_;

            using fn_create_file_w = HANDLE (WINAPI *)(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
            using fn_close_handle = BOOL (WINAPI *)(HANDLE);
            auto pCreateFileW = (fn_create_file_w)P4_CACHED_BUILTIN("kernel32", "CreateFileW");
            auto pCloseHandle = (fn_close_handle)P4_CACHED_BUILTIN("kernel32", "CloseHandle");
            if (!pCreateFileW || !pCloseHandle) return INET_E_RESOURCE_NOT_FOUND_;

            HANDLE hf = pCreateFileW((LPCWSTR)fpath.c_str(), 0x80000000u /* GENERIC_READ */, 1 /* FILE_SHARE_READ */,
                                     nullptr, 3 /* OPEN_EXISTING */, 0x80 /* FILE_ATTRIBUTE_NORMAL */, nullptr);
            if (hf == (HANDLE)(intptr_t)-1) return INET_E_RESOURCE_NOT_FOUND_;
            tt::TryBuf raw_buf;
            uint8_t *tmp = new (std::nothrow) uint8_t[65536];
            if (!tmp) { pCloseHandle(hf); return E_OUTOFMEMORY; }
            for (;;) {
                DWORD got = 0;
                if (!tt_file_read_host(hf, tmp, 65536, &got)) {
                    DWORD err = tt_get_last_error();
                    delete[] tmp;
                    pCloseHandle(hf);
                    return err ? (HRESULT)(0x80070000u | (err & 0xFFFFu)) : E_FAIL;
                }
                if (got == 0) break;
                if (!raw_buf.append(tmp, got)) { delete[] tmp; pCloseHandle(hf); return E_OUTOFMEMORY; }
            }
            delete[] tmp;
            pCloseHandle(hf);

            std::vector<MimeMessageImpl::BodyHold> bodies;
            {
                MimeMessageImpl parser;
                parser.parse_message_bodies(reinterpret_cast<const uint8_t *>(raw_buf.data()), raw_buf.size(), bodies);
            }
            MimeMessageImpl::BodyHold target;
            if (part_url.empty()) {
                if (bodies.size() > 1) target = bodies[1];
                else if (!bodies.empty()) target = bodies[0];
            } else {
                std::string part_a;
                part_a.reserve(part_url.size());
                for (char16_t c : part_url) part_a.push_back((char)(c < 128 ? c : '?'));
                for (size_t i = 0; i < bodies.size(); ++i) {
                    if (!bodies[i]) continue;
                    for (const auto &kv : bodies[i]->headers_) {
                        if (!strcasecmp(kv.first.c_str(), "Content-Location") &&
                            !strcasecmp(kv.second.c_str(), part_a.c_str())) {
                            target = bodies[i];
                            break;
                        }
                    }
                    if (target) break;
                }
            }
            if (!target) return INET_E_RESOURCE_NOT_FOUND_;

            std::vector<uint8_t> decoded;
            if (target->encoding_ == 1 /* IET_BASE64 */) {
                if (!mime_decode_base64(target->data_.data(), target->data_.size(), decoded)) return E_OUTOFMEMORY;
            } else if (target->encoding_ == 3 /* IET_QP */) {
                if (!mime_decode_qp(target->data_.data(), target->data_.size(), decoded)) return E_OUTOFMEMORY;
            } else {
                if (!tt::try_vec_grow(decoded, target->data_.size())) return E_OUTOFMEMORY;
                decoded.assign(target->data_.begin(), target->data_.end());
            }

            std::string mime_a = target->pri_type_ + "/" + target->sub_type_;
            std::u16string mime_u16;
            mime_u16.reserve(mime_a.size());
            for (unsigned char c : mime_a) mime_u16.push_back(c);

            g_mime = sat_guest_strdup_w(refs, mime_u16);
            g_fpath = g_mime ? sat_guest_strdup_w(refs, fpath) : nullptr;
            if (!g_mime || !g_fpath) return E_OUTOFMEMORY;

            tt::SysvScopedLock lk2(mu_);
            read_buf_ = std::move(decoded);
            read_pos_ = 0;
            lk2.unlock();
        }
        refs.undo(url);

        {
            tt::AppCall app;
            sink->ReportProgress(13 /* BINDSTATUS_MIMETYPEAVAILABLE */, g_mime);
            sink->ReportProgress(14 /* BINDSTATUS_CACHEFILENAMEAVAILABLE */, g_fpath);
            sink->ReportData(0x1Fu /* BSCF_FIRST|INTERMEDIATE|LAST|DATAFULLYAVAILABLE|AVAILABLEDATASIZEUNKNOWN */, 0, 0);
            sink->ReportResult(S_OK, 0, nullptr);
        }
        return S_OK;
    }
    HRESULT WINAPI Continue(void *) override { return S_OK; }
    HRESULT WINAPI Abort(HRESULT, DWORD) override { return S_OK; }
    HRESULT WINAPI Terminate(DWORD) override { return S_OK; }
    HRESULT WINAPI Suspend() override { return E_NOTIMPL; } /* Win11 URLMON pluggable protocol: Suspend/Resume always E_NOTIMPL */
    HRESULT WINAPI Resume() override { return E_NOTIMPL; }
    HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) override {
        if (pcbRead && !tt_mem_writable(pcbRead, sizeof(ULONG))) return E_POINTER;
        if (cb > 0 && (!pv || !tt_mem_writable(pv, cb))) return E_POINTER;
        if (pcbRead && !p4_poke_u32(pcbRead, 0u)) return E_POINTER;
        size_t done = 0;
        uint8_t tmp[4096];
        while (done < cb) {
            size_t n = 0;
            {
                tt::SysvScopedLock lk2(mu_);
                size_t avail = read_pos_ < read_buf_.size() ? (read_buf_.size() - read_pos_) : 0;
                n = std::min<size_t>(std::min<size_t>((size_t)cb - done, sizeof(tmp)), avail);
                if (n > 0) {
                    memcpy(tmp, read_buf_.data() + read_pos_, n);
                    read_pos_ += n;
                }
            }
            if (!n) break;
            if (!tt_probe_poke_copy((uint8_t *)pv + done, tmp, n)) {
                tt::SysvScopedLock lk2(mu_);
                if (read_pos_ >= n) read_pos_ -= n;
                return E_POINTER;
            }
            done += n;
        }
        if (pcbRead && !p4_poke_u32(pcbRead, (ULONG)done)) return E_POINTER;
        return done > 0 ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Seek(int64_t dlibMove, DWORD dwOrigin, uint64_t *plibNewPosition) override {
        if (plibNewPosition && !tt_mem_writable(plibNewPosition, sizeof(uint64_t))) return E_POINTER;
        tt::ScopedLock lk2(mu_);
        int64_t base = dwOrigin == 0 ? 0 : (dwOrigin == 1 ? (int64_t)read_pos_ : (int64_t)read_buf_.size());
        int64_t next = 0;
        if (dwOrigin > 2 || __builtin_add_overflow(base, dlibMove, &next) || next < 0) {
            lk2.unlock();
            return (HRESULT)0x80030019u;
        }
        read_pos_ = std::min<size_t>((size_t)next, read_buf_.size());
        uint64_t pos = read_pos_;
        lk2.unlock();
        if (plibNewPosition && !p4_poke_u64(plibNewPosition, pos)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI LockRequest(DWORD) override { return S_OK; }
    HRESULT WINAPI UnlockRequest() override { return S_OK; }
};

static HRESULT create_mime_html_protocol_agg(tt::IUnknown *pOuter, const GUID &riid, void **ppv)
{
    HRESULT err = E_POINTER;
    const GUID *piid = sat_probe_qi(riid, ppv, &err);
    if (!piid) return err;
    if (pOuter) {
        if (!(*piid == IID_IUnknown)) return (HRESULT)0x80040110; /* CLASS_E_NOAGGREGATION */
        if (!sat_unk_vtable_ok(pOuter)) return E_INVALIDARG;
    }
    return tt::finish_agg(new (std::nothrow) MimeHtmlProtocolImpl(), pOuter, *piid, ppv);
}

static HRESULT create_inetcomm_object(const GUID &clsid, const GUID &riid, void **ppv)
{
    HRESULT err = E_POINTER;
    const GUID *piid = sat_probe_qi(riid, ppv, &err);
    if (!piid) return err;
    if (!is_known_inetcomm_clsid(clsid)) return (HRESULT)0x80040111; /* CLASS_E_CLASSNOTAVAILABLE */
    if (clsid == CLSID_MimeHtmlProtocol_) {
        return create_mime_html_protocol_agg(nullptr, *piid, ppv);
    }
    if (clsid == CLSID_IVirtualStream_) {
        VirtualStreamImpl *s = new (std::nothrow) VirtualStreamImpl();
        if (!s) return E_OUTOFMEMORY;
        HRESULT hr = s->QueryInterface(*piid, ppv);
        s->Release();
        return hr;
    }
    if (clsid == CLSID_IMimeAllocator_) {
        MimeAllocatorImpl *a = new (std::nothrow) MimeAllocatorImpl();
        if (!a) return E_OUTOFMEMORY;
        HRESULT hr = a->QueryInterface(*piid, ppv);
        a->Release();
        return hr;
    }
    if (clsid == CLSID_IMimeBody_) {
        MimeBodyImpl *b = new (std::nothrow) MimeBodyImpl();
        if (!b) return E_OUTOFMEMORY;
        HRESULT hr = b->QueryInterface(*piid, ppv);
        b->Release();
        return hr;
    }
    if (clsid == CLSID_IMimeMessage_) {
        MimeMessageImpl *m = new (std::nothrow) MimeMessageImpl();
        if (!m) return E_OUTOFMEMORY;
        HRESULT hr = m->QueryInterface(*piid, ppv);
        m->Release();
        return hr;
    }
    if (clsid == CLSID_IMimeSecurity_) {
        MimeSecurityImpl *sec = new (std::nothrow) MimeSecurityImpl();
        if (!sec) return E_OUTOFMEMORY;
        HRESULT hr = sec->QueryInterface(*piid, ppv);
        sec->Release();
        return hr;
    }
    GUID primary = IID_IMimeSecurity_;
    if (clsid == CLSID_ISMTPTransport_ || clsid == CLSID_ISMTPTransport2_) primary = IID_ISMTPTransport_;
    else if (clsid == CLSID_IPOP3Transport_) primary = IID_IPOP3Transport_;
    else if (clsid == CLSID_IIMAPTransport_) primary = IID_IIMAPTransport_;
    else if (clsid == CLSID_INNTPTransport_) primary = IID_INNTPTransport_;
    else if (clsid == CLSID_IMimeSecurity_) primary = IID_IMimeSecurity_;
    else primary = *piid;
    InetCommObject *o = new (std::nothrow) InetCommObject(primary);
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(*piid, ppv);
    o->Release();
    return hr;
}

template <const GUID *CLSID_PTR>
static HRESULT create_inetcomm_for(const GUID &riid, void **ppv) {
    return create_inetcomm_object(*CLSID_PTR, riid, ppv);
}

struct IClassFactory_sat : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *pUnkOuter, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI LockServer(BOOL fLock) = 0;
};

extern const GUID CLSID_StillImage_;
static HRESULT create_still_image_agg(tt::IUnknown *pOuter, const GUID &riid, void **ppv);

struct GenericClassFactory final : IClassFactory_sat {
    std::atomic<ULONG> ref_{1};
    GUID clsid_;
    HRESULT (*fn_)(const GUID &, const GUID &, void **);
    GenericClassFactory(const GUID &c, HRESULT (*f)(const GUID &, const GUID &, void **)) : clsid_(c), fn_(f) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        HRESULT err = E_POINTER;
        const GUID *piid = sat_probe_qi(riid, ppv, &err);
        if (!piid) return err;
        if (*piid == IID_IUnknown || *piid == IID_IClassFactory_)
            return tt::com_publish(ppv, static_cast<IClassFactory_sat *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = ref_.fetch_sub(1) - 1; if (!r) tt_com_delete_ms(this); return r; }
    HRESULT WINAPI CreateInstance(tt::IUnknown *pOuter, const GUID &riid, void **ppv) override {
        if (clsid_ == CLSID_MimeHtmlProtocol_) return create_mime_html_protocol_agg(pOuter, riid, ppv);
        if (clsid_ == CLSID_StillImage_) return create_still_image_agg(pOuter, riid, ppv);
        if (!tt::com_clear(ppv)) return E_POINTER;
        if (pOuter) return (HRESULT)0x80040110; /* CLASS_E_NOAGGREGATION */
        return fn_(clsid_, riid, ppv);
    }
    HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
};

[[gnu::noinline]] static WINAPI HRESULT create_generic_cf_ms(const GUID &rclsid, const GUID &riid, void **ppv,
                                                             HRESULT (*fn)(const GUID &, const GUID &, void **))
{
    GenericClassFactory *cf = new (std::nothrow) GenericClassFactory(rclsid, fn);
    if (!cf) return E_OUTOFMEMORY;
    HRESULT hr = cf->QueryInterface(riid, ppv);
    cf->Release();
    return hr;
}

static std::atomic<DWORD> g_mime_compat_mode{0};

/* ==================================================================
 * 4. STI (StillImage COM) & WIASERVC (WiaDevMgr COM) & PSTOREC (IPStore COM)
 * ================================================================== */
TT_GUID(CLSID_StillImage_,  0xb323f8e0, 0x2e68, 0x11d0, 0x90, 0xea, 0x00, 0xaa, 0x00, 0x60, 0xf8, 0x6c);
TT_GUID(IID_IStillImageW_,  0x641bd880, 0x2dc8, 0x11d0, 0x90, 0xea, 0x00, 0xaa, 0x00, 0x60, 0xf8, 0x6c);
TT_GUID(IID_IStillImageA_,  0x641bd881, 0x2dc8, 0x11d0, 0x90, 0xea, 0x00, 0xaa, 0x00, 0x60, 0xf8, 0x6c);

struct IStillImage_sat : tt::IUnknown {
    virtual HRESULT WINAPI Initialize(HINSTANCE hinst, DWORD dwVersion) = 0;
    virtual HRESULT WINAPI GetDeviceList(DWORD dwType, DWORD dwFlags, DWORD *pdwItemsReturned, LPVOID *ppBuffer) = 0;
    virtual HRESULT WINAPI GetDeviceInfo(void *pwszDeviceName, LPVOID *ppBuffer) = 0;
    virtual HRESULT WINAPI CreateDevice(void *pwszDeviceName, DWORD dwMode, void **pDevice, tt::IUnknown *pUnkOuter) = 0;
    virtual HRESULT WINAPI GetDeviceValue(void *pwszDeviceName, void *pValueName, DWORD *pType, BYTE *pData, DWORD *cbData) = 0;
    virtual HRESULT WINAPI SetDeviceValue(void *pwszDeviceName, void *pValueName, DWORD type, BYTE *pData, DWORD cbData) = 0;
    virtual HRESULT WINAPI GetSTILaunchInformation(void *pwszDeviceName, DWORD *pdwEventCode, void *pwszEventName) = 0;
    virtual HRESULT WINAPI RegisterLaunchApplication(void *pwszAppName, void *pwszCommandLine) = 0;
    virtual HRESULT WINAPI UnregisterLaunchApplication(void *pwszAppName) = 0;
    virtual HRESULT WINAPI EnableHwNotifications(const void *pwszDeviceName, BOOL bNewState) = 0;
    virtual HRESULT WINAPI GetHwNotificationState(const void *pwszDeviceName, BOOL *pbCurrentState) = 0;
    virtual HRESULT WINAPI RefreshDeviceBus(const void *pwszDeviceName) = 0;
    virtual HRESULT WINAPI LaunchApplicationForDevice(void *pwszDeviceName, void *pwszAppName, void *pStiNotify) = 0;
    virtual HRESULT WINAPI SetupDeviceParameters(void *pDevInfo) = 0;
    virtual HRESULT WINAPI WriteToErrorLog(DWORD dwMessageType, const void *pszMessage) = 0;
};

struct StillImageImpl final : tt::AggCom<StillImageImpl, IStillImage_sat> {
    HRESULT inner_qi(const GUID &riid, void **ppv) {
        HRESULT err = E_POINTER;
        const GUID *piid = sat_probe_qi(riid, ppv, &err);
        if (!piid) return err;
        return qi(*piid, ppv, { &IID_IStillImageW_, &IID_IStillImageA_ });
    }
    HRESULT WINAPI Initialize(HINSTANCE, DWORD) override { return S_OK; }
    HRESULT WINAPI GetDeviceList(DWORD, DWORD, DWORD *pdwItems, LPVOID *ppBuf) override {
        if (pdwItems && !tt_mem_writable(pdwItems, sizeof(DWORD))) return E_POINTER;
        if (ppBuf && !tt_mem_writable(ppBuf, sizeof(LPVOID))) return E_POINTER;
        if (pdwItems && !p4_poke_u32(pdwItems, 0u)) return E_POINTER;
        if (ppBuf && !tt::com_clear(ppBuf)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetDeviceInfo(void *, LPVOID *ppBuf) override {
        if (ppBuf && !tt::com_clear(ppBuf)) return E_POINTER;
        return (HRESULT)0x80070002;
    }
    HRESULT WINAPI CreateDevice(void *, DWORD, void **pDev, tt::IUnknown *) override {
        if (pDev && !tt::com_clear(pDev)) return E_POINTER;
        return (HRESULT)0x80070002;
    }
    HRESULT WINAPI GetDeviceValue(void *, void *, DWORD *, BYTE *, DWORD *) override { return (HRESULT)0x80070002; }
    HRESULT WINAPI SetDeviceValue(void *, void *, DWORD, BYTE *, DWORD) override { return (HRESULT)0x80070002; }
    HRESULT WINAPI GetSTILaunchInformation(void *, DWORD *, void *) override { return E_FAIL; }
    HRESULT WINAPI RegisterLaunchApplication(void *, void *) override { return S_OK; }
    HRESULT WINAPI UnregisterLaunchApplication(void *) override { return S_OK; }
    HRESULT WINAPI EnableHwNotifications(const void *, BOOL) override { return S_OK; }
    HRESULT WINAPI GetHwNotificationState(const void *, BOOL *pb) override {
        if (pb && !p4_poke_u32(pb, 0u)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI RefreshDeviceBus(const void *) override { return S_OK; }
    HRESULT WINAPI LaunchApplicationForDevice(void *, void *, void *) override { return E_FAIL; }
    HRESULT WINAPI SetupDeviceParameters(void *) override { return S_OK; }
    HRESULT WINAPI WriteToErrorLog(DWORD, const void *) override { return S_OK; }
};

static HRESULT create_still_image_agg(tt::IUnknown *pOuter, const GUID &riid, void **ppv)
{
    HRESULT err = E_POINTER;
    const GUID *piid = sat_probe_qi(riid, ppv, &err);
    if (!piid) return err;
    if (pOuter) {
        if (!(*piid == IID_IUnknown)) return (HRESULT)0x80040110; /* CLASS_E_NOAGGREGATION */
        if (!sat_unk_vtable_ok(pOuter)) return E_INVALIDARG;
    }
    return tt::finish_agg(new (std::nothrow) StillImageImpl(), pOuter, *piid, ppv);
}

static HRESULT create_still_image(const GUID &, const GUID &riid, void **ppv)
{
    return create_still_image_agg(nullptr, riid, ppv);
}

TT_GUID(CLSID_WiaDevMgr_,       0xa1f4e726, 0x8cf1, 0x11d1, 0xbf, 0x92, 0x00, 0x60, 0x08, 0x1e, 0xd8, 0x11);
TT_GUID(IID_IWiaDevMgr_,        0x5eb2502a, 0x8cf1, 0x11d1, 0xbf, 0x92, 0x00, 0x60, 0x08, 0x1e, 0xd8, 0x11);
TT_GUID(CLSID_WiaDevMgr2_,      0xb6c292bc, 0x7c88, 0x41ee, 0x8b, 0x54, 0x8e, 0xc9, 0x26, 0x17, 0xe5, 0x99);
TT_GUID(IID_IWiaDevMgr2_,       0x79c07cf1, 0xcbdd, 0x41ee, 0x8e, 0xc3, 0xf0, 0x00, 0x80, 0xca, 0xda, 0x7a);
TT_GUID(IID_IEnumWIA_DEV_INFO_, 0x5e38b83c, 0x8cf1, 0x11d1, 0xbf, 0x92, 0x00, 0x60, 0x08, 0x1e, 0xd8, 0x11);

static constexpr HRESULT WIA_ERROR_OFFLINE_         = (HRESULT)0x80210005;
static constexpr HRESULT WIA_S_NO_DEVICE_AVAILABLE_ = (HRESULT)0x80210015;

struct IEnumWIA_DEV_INFO_sat : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, void **rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(void **ppIEnum) = 0;
    virtual HRESULT WINAPI GetCount(ULONG *celt) = 0;
};

struct EnumWiaDevInfoImpl final : IEnumWIA_DEV_INFO_sat {
    std::atomic<ULONG> ref_{1};
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        HRESULT err = E_POINTER;
        const GUID *piid = sat_probe_qi(riid, ppv, &err);
        if (!piid) return err;
        if (*piid == IID_IUnknown || *piid == IID_IEnumWIA_DEV_INFO_)
            return tt::com_publish(ppv, static_cast<IEnumWIA_DEV_INFO_sat *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = ref_.fetch_sub(1) - 1; if (!r) tt_com_delete_ms(this); return r; }
    HRESULT WINAPI Next(ULONG celt, void **rgelt, ULONG *pceltFetched) override {
        if (pceltFetched && !tt_mem_writable(pceltFetched, sizeof(ULONG))) return E_POINTER;
        if (celt > 0) {
            size_t bytes = 0;
            if (!rgelt || !tt::checked_mul((size_t)celt, sizeof(void *), &bytes) || !tt_mem_writable(rgelt, bytes))
                return E_POINTER;
        }
        if (celt > 1 && !pceltFetched) return E_INVALIDARG;
        if (pceltFetched && !p4_poke_u32(pceltFetched, 0u)) return E_POINTER;
        return celt == 0 ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override { return celt == 0 ? S_OK : S_FALSE; }
    HRESULT WINAPI Reset() override { return S_OK; }
    HRESULT WINAPI Clone(void **ppIEnum) override {
        if (!ppIEnum || !tt::com_clear(ppIEnum)) return E_POINTER;
        auto *e = new (std::nothrow) EnumWiaDevInfoImpl();
        return tt::com_publish_owned(ppIEnum, static_cast<IEnumWIA_DEV_INFO_sat *>(e), e);
    }
    HRESULT WINAPI GetCount(ULONG *celt) override {
        if (!celt || !p4_poke_u32(celt, 0u)) return E_POINTER;
        return S_OK;
    }
};

struct IWiaDevMgr_sat : tt::IUnknown {
    virtual HRESULT WINAPI EnumDeviceInfo(LONG lFlag, void **ppIEnum) = 0;
    virtual HRESULT WINAPI CreateDevice(BSTR bstrDeviceID, void **ppWiaItemRoot) = 0;
    virtual HRESULT WINAPI SelectDeviceDlg(HWND hwndParent, LONG lDeviceType, LONG lFlags, BSTR *pbstrDeviceID, void **ppItemRoot) = 0;
    virtual HRESULT WINAPI SelectDeviceDlgID(HWND hwndParent, LONG lDeviceType, LONG lFlags, BSTR *pbstrDeviceID) = 0;
    virtual HRESULT WINAPI GetImageDlg(HWND hwndParent, LONG lDeviceType, LONG lFlags, LONG lIntent, void *pItemRoot, BSTR bstrFilename, GUID *pguidFormat) = 0;
    virtual HRESULT WINAPI RegisterEventCallbackProgram(LONG lFlags, BSTR bstrDeviceID, const GUID *pEventGUID, BSTR bstrCommandline, BSTR bstrName, BSTR bstrDescription, BSTR bstrIcon) = 0;
    virtual HRESULT WINAPI RegisterEventCallbackInterface(LONG lFlags, BSTR bstrDeviceID, const GUID *pEventGUID, tt::IUnknown *pEventCallback, tt::IUnknown **pEventObject) = 0;
    virtual HRESULT WINAPI RegisterEventCallbackCLSID(LONG lFlags, BSTR bstrDeviceID, const GUID *pEventGUID, const GUID *pClsID, BSTR bstrName, BSTR bstrDescription, BSTR bstrIcon) = 0;
    virtual HRESULT WINAPI AddDeviceDlg(HWND hwndParent, LONG lFlags) = 0;
};

struct WiaDevMgrImpl final : IWiaDevMgr_sat {
    std::atomic<ULONG> ref_{1};
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        HRESULT err = E_POINTER;
        const GUID *piid = sat_probe_qi(riid, ppv, &err);
        if (!piid) return err;
        if (*piid == IID_IUnknown || *piid == IID_IWiaDevMgr_)
            return tt::com_publish(ppv, static_cast<IWiaDevMgr_sat *>(this), this);
        return *piid == orpc::IID_TitaniaInprocProxy ? E_INVALIDARG : E_NOINTERFACE;   /* as WiaDevMgr2 */
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = ref_.fetch_sub(1) - 1; if (!r) tt_com_delete_ms(this); return r; }
    HRESULT WINAPI EnumDeviceInfo(LONG, void **pp) override {
        if (!pp || !tt::com_clear(pp)) return E_POINTER;
        auto *e = new (std::nothrow) EnumWiaDevInfoImpl();
        return tt::com_publish_owned(pp, static_cast<IEnumWIA_DEV_INFO_sat *>(e), e);
    }
    HRESULT WINAPI CreateDevice(BSTR id, void **pp) override {
        if (!tt::com_clear(pp)) return E_POINTER;
        if (!id) return E_INVALIDARG;
        return WIA_ERROR_OFFLINE_;
    }
    HRESULT WINAPI SelectDeviceDlg(HWND, LONG, LONG, BSTR *id, void **pp) override {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        if (id && !tt_mem_writable(id, sizeof(BSTR))) return E_POINTER;
        if (id && !tt::com_clear(id)) return E_POINTER;
        if (!tt::com_clear(pp)) return E_POINTER;
        return WIA_S_NO_DEVICE_AVAILABLE_;
    }
    HRESULT WINAPI SelectDeviceDlgID(HWND, LONG, LONG, BSTR *id) override {
        if (!id || !tt::com_clear(id)) return E_POINTER;
        return WIA_S_NO_DEVICE_AVAILABLE_;
    }
    HRESULT WINAPI GetImageDlg(HWND, LONG, LONG, LONG, void *, BSTR, GUID *fmt) override {
        if (fmt && !tt_mem_writable(fmt, sizeof(GUID))) return E_POINTER;
        return WIA_S_NO_DEVICE_AVAILABLE_;
    }
    HRESULT WINAPI RegisterEventCallbackProgram(LONG, BSTR, const GUID *ev, BSTR, BSTR, BSTR, BSTR) override {
        if (!ev || !tt_mem_readable(ev, sizeof(GUID))) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI RegisterEventCallbackInterface(LONG, BSTR, const GUID *ev, tt::IUnknown *cb, tt::IUnknown **pp) override {
        if (pp && !tt::com_clear(pp)) return E_POINTER;
        if (!ev || !tt_mem_readable(ev, sizeof(GUID)) || !tt_probe_com_iface(cb, 4, true)) return E_INVALIDARG;
        return WIA_ERROR_OFFLINE_;
    }
    HRESULT WINAPI RegisterEventCallbackCLSID(LONG, BSTR, const GUID *ev, const GUID *clsid, BSTR, BSTR, BSTR) override {
        if (!ev || !tt_mem_readable(ev, sizeof(GUID)) || !clsid || !tt_mem_readable(clsid, sizeof(GUID))) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI AddDeviceDlg(HWND, LONG) override { return S_FALSE; }
};

struct IWiaDevMgr2_sat : tt::IUnknown {
    virtual HRESULT WINAPI EnumDeviceInfo(LONG lFlags, void **ppIEnum) = 0;
    virtual HRESULT WINAPI CreateDevice(LONG lFlags, BSTR bstrDeviceID, void **ppWiaItem2Root) = 0;
    virtual HRESULT WINAPI SelectDeviceDlg(HWND hwndParent, LONG lDeviceType, LONG lFlags, BSTR *pbstrDeviceID, void **ppItemRoot) = 0;
    virtual HRESULT WINAPI SelectDeviceDlgID(HWND hwndParent, LONG lDeviceType, LONG lFlags, BSTR *pbstrDeviceID) = 0;
    virtual HRESULT WINAPI RegisterEventCallbackInterface(LONG lFlags, BSTR bstrDeviceID, const GUID *pEventGUID, tt::IUnknown *pIWiaEventCallback, tt::IUnknown **pEventObject) = 0;
    virtual HRESULT WINAPI RegisterEventCallbackProgram(LONG lFlags, BSTR bstrDeviceID, const GUID *pEventGUID, BSTR bstrFullAppName, BSTR bstrCommandLineArg, BSTR bstrName, BSTR bstrDescription, BSTR bstrIcon) = 0;
    virtual HRESULT WINAPI RegisterEventCallbackCLSID(LONG lFlags, BSTR bstrDeviceID, const GUID *pEventGUID, const GUID *pClsID, BSTR bstrName, BSTR bstrDescription, BSTR bstrIcon) = 0;
    virtual HRESULT WINAPI GetImageDlg(LONG lFlags, BSTR bstrDeviceID, HWND hwndParent, BSTR bstrFolderName, BSTR bstrFilename, LONG *plNumFiles, BSTR **ppbstrFilePaths, void **ppItem) = 0;
};

struct WiaDevMgr2Impl final : IWiaDevMgr2_sat {
    std::atomic<ULONG> ref_{1};
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        HRESULT err = E_POINTER;
        const GUID *piid = sat_probe_qi(riid, ppv, &err);
        if (!piid) return err;
        if (*piid == IID_IUnknown || *piid == IID_IWiaDevMgr2_)
            return tt::com_publish(ppv, static_cast<IWiaDevMgr2_sat *>(this), this);
        return *piid == orpc::IID_TitaniaInprocProxy ? E_INVALIDARG : E_NOINTERFACE;   /* a service's proxy refuses CoAllowSetForegroundWindow (sweep183 q1440.front.*) */
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = ref_.fetch_sub(1) - 1; if (!r) tt_com_delete_ms(this); return r; }
    HRESULT WINAPI EnumDeviceInfo(LONG, void **pp) override {
        if (!pp || !tt::com_clear(pp)) return E_POINTER;
        auto *e = new (std::nothrow) EnumWiaDevInfoImpl();
        return tt::com_publish_owned(pp, static_cast<IEnumWIA_DEV_INFO_sat *>(e), e);
    }
    HRESULT WINAPI CreateDevice(LONG, BSTR id, void **pp) override {
        if (!tt::com_clear(pp)) return E_POINTER;
        if (!id) return E_INVALIDARG;
        return WIA_ERROR_OFFLINE_;
    }
    HRESULT WINAPI SelectDeviceDlg(HWND, LONG, LONG, BSTR *id, void **pp) override {
        if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_POINTER;
        if (id && !tt_mem_writable(id, sizeof(BSTR))) return E_POINTER;
        if (id && !tt::com_clear(id)) return E_POINTER;
        if (!tt::com_clear(pp)) return E_POINTER;
        return WIA_S_NO_DEVICE_AVAILABLE_;
    }
    HRESULT WINAPI SelectDeviceDlgID(HWND, LONG, LONG, BSTR *id) override {
        if (!id || !tt::com_clear(id)) return E_POINTER;
        return WIA_S_NO_DEVICE_AVAILABLE_;
    }
    HRESULT WINAPI RegisterEventCallbackInterface(LONG, BSTR, const GUID *ev, tt::IUnknown *cb, tt::IUnknown **pp) override {
        if (pp && !tt::com_clear(pp)) return E_POINTER;
        if (!ev || !tt_mem_readable(ev, sizeof(GUID)) || !tt_probe_com_iface(cb, 4, true)) return E_INVALIDARG;
        return WIA_ERROR_OFFLINE_;
    }
    HRESULT WINAPI RegisterEventCallbackProgram(LONG, BSTR, const GUID *ev, BSTR, BSTR, BSTR, BSTR, BSTR) override {
        if (!ev || !tt_mem_readable(ev, sizeof(GUID))) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI RegisterEventCallbackCLSID(LONG, BSTR, const GUID *ev, const GUID *clsid, BSTR, BSTR, BSTR) override {
        if (!ev || !tt_mem_readable(ev, sizeof(GUID)) || !clsid || !tt_mem_readable(clsid, sizeof(GUID))) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI GetImageDlg(LONG, BSTR, HWND, BSTR, BSTR, LONG *nfiles, BSTR **paths, void **item) override {
        if (nfiles && !tt_mem_writable(nfiles, sizeof(LONG))) return E_POINTER;
        if (paths && !tt_mem_writable(paths, sizeof(BSTR *))) return E_POINTER;
        if (item && !tt_mem_writable(item, sizeof(void *))) return E_POINTER;
        if (nfiles && !p4_poke_u32(nfiles, 0u)) return E_POINTER;
        if (paths && !tt::com_clear(paths)) return E_POINTER;
        if (item && !tt::com_clear(item)) return E_POINTER;
        return WIA_S_NO_DEVICE_AVAILABLE_;
    }
};

static HRESULT create_wia_devmgr(const GUID &riid, void **ppv)
{
    HRESULT err = E_POINTER;
    const GUID *piid = sat_probe_qi(riid, ppv, &err);
    if (!piid) return err;
    WiaDevMgrImpl *w = new (std::nothrow) WiaDevMgrImpl();
    if (!w) return E_OUTOFMEMORY;
    HRESULT hr = w->QueryInterface(*piid, ppv);
    w->Release();
    return hr;
}

static HRESULT create_wia_devmgr2(const GUID &riid, void **ppv)
{
    HRESULT err = E_POINTER;
    const GUID *piid = sat_probe_qi(riid, ppv, &err);
    if (!piid) return err;
    WiaDevMgr2Impl *w = new (std::nothrow) WiaDevMgr2Impl();
    if (!w) return E_OUTOFMEMORY;
    HRESULT hr = w->QueryInterface(*piid, ppv);
    w->Release();
    return hr;
}

/* ---- PStoreC: Real in-memory IPStore COM implementation ---- */
TT_GUID(IID_IPStore_,             0x5a6f1ec0, 0x2db1, 0x11d0, 0x8c, 0x39, 0x00, 0xc0, 0x4f, 0xd9, 0x12, 0x6b);
TT_GUID(IID_IEnumPStoreProviders_, 0x789c1cbf, 0x31ee, 0x11d0, 0x8c, 0x39, 0x00, 0xc0, 0x4f, 0xd9, 0x12, 0x6b);
TT_GUID(CLSID_PStoreBase_,        0xdf9d8cd0, 0x1501, 0x11d1, 0x8c, 0x7a, 0x00, 0xc0, 0x4f, 0xc2, 0x97, 0xeb);

struct PST_PROVIDERINFO_ {
    DWORD cbSize;
    GUID ID;
    DWORD Capabilities;
    LPWSTR szProviderName;
};

struct PST_TYPEINFO_ {
    DWORD cbSize;
    LPWSTR szDisplayName;
};

struct IPStore_sat : tt::IUnknown {
    virtual HRESULT WINAPI GetInfo(PST_PROVIDERINFO_ **ppProperties) = 0;
    virtual HRESULT WINAPI GetProvParam(DWORD dwParam, DWORD *pcbData, BYTE **ppbData, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI SetProvParam(DWORD dwParam, DWORD cbData, BYTE *pbData, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI CreateType(DWORD Key, const GUID *pType, PST_TYPEINFO_ *pInfo, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetTypeInfo(DWORD Key, const GUID *pType, PST_TYPEINFO_ **ppInfo, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI DeleteType(DWORD Key, const GUID *pType, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI CreateSubtype(DWORD Key, const GUID *pType, const GUID *pSubtype, PST_TYPEINFO_ *pInfo, void *pRules, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetSubtypeInfo(DWORD Key, const GUID *pType, const GUID *pSubtype, PST_TYPEINFO_ **ppInfo, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI DeleteSubtype(DWORD Key, const GUID *pType, const GUID *pSubtype, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI ReadAccessRuleset(DWORD Key, const GUID *pType, const GUID *pSubtype, void **ppRules, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI WriteAccessRuleset(DWORD Key, const GUID *pType, const GUID *pSubtype, void *pRules, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI EnumTypes(DWORD Key, DWORD dwFlags, void **ppenum) = 0;
    virtual HRESULT WINAPI EnumSubtypes(DWORD Key, const GUID *pType, DWORD dwFlags, void **ppenum) = 0;
    virtual HRESULT WINAPI DeleteItem(DWORD Key, const GUID *pItemType, const GUID *pItemSubtype, LPCWSTR szItemName, void *pPromptInfo, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI ReadItem(DWORD Key, const GUID *pItemType, const GUID *pItemSubtype, LPCWSTR szItemName, DWORD *pcbData, BYTE **ppbData, void *pPromptInfo, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI WriteItem(DWORD Key, const GUID *pItemType, const GUID *pItemSubtype, LPCWSTR szItemName, DWORD cbData, BYTE *pbData, void *pPromptInfo, DWORD dwDefaultConfirmationStyle, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI OpenItem(DWORD Key, const GUID *pItemType, const GUID *pItemSubtype, LPCWSTR szItemName, DWORD ModeFlags, void *pPromptInfo, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI CloseItem(DWORD Key, const GUID *pItemType, const GUID *pItemSubtype, LPCWSTR szItemName, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI EnumItems(DWORD Key, const GUID *pItemType, const GUID *pItemSubtype, DWORD dwFlags, void **ppenum) = 0;
};

static std::string format_guid_hex(const GUID *g)
{
    static constexpr GUID kZeroGuid = {};
    return tt_guid_format_a(g ? *g : kZeroGuid, true, false);
}

static std::string pstore_key_str(DWORD key, const GUID *t, const GUID *st, LPCWSTR name)
{
    char hdr[32];
    snprintf(hdr, sizeof(hdr), "%u:", key);
    return std::string(hdr) + format_guid_hex(t) + ":" + format_guid_hex(st) + ":" + w2a(name);
}

static pthread_mutex_t g_pstore_mu = PTHREAD_MUTEX_INITIALIZER;
static std::map<std::string, SatFallibleBuf> g_pstore_items;

struct PStoreImpl final : IPStore_sat {
    std::atomic<ULONG> ref_{1};
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        HRESULT err = E_POINTER;
        const GUID *piid = sat_probe_qi(riid, ppv, &err);
        if (!piid) return err;
        if (*piid == IID_IUnknown || *piid == IID_IPStore_)
            return tt::com_publish(ppv, static_cast<IPStore_sat *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = ref_.fetch_sub(1) - 1; if (!r) tt_com_delete_ms(this); return r; }
    HRESULT WINAPI GetInfo(PST_PROVIDERINFO_ **pp) override {
        if (!tt::com_clear(pp)) return E_POINTER;
        static const WCHAR pname[] = { 'B','a','s','e',' ','P','r','o','v','i','d','e','r',0 };
        size_t sz = sizeof(PST_PROVIDERINFO_) + sizeof(pname);
        PST_PROVIDERINFO_ *info = (PST_PROVIDERINFO_ *)tt_CoTaskMemAlloc(sz);
        if (!info) return E_OUTOFMEMORY;
        info->cbSize = sizeof(PST_PROVIDERINFO_);
        info->ID = CLSID_PStoreBase_;
        info->Capabilities = 0;
        info->szProviderName = (LPWSTR)(info + 1);
        memcpy(info->szProviderName, pname, sizeof(pname));
        if (!p4_poke_ptr(pp, info)) {
            tt_CoTaskMemFree(info);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI GetProvParam(DWORD, DWORD *pcb, BYTE **ppb, DWORD) override {
        if (pcb && !tt_mem_writable(pcb, sizeof(DWORD))) return E_POINTER;
        if (ppb && !tt_mem_writable(ppb, sizeof(BYTE *))) return E_POINTER;
        if (pcb && !p4_poke_u32(pcb, 0u)) return E_POINTER;
        if (ppb && !zero_out(ppb)) return E_POINTER;
        return (HRESULT)0x800C0005;
    }
    HRESULT WINAPI SetProvParam(DWORD, DWORD, BYTE *, DWORD) override { return S_OK; }
    HRESULT WINAPI CreateType(DWORD, const GUID *t, PST_TYPEINFO_ *, DWORD) override {
        return (t && tt_mem_readable(t, sizeof(GUID))) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetTypeInfo(DWORD, const GUID *, PST_TYPEINFO_ **pp, DWORD) override {
        if (pp && !tt::com_clear(pp)) return E_POINTER;
        return (HRESULT)0x800C0005;
    }
    HRESULT WINAPI DeleteType(DWORD, const GUID *t, DWORD) override {
        return (t && tt_mem_readable(t, sizeof(GUID))) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI CreateSubtype(DWORD, const GUID *t, const GUID *st, PST_TYPEINFO_ *, void *, DWORD) override {
        return (t && st && tt_mem_readable(t, sizeof(GUID)) && tt_mem_readable(st, sizeof(GUID))) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI GetSubtypeInfo(DWORD, const GUID *, const GUID *, PST_TYPEINFO_ **pp, DWORD) override {
        if (pp && !tt::com_clear(pp)) return E_POINTER;
        return (HRESULT)0x800C0005;
    }
    HRESULT WINAPI DeleteSubtype(DWORD, const GUID *t, const GUID *st, DWORD) override {
        return (t && st && tt_mem_readable(t, sizeof(GUID)) && tt_mem_readable(st, sizeof(GUID))) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI ReadAccessRuleset(DWORD, const GUID *, const GUID *, void **pp, DWORD) override {
        if (pp && !tt::com_clear(pp)) return E_POINTER;
        return (HRESULT)0x800C0005; /* PST_E_TYPE_NO_EXISTS */
    }
    HRESULT WINAPI WriteAccessRuleset(DWORD, const GUID *, const GUID *, void *, DWORD) override { return S_OK; }
    HRESULT WINAPI EnumTypes(DWORD, DWORD, void **pp) override {
        if (pp && !tt::com_clear(pp)) return E_POINTER;
        return S_FALSE;
    }
    HRESULT WINAPI EnumSubtypes(DWORD, const GUID *, DWORD, void **pp) override {
        if (pp && !tt::com_clear(pp)) return E_POINTER;
        return S_FALSE;
    }
    HRESULT WINAPI DeleteItem(DWORD key, const GUID *t, const GUID *st, LPCWSTR name, void *, DWORD) override {
        if (!t || !st || !name || !tt_mem_readable(t, sizeof(GUID)) || !tt_mem_readable(st, sizeof(GUID)))
            return E_INVALIDARG;
        std::string k = pstore_key_str(key, t, st, name);
        tt::SysvScopedLock lk2(g_pstore_mu);
        size_t n = g_pstore_items.erase(k);
        lk2.unlock();
        return n ? S_OK : (HRESULT)0x800C0008; /* PST_E_ITEM_NO_EXISTS */
    }
    HRESULT WINAPI ReadItem(DWORD key, const GUID *t, const GUID *st, LPCWSTR name, DWORD *pcb, BYTE **ppb, void *, DWORD) override {
        if (!t || !st || !name || !pcb || !ppb ||
            !tt_mem_readable(t, sizeof(GUID)) || !tt_mem_readable(st, sizeof(GUID)) ||
            !tt_mem_writable(pcb, sizeof(DWORD)) || !tt_mem_writable(ppb, sizeof(BYTE *)))
            return E_INVALIDARG;
        if (!p4_poke_u32(pcb, 0u) || !tt::com_clear(ppb))
            return E_INVALIDARG;
        std::string k = pstore_key_str(key, t, st, name);
        tt::SysvScopedLock lk2(g_pstore_mu);
        auto it = g_pstore_items.find(k);
        if (it == g_pstore_items.end()) { lk2.unlock(); return (HRESULT)0x800C0008; }
        SatFallibleBuf data;
        bool copy_ok = data.copy_from(it->second);
        lk2.unlock();
        if (!copy_ok) return E_OUTOFMEMORY;
        BYTE *out = (BYTE *)tt_CoTaskMemAlloc(data.size() ? data.size() : 1);
        if (!out) return E_OUTOFMEMORY;
        if (!data.empty()) memcpy(out, data.data(), data.size());
        DWORD sz = (DWORD)data.size();
        if (!p4_poke_u32(pcb, sz)) { tt_CoTaskMemFree(out); return E_INVALIDARG; }
        if (!p4_poke_ptr(ppb, out)) {
            (void)p4_poke_u32(pcb, 0u);
            tt_CoTaskMemFree(out);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI WriteItem(DWORD key, const GUID *t, const GUID *st, LPCWSTR name, DWORD cb, BYTE *pb, void *, DWORD, DWORD) override {
        if (!t || !st || !name || !tt_mem_readable(t, sizeof(GUID)) || !tt_mem_readable(st, sizeof(GUID)))
            return E_INVALIDARG;
        if (cb && (!pb || !tt_mem_readable(pb, cb)))
            return E_INVALIDARG;
        std::string k = pstore_key_str(key, t, st, name);
        SatFallibleBuf val;
        if (!val.resize(cb)) return E_OUTOFMEMORY;
        if (cb && !tt_probe_peek_copy(val.data(), pb, cb)) return E_INVALIDARG;
        tt::SysvScopedLock lk2(g_pstore_mu);
        auto it = g_pstore_items.find(k);
        if (it != g_pstore_items.end()) {
            it->second = std::move(val);
        } else {
            if (!tt::try_alloc_probe(sizeof(decltype(g_pstore_items)::value_type) + sizeof(void *) * 4u + 64u)) {
                lk2.unlock();
                return E_OUTOFMEMORY;
            }
            g_pstore_items.emplace(std::move(k), std::move(val));
        }
        lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI OpenItem(DWORD key, const GUID *t, const GUID *st, LPCWSTR name, DWORD, void *, DWORD) override {
        if (!t || !st || !name || !tt_mem_readable(t, sizeof(GUID)) || !tt_mem_readable(st, sizeof(GUID)))
            return E_INVALIDARG;
        std::string k = pstore_key_str(key, t, st, name);
        tt::SysvScopedLock lk2(g_pstore_mu);
        bool exists = g_pstore_items.count(k) != 0;
        lk2.unlock();
        return exists ? S_OK : (HRESULT)0x800C0008;
    }
    HRESULT WINAPI CloseItem(DWORD, const GUID *, const GUID *, LPCWSTR, DWORD) override { return S_OK; }
    HRESULT WINAPI EnumItems(DWORD, const GUID *, const GUID *, DWORD, void **pp) override {
        if (pp && !tt::com_clear(pp)) return E_POINTER;
        return S_FALSE;
    }
};

struct IEnumPStoreProviders_sat : tt::IUnknown {
    virtual HRESULT WINAPI Next(DWORD celt, PST_PROVIDERINFO_ **rgelt, DWORD *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(DWORD celt) = 0;
    virtual HRESULT WINAPI Reset(void) = 0;
    virtual HRESULT WINAPI Clone(IEnumPStoreProviders_sat **ppenum) = 0;
};

static PST_PROVIDERINFO_ *alloc_pstore_base_info()
{
    static const WCHAR pname[] = { 'B','a','s','e',' ','P','r','o','v','i','d','e','r',0 };
    size_t sz = sizeof(PST_PROVIDERINFO_) + sizeof(pname);
    PST_PROVIDERINFO_ *info = (PST_PROVIDERINFO_ *)tt_CoTaskMemAlloc(sz);
    if (!info) return nullptr;
    info->cbSize = sizeof(PST_PROVIDERINFO_);
    info->ID = CLSID_PStoreBase_;
    info->Capabilities = 0;
    info->szProviderName = (LPWSTR)(info + 1);
    memcpy(info->szProviderName, pname, sizeof(pname));
    return info;
}

struct EnumPStoreProvidersImpl final : IEnumPStoreProviders_sat {
    std::atomic<ULONG> ref_{1};
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    DWORD pos_ = 0;
    ~EnumPStoreProvidersImpl() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override {
        HRESULT err = E_POINTER;
        const GUID *piid = sat_probe_qi(riid, ppv, &err);
        if (!piid) return err;
        if (*piid == IID_IUnknown || *piid == IID_IEnumPStoreProviders_)
            return tt::com_publish(ppv, static_cast<IEnumPStoreProviders_sat *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1) + 1; }
    ULONG WINAPI Release() override { ULONG r = ref_.fetch_sub(1) - 1; if (!r) tt_com_delete_ms(this); return r; }
    HRESULT WINAPI Next(DWORD celt, PST_PROVIDERINFO_ **rgelt, DWORD *pceltFetched) override {
        if (pceltFetched && !tt_mem_writable(pceltFetched, sizeof(DWORD))) return E_POINTER;
        if (celt == 0) {
            if (pceltFetched && !p4_poke_u32(pceltFetched, 0u)) return E_POINTER;
            return S_OK;
        }
        if (celt > 1 && !pceltFetched) return E_INVALIDARG;
        size_t bytes = 0;
        if (!rgelt || !tt::checked_mul((size_t)celt, sizeof(PST_PROVIDERINFO_ *), &bytes) ||
            !tt_mem_writable(rgelt, bytes))
            return E_POINTER;
        if (pceltFetched && !p4_poke_u32(pceltFetched, 0u)) return E_POINTER;
        bool take = false;
        {
            tt::ScopedLock lk(mu_);
            if (pos_ == 0) { pos_ = 1; take = true; }
        }
        if (!take) return S_FALSE;
        PST_PROVIDERINFO_ *info = alloc_pstore_base_info();
        if (!info) {
            tt::ScopedLock lk(mu_);
            pos_ = 0;
            return E_OUTOFMEMORY;
        }
        if (!p4_poke_ptr(&rgelt[0], info)) {
            tt_CoTaskMemFree(info);
            tt::ScopedLock lk(mu_);
            pos_ = 0;
            return E_POINTER;
        }
        if (pceltFetched && !p4_poke_u32(pceltFetched, 1u)) {
            (void)tt::com_clear(&rgelt[0]);
            tt_CoTaskMemFree(info);
            tt::ScopedLock lk(mu_);
            pos_ = 0;
            return E_POINTER;
        }
        return celt == 1 ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(DWORD celt) override {
        tt::ScopedLock lk(mu_);
        if (celt == 0) return S_OK;
        if (pos_ == 0) { pos_ = 1; return celt == 1 ? S_OK : S_FALSE; }
        return S_FALSE;
    }
    HRESULT WINAPI Reset(void) override {
        tt::ScopedLock lk(mu_);
        pos_ = 0;
        return S_OK;
    }
    HRESULT WINAPI Clone(IEnumPStoreProviders_sat **ppenum) override {
        if (!ppenum || !tt::com_clear(ppenum)) return E_POINTER;
        auto *c = new (std::nothrow) EnumPStoreProvidersImpl();
        if (!c) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock lk(mu_);
            c->pos_ = pos_;
        }
        return tt::com_publish_owned(ppenum, static_cast<IEnumPStoreProviders_sat *>(c), c);
    }
};

/* ==================================================================
 * 5. CRYPTDLL - Real Kerberos CRYPTO_SYSTEM / CHECKSUM_FUNCTION / RANDOM_NUMBER_GENERATOR
 * ================================================================== */
struct CRYPTO_SYSTEM_ {
    ULONG EncryptionType;
    ULONG BlockSize;
    ULONG ExportableEncryptionType;
    ULONG KeySize;
    ULONG HeaderSize;
    ULONG PreferredCheckSum;
    ULONG Attributes;
    LPCWSTR Name;
    void *Initialize;
    void *Encrypt;
    void *Decrypt;
    void *Finish;
    void *HashPassword;
    void *RandomKey;
    void *Control;
    void *PlainEncrypt;
    void *PlainDecrypt;
    void *DeriveKey;
};

struct CHECKSUM_FUNCTION_ {
    ULONG CheckSumType;
    ULONG CheckSumSize;
    ULONG Attributes;
    void *Initialize;
    void *Sum;
    void *Finalize;
    void *Finish;
    void *InitializeEx;
    void *InitializeEx2;
};

struct RANDOM_NUMBER_GENERATOR_ {
    ULONG Type;
    ULONG Attributes;
    void *GenerateRandomBits;
};

/* CRC-32 checksum (type 1: KERB_CHECKSUM_CRC32) */

/* The contexts the program holds. A call takes a reference: one that runs while another thread finishes the context works
 * on, and the last of them frees it (bug: a Finish during a Sum freed the memory under it). */
enum KrbCtxKind : uint8_t { KRB_CTX_CRC32 = 1, KRB_CTX_MD5 = 2, KRB_CTX_HMAC = 3, KRB_CTX_AES = 4, KRB_CTX_RC4 = 5 };
struct KrbCtx {
    std::atomic<uint32_t> refs{1};
    const KrbCtxKind kind;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;   /* one Sum or Finalize at a time */
    uint32_t crc = 0;
    EVP_MD_CTX *md = nullptr;       /* MD5; HMAC: the inner hash */
    EVP_MD_CTX *md_scratch = nullptr;   /* HMAC: reusable finalize scratch ctx */
    EVP_CIPHER_CTX *aes_cbc[2] = {};    /* AES: pre-keyed CBC ctxs ([0]=dec, [1]=enc) */
    EVP_CIPHER_CTX *aes_ecb[2] = {};    /* AES: pre-keyed ECB ctxs ([0]=dec, [1]=enc) */
    uint8_t key[256] = {};          /* AES, RC4: the key, HMAC: the outer pad */
    ULONG key_len = 0;
    explicit KrbCtx(KrbCtxKind k) : kind(k) {}
    ~KrbCtx() {
        EVP_MD_CTX_free(md);
        EVP_MD_CTX_free(md_scratch);
        for (int i = 0; i < 2; i++) {
            EVP_CIPHER_CTX_free(aes_cbc[i]);
            EVP_CIPHER_CTX_free(aes_ecb[i]);
        }
        OPENSSL_cleanse(key, sizeof key);
        pthread_mutex_destroy(&lock);
    }
    KrbCtx(const KrbCtx &) = delete;
    KrbCtx &operator=(const KrbCtx &) = delete;
};
struct KrbCtxPtr {
    KrbCtx *p = nullptr;
    KrbCtxPtr() = default;
    KrbCtxPtr(std::nullptr_t) {}
    explicit KrbCtxPtr(KrbCtx *raw) : p(raw) {}
    KrbCtxPtr(const KrbCtxPtr &o) : p(o.p) { if (p) p->refs.fetch_add(1, std::memory_order_relaxed); }
    KrbCtxPtr(KrbCtxPtr &&o) noexcept : p(o.p) { o.p = nullptr; }
    ~KrbCtxPtr() { reset(); }
    KrbCtxPtr &operator=(const KrbCtxPtr &o)
    {
        if (p != o.p) { if (o.p) o.p->refs.fetch_add(1, std::memory_order_relaxed); reset(o.p); }
        return *this;
    }
    KrbCtxPtr &operator=(KrbCtxPtr &&o) noexcept
    {
        if (this != &o) { KrbCtx *n = o.p; o.p = nullptr; reset(n); }
        return *this;
    }
    void reset(KrbCtx *raw = nullptr)
    {
        KrbCtx *old = p;
        p = raw;
        if (old && old->refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete old;
    }
    KrbCtx *get() const { return p; }
    KrbCtx *operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
};
static pthread_mutex_t g_krb_ctx_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<void *, KrbCtxPtr> g_krb_ctxs;
static NTSTATUS krb_ctx_new(KrbCtxPtr c, void **ctx)
{
    void *p = c.get();
    {
        tt::SysvScopedLock l(g_krb_ctx_lock);
        if (!tt::try_hash_insert_probe(g_krb_ctxs)) return (NTSTATUS)0xC000009A; /* STATUS_INSUFFICIENT_RESOURCES */
        g_krb_ctxs[p] = std::move(c);
    }
    if (!tt_probe_poke_copy(ctx, &p, sizeof p)) {
        KrbCtxPtr gone;
        {
            tt::SysvScopedLock l(g_krb_ctx_lock);
            auto it = g_krb_ctxs.find(p);
            if (it != g_krb_ctxs.end() && it->second.get() == p) {
                gone = std::move(it->second);
                g_krb_ctxs.erase(it);
            }
        }
        return STATUS_ACCESS_VIOLATION;
    }
    return STATUS_SUCCESS;
}
static KrbCtxPtr krb_ctx_get(void *p, KrbCtxKind k)
{
    tt::SysvScopedLock l(g_krb_ctx_lock);
    auto it = g_krb_ctxs.find(p);
    return it != g_krb_ctxs.end() && it->second->kind == k ? it->second : nullptr;
}
template <KrbCtxKind K> P4_NOSP static WINAPI NTSTATUS krb_finish(void **ctx)
{
    if (!ctx) return STATUS_INVALID_PARAMETER;
    void *p = nullptr;
    if (!tt_mem_writable(ctx, sizeof(void *)) || !tt_peek_copy(&p, ctx, sizeof(p))) return STATUS_INVALID_PARAMETER;
    if (!p) return STATUS_SUCCESS;
    {
        KrbCtxPtr gone;   /* (freed after the lock) */
        tt::SysvScopedLock l(g_krb_ctx_lock);
        auto it = g_krb_ctxs.find(p);
        if (it == g_krb_ctxs.end() || it->second->kind != K) return STATUS_INVALID_PARAMETER;
        gone = std::move(it->second);
        g_krb_ctxs.erase(it);
    }
    return tt::com_clear(ctx) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}
/* a checksum over the program's data, copied piece by piece: nothing under the lock may fault */
template <KrbCtxKind K> static WINAPI NTSTATUS krb_sum(void *ctx, ULONG cb, const BYTE *data)
{
    KrbCtxPtr c = krb_ctx_get(ctx, K);
    if (!c || (cb && (!data || !tt_mem_readable(data, cb)))) return STATUS_INVALID_PARAMETER;
    uint8_t part[2048];
    while (cb) {
        ULONG n = std::min<ULONG>(cb, sizeof part);
        if (!tt_peek_copy(part, data, n)) return STATUS_INVALID_PARAMETER;
        {
            tt::SysvScopedLock l(c->lock);
            if constexpr (K == KRB_CTX_CRC32) c->crc = tt_crc32_update(c->crc, part, n);
            else if (EVP_DigestUpdate(c->md, part, n) != 1) return (NTSTATUS)0xC0000001;
        }
        data += n;
        cb -= n;
    }
    return STATUS_SUCCESS;
}

static WINAPI NTSTATUS krb_crc32_init(ULONG, void **ctx)
{
    if (!ctx || !tt_mem_writable(ctx, sizeof(void *))) return STATUS_INVALID_PARAMETER;
    KrbCtxPtr c(new (std::nothrow) KrbCtx(KRB_CTX_CRC32));
    if (!c) return (NTSTATUS)0xC0000017;
    return krb_ctx_new(std::move(c), ctx);
}
static WINAPI NTSTATUS krb_crc32_final(void *ctx, BYTE *out)
{
    KrbCtxPtr c = krb_ctx_get(ctx, KRB_CTX_CRC32);
    if (!c || !out) return STATUS_INVALID_PARAMETER;
    uint32_t crc = 0;
    { tt::SysvScopedLock l(c->lock); crc = c->crc; }
    return tt_poke_copy(out, &crc, 4) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

/* MD5 checksum (type 7: KERB_CHECKSUM_MD5) */
static WINAPI NTSTATUS krb_md5_init(ULONG, void **ctx)
{
    if (!ctx || !tt_mem_writable(ctx, sizeof(void *))) return STATUS_INVALID_PARAMETER;
    KrbCtxPtr c(new (std::nothrow) KrbCtx(KRB_CTX_MD5));
    if (!c) return (NTSTATUS)0xC0000017;
    c->md = EVP_MD_CTX_new();
    if (!c->md) return (NTSTATUS)0xC0000017;
    if (EVP_DigestInit_ex(c->md, EVP_md5(), nullptr) != 1) return (NTSTATUS)0xC0000001;
    return krb_ctx_new(std::move(c), ctx);
}
static WINAPI NTSTATUS krb_md5_final(void *ctx, BYTE *out)
{
    KrbCtxPtr c = krb_ctx_get(ctx, KRB_CTX_MD5);
    if (!c || !out || !tt_mem_writable(out, 16)) return STATUS_INVALID_PARAMETER;
    uint8_t digest[16];
    unsigned int len = 16;
    bool ok;
    { tt::SysvScopedLock l(c->lock); ok = EVP_DigestFinal_ex(c->md, digest, &len) == 1; }
    if (!ok) return (NTSTATUS)0xC0000001;
    return tt_poke_copy(out, digest, 16) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

/* Streaming RFC 2104 HMAC-SHA1-96 checksum (types 15/16) using EVP_MD_CTX (O(1) memory) */
static WINAPI NTSTATUS krb_hmac_init_ex2(const BYTE *key, ULONG key_len, ULONG, ULONG, void **ctx)
{
    if (!ctx || !tt_mem_writable(ctx, sizeof(void *))) return STATUS_INVALID_PARAMETER;
    if (key_len && (!key || !tt_mem_readable(key, key_len))) return STATUS_INVALID_PARAMETER;
    uint8_t k0[64] = {};
    if (key_len > 64) {
        std::vector<uint8_t> kbuf;
        if (!tt::try_vec_grow(kbuf, key_len)) return (NTSTATUS)0xC0000017;
        kbuf.resize(key_len);
        if (!tt_peek_copy(kbuf.data(), key, key_len)) return STATUS_INVALID_PARAMETER;
        unsigned int hlen = 20;
        int ok = EVP_Digest(kbuf.data(), key_len, k0, &hlen, EVP_sha1(), nullptr);
        OPENSSL_cleanse(kbuf.data(), kbuf.size());
        if (ok != 1) return (NTSTATUS)0xC0000001;
    } else if (key_len > 0) {
        if (!tt_peek_copy(k0, key, key_len)) return STATUS_INVALID_PARAMETER;
    }
    KrbCtxPtr c(new (std::nothrow) KrbCtx(KRB_CTX_HMAC));
    if (!c) { OPENSSL_cleanse(k0, sizeof(k0)); return (NTSTATUS)0xC0000017; }
    c->md = EVP_MD_CTX_new();
    uint8_t ipad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = k0[i] ^ 0x36u;
        c->key[i] = k0[i] ^ 0x5cu;
    }
    bool ok = c->md && EVP_DigestInit_ex(c->md, EVP_sha1(), nullptr) == 1 && EVP_DigestUpdate(c->md, ipad, sizeof(ipad)) == 1;
    OPENSSL_cleanse(k0, sizeof(k0));
    OPENSSL_cleanse(ipad, sizeof(ipad));
    if (!ok) return c->md ? (NTSTATUS)0xC0000001 : (NTSTATUS)0xC0000017;
    return krb_ctx_new(std::move(c), ctx);
}
static WINAPI NTSTATUS krb_hmac_init(ULONG f, void **ctx) { return krb_hmac_init_ex2(nullptr, 0, f, 0, ctx); }
static WINAPI NTSTATUS krb_hmac_final(void *ctx, BYTE *out)
{
    KrbCtxPtr c = krb_ctx_get(ctx, KRB_CTX_HMAC);
    if (!c || !out || !tt_mem_writable(out, 12)) return STATUS_INVALID_PARAMETER;
    EVP_MD_CTX *work = nullptr;
    bool ok = false;
    {
        tt::SysvScopedLock l(c->lock);
        work = c->md_scratch;
        c->md_scratch = nullptr;
        if (work) ok = EVP_MD_CTX_copy_ex(work, c->md) == 1;
    }
    if (!work) {
        work = EVP_MD_CTX_new();
        if (!work) return (NTSTATUS)0xC0000017;
        tt::SysvScopedLock l(c->lock);
        ok = EVP_MD_CTX_copy_ex(work, c->md) == 1;
    }
    uint8_t inner_hash[20] = {};
    uint8_t digest[20] = {};
    unsigned int ilen = 20, dlen = 20;
    /* Reuse the same EVP_MD_CTX for inner finalization and outer SHA-1 pass. */
    ok = ok && (EVP_DigestFinal_ex(work, inner_hash, &ilen) == 1) &&
         (EVP_DigestInit_ex(work, EVP_sha1(), nullptr) == 1) &&
         (EVP_DigestUpdate(work, c->key, 64) == 1) &&
         (EVP_DigestUpdate(work, inner_hash, ilen) == 1) &&
         (EVP_DigestFinal_ex(work, digest, &dlen) == 1);
    if (ok) {
        tt::SysvScopedLock l(c->lock);
        if (!c->md_scratch) { c->md_scratch = work; work = nullptr; }
    } else {
        ERR_clear_error();
    }
    EVP_MD_CTX_free(work);
    if (!ok) return (NTSTATUS)0xC0000001;
    return tt_poke_copy(out, digest, 12) /* 96 bits */ ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

/* CSPRNG */
static WINAPI BOOLEAN krb_gen_random(BYTE *buf, ULONG len)
{
    if (len == 0) return TRUE;
    if (!buf || len > (ULONG)INT32_MAX || !tt_mem_writable(buf, len)) return FALSE;
    return RAND_bytes(buf, (int)len) == 1 ? TRUE : FALSE;
}

/* AES-128 / AES-256 RFC 3962 AES-CBC-CTS (CS3) */
/* the key of an RC4 context: a copy, so that a fault in the program's buffers leaves nothing held */
static bool krb_key_get(void *ctx, KrbCtxKind k, uint8_t *key, size_t cap, ULONG *len)
{
    KrbCtxPtr c = krb_ctx_get(ctx, k);
    if (!c || c->key_len > cap) return false;
    memcpy(key, c->key, *len = c->key_len);
    return true;
}
static WINAPI NTSTATUS krb_aes_init(const BYTE *key, ULONG key_len, ULONG, void **ctx)
{
    if (!ctx || !tt_mem_writable(ctx, sizeof(void *))) return STATUS_INVALID_PARAMETER;
    if (!key || (key_len != 16 && key_len != 32) || !tt_mem_readable(key, key_len))
        return STATUS_INVALID_PARAMETER;
    KrbCtxPtr c(new (std::nothrow) KrbCtx(KRB_CTX_AES));
    if (!c) return (NTSTATUS)0xC0000017;
    if (!tt_peek_copy(c->key, key, key_len)) return STATUS_INVALID_PARAMETER;
    c->key_len = key_len;
    return krb_ctx_new(std::move(c), ctx);
}

/* Checkout/return pre-keyed AES EVP_CIPHER_CTX from KrbCtx without holding c->lock across guest access. */
static EVP_CIPHER_CTX *krb_aes_take(KrbCtx *c, bool ecb_mode, bool enc, bool *reused, NTSTATUS *err)
{
    int dir = enc ? 1 : 0;
    EVP_CIPHER_CTX *ec = nullptr;
    {
        tt::SysvScopedLock l(c->lock);
        EVP_CIPHER_CTX *&slot = ecb_mode ? c->aes_ecb[dir] : c->aes_cbc[dir];
        ec = slot;
        slot = nullptr;
    }
    if (ec) { *reused = true; return ec; }
    *reused = false;
    ec = EVP_CIPHER_CTX_new();
    if (!ec) { *err = (NTSTATUS)0xC0000017; return nullptr; }
    const EVP_CIPHER *cipher = ecb_mode
        ? ((c->key_len == 32) ? EVP_aes_256_ecb() : EVP_aes_128_ecb())
        : ((c->key_len == 32) ? EVP_aes_256_cbc() : EVP_aes_128_cbc());
    static const uint8_t zero_iv[16] = {};
    if (EVP_CipherInit_ex(ec, cipher, nullptr, c->key, ecb_mode ? nullptr : zero_iv, dir) != 1 ||
        EVP_CIPHER_CTX_set_padding(ec, 0) != 1) {
        EVP_CIPHER_CTX_free(ec);
        ERR_clear_error();
        *err = (NTSTATUS)0xC0000001;
        return nullptr;
    }
    return ec;
}
static void krb_aes_put(KrbCtx *c, bool ecb_mode, bool enc, EVP_CIPHER_CTX *ec, bool ok)
{
    if (!ec) return;
    if (ok) {
        int dir = enc ? 1 : 0;
        tt::SysvScopedLock l(c->lock);
        EVP_CIPHER_CTX *&slot = ecb_mode ? c->aes_ecb[dir] : c->aes_cbc[dir];
        if (!slot) { slot = ec; return; }
    } else {
        ERR_clear_error();
    }
    EVP_CIPHER_CTX_free(ec);
}
/* Stream AES-CBC in 4 KiB block-aligned stack chunks via tt_peek_copy/tt_poke_copy so OpenSSL never
 * dereferences guest pointers directly (avoiding SEH unwind leaks of EVP_CIPHER_CTX / KrbCtxPtr). */
static NTSTATUS aes_cbc_run(EVP_CIPHER_CTX *ec, bool reused, const uint8_t *in, ULONG len, uint8_t *out, uint8_t *last_out_block, bool *ctx_ok)
{
    static const uint8_t zero_iv[16] = {};
    uint8_t ibuf[4096], obuf[4096];
    *ctx_ok = false;
    if (reused && EVP_CipherInit_ex(ec, nullptr, nullptr, nullptr, zero_iv, -1) != 1)
        return (NTSTATUS)0xC0000001;
    ULONG off = 0;
    while (off < len) {
        ULONG chunk = std::min<ULONG>(len - off, (ULONG)sizeof(ibuf));
        if (!tt_peek_copy(ibuf, in + off, chunk)) return STATUS_INVALID_PARAMETER;
        int outl = 0;
        if (EVP_CipherUpdate(ec, obuf, &outl, ibuf, (int)chunk) != 1 || outl != (int)chunk)
            return (NTSTATUS)0xC0000001;
        if (!tt_poke_copy(out + off, obuf, chunk)) return STATUS_INVALID_PARAMETER;
        off += chunk;
        if (last_out_block && off == len) memcpy(last_out_block, obuf + chunk - 16, 16);
    }
    *ctx_ok = true;
    return STATUS_SUCCESS;
}
static inline bool aes_ecb_block(EVP_CIPHER_CTX *ec, const uint8_t in[16], uint8_t out[16])
{
    int outl = 0;
    return EVP_CipherUpdate(ec, out, &outl, in, 16) == 1 && outl == 16;
}

static WINAPI NTSTATUS krb_aes_crypt(void *ctx, const BYTE *in, ULONG in_len, BYTE *out, ULONG *out_len, bool enc)
{
    KrbCtxPtr c = krb_ctx_get(ctx, KRB_CTX_AES);
    if (!c || (c->key_len != 16 && c->key_len != 32) || !out_len || !tt_mem_writable(out_len, sizeof(ULONG)))
        return STATUS_INVALID_PARAMETER;
    if (in_len < 16 || in_len > (ULONG)INT32_MAX || !in || !out ||
        !tt_mem_readable(in, in_len) || !tt_mem_writable(out, in_len))
        return STATUS_INVALID_PARAMETER;
    ULONG rem = in_len % 16u;

    if (rem == 0) {
        bool reused = false;
        NTSTATUS err = STATUS_SUCCESS;
        EVP_CIPHER_CTX *cbc = krb_aes_take(c.get(), false, enc, &reused, &err);
        if (!cbc) return err;
        bool ctx_ok = false;
        NTSTATUS st = aes_cbc_run(cbc, reused, in, in_len, out, nullptr, &ctx_ok);
        krb_aes_put(c.get(), false, enc, cbc, ctx_ok);
        if (st != STATUS_SUCCESS) return st;
        return tt_poke(out_len, in_len) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
    }

    /* RFC 3962 / NIST CBC-CS3 ciphertext stealing (in_len > 16, rem in 1..15) */
    ULONG full_prefix = ((in_len / 16u) - 1u) * 16u;
    uint8_t prev_c[16] = {};
    uint8_t tail_prev[16], tail_last[16];
    if (!tt_peek_copy(tail_prev, in + full_prefix, 16)) return STATUS_INVALID_PARAMETER;
    memset(tail_last, 0, sizeof(tail_last));
    if (!tt_peek_copy(tail_last, in + full_prefix + 16, rem)) return STATUS_INVALID_PARAMETER;

    if (full_prefix > 0) {
        if (!enc && !tt_peek_copy(prev_c, in + full_prefix - 16, 16)) return STATUS_INVALID_PARAMETER;
        bool reused = false;
        NTSTATUS err = STATUS_SUCCESS;
        EVP_CIPHER_CTX *cbc = krb_aes_take(c.get(), false, enc, &reused, &err);
        if (!cbc) return err;
        bool ctx_ok = false;
        NTSTATUS st = aes_cbc_run(cbc, reused, in, full_prefix, out, enc ? prev_c : nullptr, &ctx_ok);
        krb_aes_put(c.get(), false, enc, cbc, ctx_ok);
        if (st != STATUS_SUCCESS) return st;
    }

    bool ecb_reused = false;
    NTSTATUS err = STATUS_SUCCESS;
    EVP_CIPHER_CTX *ecb = krb_aes_take(c.get(), true, enc, &ecb_reused, &err);
    if (!ecb) return err;
    bool ok = false;
    uint8_t out_prev[16], out_last[16];
    if (enc) {
        /* E_{n-1} = AES_ENC(P_{n-1} ^ prev_c) */
        uint8_t x1[16];
        for (int i = 0; i < 16; i++) x1[i] = tail_prev[i] ^ prev_c[i];
        /* C_{n-1} = AES_ENC(P_n_pad ^ E_{n-1}), C_n = E_{n-1}[0..rem) */
        uint8_t x2[16];
        ok = aes_ecb_block(ecb, x1, out_last);
        if (ok) {
            for (int i = 0; i < 16; i++) x2[i] = tail_last[i] ^ out_last[i];
            ok = aes_ecb_block(ecb, x2, out_prev);
        }
    } else {
        /* D_n = AES_DEC(C_{n-1}) = P_n_pad ^ E_{n-1} */
        uint8_t d_n[16];
        ok = aes_ecb_block(ecb, tail_prev, d_n);
        if (ok) {
            /* Reconstruct E_{n-1} = C_n || D_n[rem..16), and P_n = D_n[0..rem) ^ C_n */
            uint8_t e_prev[16];
            for (ULONG i = 0; i < rem; i++) {
                e_prev[i] = tail_last[i];
                out_last[i] = d_n[i] ^ tail_last[i];
            }
            for (ULONG i = rem; i < 16; i++) e_prev[i] = d_n[i];
            /* P_{n-1} = AES_DEC(E_{n-1}) ^ prev_c */
            ok = aes_ecb_block(ecb, e_prev, out_prev);
            if (ok) {
                for (int i = 0; i < 16; i++) out_prev[i] ^= prev_c[i];
            }
        }
    }
    krb_aes_put(c.get(), true, enc, ecb, ok);
    if (!ok) return (NTSTATUS)0xC0000001;
    if (!tt_poke_copy(out + full_prefix, out_prev, 16) ||
        !tt_poke_copy(out + full_prefix + 16, out_last, rem) ||
        !tt_poke(out_len, in_len))
        return STATUS_INVALID_PARAMETER;
    return STATUS_SUCCESS;
}
static WINAPI NTSTATUS krb_aes_enc(void *ctx, const BYTE *in, ULONG len, BYTE *out, ULONG *olen) { return krb_aes_crypt(ctx, in, len, out, olen, true); }
static WINAPI NTSTATUS krb_aes_dec(void *ctx, const BYTE *in, ULONG len, BYTE *out, ULONG *olen) { return krb_aes_crypt(ctx, in, len, out, olen, false); }
static WINAPI NTSTATUS krb_aes_randkey(const BYTE *, ULONG, BYTE *key) { return krb_gen_random(key, 16) ? STATUS_SUCCESS : (NTSTATUS)0xC0000001; }
static WINAPI NTSTATUS krb_aes256_randkey(const BYTE *, ULONG, BYTE *key) { return krb_gen_random(key, 32) ? STATUS_SUCCESS : (NTSTATUS)0xC0000001; }

/* Real RC4 stream cipher for Kerberos RC4-HMAC (etype 23) */
static WINAPI NTSTATUS krb_rc4_init(const BYTE *key, ULONG key_len, ULONG, void **ctx)
{
    if (!ctx || !tt_mem_writable(ctx, sizeof(void *))) return STATUS_INVALID_PARAMETER;
    if (!key || key_len == 0 || key_len > 256 || !tt_mem_readable(key, key_len))
        return STATUS_INVALID_PARAMETER;
    KrbCtxPtr c(new (std::nothrow) KrbCtx(KRB_CTX_RC4));
    if (!c) return (NTSTATUS)0xC0000017;
    if (!tt_peek_copy(c->key, key, key_len)) return STATUS_INVALID_PARAMETER;
    c->key_len = key_len;
    return krb_ctx_new(std::move(c), ctx);
}
static WINAPI NTSTATUS krb_rc4_crypt(void *ctx, const BYTE *in, ULONG in_len, BYTE *out, ULONG *out_len)
{
    uint8_t key[256];
    ULONG key_len = 0;
    if (!krb_key_get(ctx, KRB_CTX_RC4, key, sizeof key, &key_len) || !out_len || !tt_mem_writable(out_len, sizeof(ULONG))) return STATUS_INVALID_PARAMETER;
    if (in_len > 0 && (!in || !out || !tt_mem_readable(in, in_len) || !tt_mem_writable(out, in_len)))
        return STATUS_INVALID_PARAMETER;
    uint8_t S[256];
    for (int i = 0; i < 256; i++) S[i] = (uint8_t)i;
    uint8_t j = 0;
    for (int i = 0; i < 256; i++) {
        j = (uint8_t)(j + S[i] + key[i % key_len]);
        uint8_t tmp = S[i]; S[i] = S[j]; S[j] = tmp;
    }
    OPENSSL_cleanse(key, sizeof key);
    uint8_t ii = 0, jj = 0;
    for (ULONG k = 0; k < in_len; k++) {
        ii = (uint8_t)(ii + 1);
        jj = (uint8_t)(jj + S[ii]);
        uint8_t tmp = S[ii]; S[ii] = S[jj]; S[jj] = tmp;
        uint8_t ks = S[(uint8_t)(S[ii] + S[jj])];
        out[k] = in[k] ^ ks;
    }
    *out_len = in_len;
    return STATUS_SUCCESS;
}
static const WCHAR kAes128Name[] = { 'A','E','S','1','2','8','-','C','T','S','-','H','M','A','C','-','S','H','A','1','-','9','6',0 };
static const WCHAR kAes256Name[] = { 'A','E','S','2','5','6','-','C','T','S','-','H','M','A','C','-','S','H','A','1','-','9','6',0 };
static const WCHAR kRc4Name[]    = { 'R','C','4','-','H','M','A','C',0 };

static CRYPTO_SYSTEM_ g_csys_aes128 = { 17, 16, 17, 16, 16, 15, 0, kAes128Name, (void *)krb_aes_init, (void *)krb_aes_enc, (void *)krb_aes_dec, (void *)krb_finish<KRB_CTX_AES>, nullptr, (void *)krb_aes_randkey, nullptr, (void *)krb_aes_enc, (void *)krb_aes_dec, nullptr };
static CRYPTO_SYSTEM_ g_csys_aes256 = { 18, 16, 18, 32, 16, 16, 0, kAes256Name, (void *)krb_aes_init, (void *)krb_aes_enc, (void *)krb_aes_dec, (void *)krb_finish<KRB_CTX_AES>, nullptr, (void *)krb_aes256_randkey, nullptr, (void *)krb_aes_enc, (void *)krb_aes_dec, nullptr };
static CRYPTO_SYSTEM_ g_csys_rc4    = { 23, 1,  23, 16, 16, (ULONG)-138, 0, kRc4Name, (void *)krb_rc4_init, (void *)krb_rc4_crypt, (void *)krb_rc4_crypt, (void *)krb_finish<KRB_CTX_RC4>, nullptr, (void *)krb_aes_randkey, nullptr, (void *)krb_rc4_crypt, (void *)krb_rc4_crypt, nullptr };

static CHECKSUM_FUNCTION_ g_csum_crc32 = { 1,  4,  0, (void *)krb_crc32_init, (void *)krb_sum<KRB_CTX_CRC32>, (void *)krb_crc32_final, (void *)krb_finish<KRB_CTX_CRC32>, nullptr, nullptr };
static CHECKSUM_FUNCTION_ g_csum_md5   = { 7,  16, 0, (void *)krb_md5_init,   (void *)krb_sum<KRB_CTX_MD5>,   (void *)krb_md5_final,   (void *)krb_finish<KRB_CTX_MD5>,   nullptr, nullptr };
static CHECKSUM_FUNCTION_ g_csum_hmac1 = { 15, 12, 1, (void *)krb_hmac_init,  (void *)krb_sum<KRB_CTX_HMAC>,  (void *)krb_hmac_final,  (void *)krb_finish<KRB_CTX_HMAC>,  nullptr, (void *)krb_hmac_init_ex2 };
static CHECKSUM_FUNCTION_ g_csum_hmac2 = { 16, 12, 1, (void *)krb_hmac_init,  (void *)krb_sum<KRB_CTX_HMAC>,  (void *)krb_hmac_final,  (void *)krb_finish<KRB_CTX_HMAC>,  nullptr, (void *)krb_hmac_init_ex2 };

static RANDOM_NUMBER_GENERATOR_ g_krb_rng = { 0, 0, (void *)krb_gen_random };
static std::vector<std::unique_ptr<CRYPTO_SYSTEM_>> g_krb_csys_store;
static std::vector<std::unique_ptr<CHECKSUM_FUNCTION_>> g_krb_csum_store;
static std::vector<std::unique_ptr<RANDOM_NUMBER_GENERATOR_>> g_krb_rng_store;
static std::unordered_map<ULONG, CRYPTO_SYSTEM_ *> g_krb_reg_csys;
static std::unordered_map<ULONG, CHECKSUM_FUNCTION_ *> g_krb_reg_csum;
static std::unordered_map<ULONG, RANDOM_NUMBER_GENERATOR_ *> g_krb_reg_rng;

/* ==================================================================
 * 6. TWAIN 1.8 Data Source Manager (twaindsm & twain_32)
 * ================================================================== */
#pragma pack(push, 2)
struct TW_VERSION_ {
    uint16_t MajorNum;
    uint16_t MinorNum;
    uint16_t Language;
    uint16_t Country;
    char Info[34];
};
struct TW_IDENTITY_ {
    uint32_t Id;
    TW_VERSION_ Version;
    uint16_t ProtocolMajor;
    uint16_t ProtocolMinor;
    uint32_t SupportedGroups;
    char Manufacturer[34];
    char ProductFamily[34];
    char ProductName[34];
};
struct TW_STATUS_ {
    uint16_t ConditionCode;
    uint16_t Reserved;
};
#pragma pack(pop)

static pthread_mutex_t g_twain_mu = PTHREAD_MUTEX_INITIALIZER;
static bool g_twain_dsm_open = false;
static uint16_t g_twain_cc = 0; /* TWCC_SUCCESS */

/* ==================================================================
 * 7. SERIALUI default COMMCONFIG storage, WINNLS32 IME state, RTUTILS trace IDs, CAPI2032 state
 * ================================================================== */
static pthread_mutex_t g_misc_mu = PTHREAD_MUTEX_INITIALIZER;
static std::map<std::string, std::vector<uint8_t>> g_serial_cfg;
static std::unordered_map<uintptr_t, BOOL> g_ime_state;
static std::unordered_map<uintptr_t, DWORD> g_ime_conv_modes;
static std::atomic<size_t> g_ime_state_count{0};

extern "C" void tt_p4_satellites_window_destroyed(HWND h)
{
    if (!h || g_ime_state_count.load(std::memory_order_acquire) == 0) return;
    tt::SysvScopedLock lk2(g_misc_mu);
    g_ime_state.erase((uintptr_t)h);
    g_ime_conv_modes.erase((uintptr_t)h);
    g_ime_state_count.store(g_ime_state.size() + g_ime_conv_modes.size(), std::memory_order_release);
    lk2.unlock();
}
struct TraceClient_ {
    std::string name;
    DWORD flags;
};
struct IMEPROA_ {
    HWND hWnd;
    WORD year, month, day, hour, min, sec;
    UINT wVersion;
    BYTE szDescription[50];
    BYTE szName[80];
    BYTE szOptions[30];
};
struct IMESTRUCT_ {
    UINT fnc;
    WPARAM wParam;
    UINT wCount;
    UINT dchSource;
    UINT dchDest;
    LPARAM lParam1;
    LPARAM lParam2;
    LPARAM lParam3;
};
static DWORD g_next_trace_id = 1;
static std::unordered_map<DWORD, TraceClient_> g_trace_clients;
static IMEPROA_ g_ime_profile = {};
static bool g_ime_profile_set = false;
static uintptr_t g_aspi_wow_hwnd = 0;
static std::unordered_set<DWORD> g_capi_apps;
static DWORD g_next_capi_app = 1;
static std::atomic<bool> g_cards_inited{false};
static std::atomic<bool> g_atm_loaded{true};

/* ==================================================================
 * 8. ACLUI ISecurityInformation interface & IID_ISecurityInformation
 * ================================================================== */
struct SI_OBJECT_INFO_ {
    DWORD dwFlags;
    HINSTANCE hInstance;
    LPWSTR pszServerName;
    LPWSTR pszObjectName;
    LPWSTR pszPageTitle;
    GUID guidObjectType;
};

struct ISecurityInformation_sat : tt::IUnknown {
    virtual HRESULT WINAPI GetObjectInformation(SI_OBJECT_INFO_ *pObjectInfo) = 0;
};

} // namespace tt_p4_sat

using namespace tt_p4_sat;

/* ---- COM class registrations (for coverage.py & CoCreateInstance) ---- */
TT_COM_CLASS(IHTTPMailTransport,  CLSID_IHTTPMailTransport_,  create_inetcomm_for<&CLSID_IHTTPMailTransport_>)
TT_COM_CLASS(IIMAPTransport,      CLSID_IIMAPTransport_,      create_inetcomm_for<&CLSID_IIMAPTransport_>)
TT_COM_CLASS(IMimeAllocator,      CLSID_IMimeAllocator_,      create_inetcomm_for<&CLSID_IMimeAllocator_>)
TT_COM_CLASS(IMimeBody,           CLSID_IMimeBody_,           create_inetcomm_for<&CLSID_IMimeBody_>)
TT_COM_CLASS(IMimeMessage,        CLSID_IMimeMessage_,        create_inetcomm_for<&CLSID_IMimeMessage_>)
TT_COM_CLASS(IMimeSecurity,       CLSID_IMimeSecurity_,       create_inetcomm_for<&CLSID_IMimeSecurity_>)
TT_COM_CLASS(INNTPTransport,      CLSID_INNTPTransport_,      create_inetcomm_for<&CLSID_INNTPTransport_>)
TT_COM_CLASS(IPOP3Transport,      CLSID_IPOP3Transport_,      create_inetcomm_for<&CLSID_IPOP3Transport_>)
TT_COM_CLASS(IPropFindRequest,    CLSID_IPropFindRequest_,    create_inetcomm_for<&CLSID_IPropFindRequest_>)
TT_COM_CLASS(IPropPatchRequest,   CLSID_IPropPatchRequest_,   create_inetcomm_for<&CLSID_IPropPatchRequest_>)
TT_COM_CLASS(IRASTransport,       CLSID_IRASTransport_,       create_inetcomm_for<&CLSID_IRASTransport_>)
TT_COM_CLASS(IRangeList,          CLSID_IRangeList_,          create_inetcomm_for<&CLSID_IRangeList_>)
TT_COM_CLASS(ISMTPTransport,      CLSID_ISMTPTransport_,      create_inetcomm_for<&CLSID_ISMTPTransport_>)
TT_COM_CLASS(ISMTPTransport2,     CLSID_ISMTPTransport2_,     create_inetcomm_for<&CLSID_ISMTPTransport2_>)
TT_COM_CLASS(IVirtualStream,      CLSID_IVirtualStream_,      create_inetcomm_for<&CLSID_IVirtualStream_>)
TT_COM_CLASS_AGG(MimeHtmlProtocol, CLSID_MimeHtmlProtocol_, create_mime_html_protocol_agg)
extern void tt_com_register_class_object(const GUID *clsid, tt_com_factory get_obj);
static HRESULT get_mime_html_protocol_cf(const GUID &riid, void **ppv) {
    auto *cf = new (std::nothrow) GenericClassFactory(CLSID_MimeHtmlProtocol_, create_inetcomm_object);
    if (!cf) return E_OUTOFMEMORY;
    HRESULT hr = cf->QueryInterface(riid, ppv);
    cf->Release();
    return hr;
}
__attribute__((constructor)) static void tt_reg_mime_html_cf(void) {
    tt_com_register_class_object(&CLSID_MimeHtmlProtocol_, get_mime_html_protocol_cf);
}
TT_COM_CLASS_AGG(StillImage,      CLSID_StillImage_,          create_still_image_agg)
TT_COM_CLASS(WiaDevMgr,           CLSID_WiaDevMgr_,           create_wia_devmgr)
TT_COM_CLASS(WiaDevMgr2,          CLSID_WiaDevMgr2_,          create_wia_devmgr2)

/* ==================================================================
 * EXPORTED FUNCTIONS: 1. NDDEAPI (26 exports)
 * ================================================================== */

/* Network DDE was removed in Windows Vista; Win11 26100 stubs all 26 exports (BOOL -> FALSE, UINT -> 14). */
static WINAPI BOOL tt_NDdeIsValidShareNameA(LPCSTR shareName) { (void)shareName; return FALSE; }
static WINAPI BOOL tt_NDdeIsValidShareNameW(LPCWSTR shareName) { (void)shareName; return FALSE; }
static WINAPI BOOL tt_NDdeIsValidAppTopicListA(LPCSTR targetTopic) { (void)targetTopic; return FALSE; }
static WINAPI BOOL tt_NDdeIsValidAppTopicListW(LPCWSTR targetTopic) { (void)targetTopic; return FALSE; }
static WINAPI UINT tt_NDdeGetErrorStringA(UINT uErrorCode, LPSTR lpszErrorString, DWORD cBufSize)
{ (void)uErrorCode; (void)lpszErrorString; (void)cBufSize; return NDDE_NOT_IMPLEMENTED; }
static WINAPI UINT tt_NDdeGetErrorStringW(UINT uErrorCode, LPWSTR lpszErrorString, DWORD cBufSize)
{ (void)uErrorCode; (void)lpszErrorString; (void)cBufSize; return NDDE_NOT_IMPLEMENTED; }
static WINAPI UINT tt_NDdeShareAddA(LPSTR lpszServer, UINT nLevel, void *lpSD, BYTE *lpBuffer, DWORD cBufSize)
{ (void)lpszServer; (void)nLevel; (void)lpSD; (void)lpBuffer; (void)cBufSize; return NDDE_NOT_IMPLEMENTED; }
static WINAPI UINT tt_NDdeShareAddW(LPWSTR lpszServer, UINT nLevel, void *lpSD, BYTE *lpBuffer, DWORD cBufSize)
{ (void)lpszServer; (void)nLevel; (void)lpSD; (void)lpBuffer; (void)cBufSize; return NDDE_NOT_IMPLEMENTED; }
static WINAPI UINT tt_NDdeShareDelA(LPSTR lpszServer, LPSTR lpszShareName, UINT wReserved)
{ (void)lpszServer; (void)lpszShareName; (void)wReserved; return NDDE_NOT_IMPLEMENTED; }
static WINAPI UINT tt_NDdeShareDelW(LPWSTR lpszServer, LPWSTR lpszShareName, UINT wReserved)
{ (void)lpszServer; (void)lpszShareName; (void)wReserved; return NDDE_NOT_IMPLEMENTED; }
static WINAPI UINT tt_NDdeShareEnumA(LPSTR lpszServer, UINT nLevel, BYTE *lpBuffer, DWORD cBufSize, DWORD *lpnEntriesRead, DWORD *lpcbTotal)
{ (void)lpszServer; (void)nLevel; (void)lpBuffer; (void)cBufSize; (void)lpnEntriesRead; (void)lpcbTotal; return NDDE_NOT_IMPLEMENTED; }
static WINAPI UINT tt_NDdeShareEnumW(LPWSTR lpszServer, UINT nLevel, BYTE *lpBuffer, DWORD cBufSize, DWORD *lpnEntriesRead, DWORD *lpcbTotal)
{ (void)lpszServer; (void)nLevel; (void)lpBuffer; (void)cBufSize; (void)lpnEntriesRead; (void)lpcbTotal; return NDDE_NOT_IMPLEMENTED; }
static WINAPI UINT tt_NDdeShareGetInfoA(LPSTR lpszServer, LPSTR lpszShareName, UINT nLevel, BYTE *lpBuffer, DWORD cBufSize, DWORD *lpcbTotal, WORD *lpnItems)
{ (void)lpszServer; (void)lpszShareName; (void)nLevel; (void)lpBuffer; (void)cBufSize; (void)lpcbTotal; (void)lpnItems; return NDDE_NOT_IMPLEMENTED; }
static WINAPI UINT tt_NDdeShareGetInfoW(LPWSTR lpszServer, LPWSTR lpszShareName, UINT nLevel, BYTE *lpBuffer, DWORD cBufSize, DWORD *lpcbTotal, WORD *lpnItems)
{ (void)lpszServer; (void)lpszShareName; (void)nLevel; (void)lpBuffer; (void)cBufSize; (void)lpcbTotal; (void)lpnItems; return NDDE_NOT_IMPLEMENTED; }
static WINAPI UINT tt_NDdeShareSetInfoA(LPSTR lpszServer, LPSTR lpszShareName, UINT nLevel, BYTE *lpBuffer, DWORD cBufSize, WORD sParmNum)
{ (void)lpszServer; (void)lpszShareName; (void)nLevel; (void)lpBuffer; (void)cBufSize; (void)sParmNum; return NDDE_NOT_IMPLEMENTED; }
static WINAPI UINT tt_NDdeShareSetInfoW(LPWSTR lpszServer, LPWSTR lpszShareName, UINT nLevel, BYTE *lpBuffer, DWORD cBufSize, WORD sParmNum)
{ (void)lpszServer; (void)lpszShareName; (void)nLevel; (void)lpBuffer; (void)cBufSize; (void)sParmNum; return NDDE_NOT_IMPLEMENTED; }
static WINAPI UINT tt_NDdeGetShareSecurityA(LPSTR lpszServer, LPSTR lpszShareName, DWORD si, void *pSD, DWORD cbSD, DWORD *lpcbReq)
{ (void)lpszServer; (void)lpszShareName; (void)si; (void)pSD; (void)cbSD; (void)lpcbReq; return NDDE_NOT_IMPLEMENTED; }
static WINAPI UINT tt_NDdeGetShareSecurityW(LPWSTR lpszServer, LPWSTR lpszShareName, DWORD si, void *pSD, DWORD cbSD, DWORD *lpcbReq)
{ (void)lpszServer; (void)lpszShareName; (void)si; (void)pSD; (void)cbSD; (void)lpcbReq; return NDDE_NOT_IMPLEMENTED; }
static WINAPI UINT tt_NDdeSetShareSecurityA(LPSTR lpszServer, LPSTR lpszShareName, DWORD si, void *pSD)
{ (void)lpszServer; (void)lpszShareName; (void)si; (void)pSD; return NDDE_NOT_IMPLEMENTED; }
static WINAPI UINT tt_NDdeSetShareSecurityW(LPWSTR lpszServer, LPWSTR lpszShareName, DWORD si, void *pSD)
{ (void)lpszServer; (void)lpszShareName; (void)si; (void)pSD; return NDDE_NOT_IMPLEMENTED; }
static WINAPI UINT tt_NDdeSetTrustedShareA(LPSTR lpszServer, LPSTR lpszShareName, DWORD dwTrustOptions)
{ (void)lpszServer; (void)lpszShareName; (void)dwTrustOptions; return NDDE_NOT_IMPLEMENTED; }
static WINAPI UINT tt_NDdeSetTrustedShareW(LPWSTR lpszServer, LPWSTR lpszShareName, DWORD dwTrustOptions)
{ (void)lpszServer; (void)lpszShareName; (void)dwTrustOptions; return NDDE_NOT_IMPLEMENTED; }
static WINAPI UINT tt_NDdeGetTrustedShareA(LPSTR lpszServer, LPSTR lpszShareName, DWORD *lpdwOpts, DWORD *lpdwId0, DWORD *lpdwId1)
{ (void)lpszServer; (void)lpszShareName; (void)lpdwOpts; (void)lpdwId0; (void)lpdwId1; return NDDE_NOT_IMPLEMENTED; }
static WINAPI UINT tt_NDdeGetTrustedShareW(LPWSTR lpszServer, LPWSTR lpszShareName, DWORD *lpdwOpts, DWORD *lpdwId0, DWORD *lpdwId1)
{ (void)lpszServer; (void)lpszShareName; (void)lpdwOpts; (void)lpdwId0; (void)lpdwId1; return NDDE_NOT_IMPLEMENTED; }
static WINAPI UINT tt_NDdeTrustedShareEnumA(LPSTR lpszServer, UINT nLevel, BYTE *lpBuffer, DWORD cBufSize, DWORD *lpnEntries, DWORD *lpcbTotal)
{ (void)lpszServer; (void)nLevel; (void)lpBuffer; (void)cBufSize; (void)lpnEntries; (void)lpcbTotal; return NDDE_NOT_IMPLEMENTED; }
static WINAPI UINT tt_NDdeTrustedShareEnumW(LPWSTR lpszServer, UINT nLevel, BYTE *lpBuffer, DWORD cBufSize, DWORD *lpnEntries, DWORD *lpcbTotal)
{ (void)lpszServer; (void)nLevel; (void)lpBuffer; (void)cBufSize; (void)lpnEntries; (void)lpcbTotal; return NDDE_NOT_IMPLEMENTED; }

/* ==================================================================
 * EXPORTED FUNCTIONS: 2. CTL3D32 (24 exports)
 * ================================================================== */

static WINAPI WORD tt_Ctl3dGetVer(void) { return 0x0231; }
static WINAPI BOOL tt_Ctl3dEnabled(void) { return TRUE; }
static WINAPI BOOL tt_Ctl3dColorChange(void) { return TRUE; }
static WINAPI BOOL tt_Ctl3dWinIniChange(void) { return TRUE; }

static WINAPI BOOL tt_Ctl3dRegister(HINSTANCE hInst)
{
    uintptr_t k = (uintptr_t)hInst;
    tt::SysvScopedLock lk2(g_ctl3d_mu);
    if (!g_ctl3d_instances.count(k)) {
        if (!tt::try_hash_insert_probe(g_ctl3d_instances)) { lk2.unlock(); return FALSE; }
        g_ctl3d_instances.insert(k);
    }
    lk2.unlock();
    return TRUE;
}

static WINAPI BOOL tt_Ctl3dUnregister(HINSTANCE hInst)
{
    tt::SysvScopedLock lk2(g_ctl3d_mu);
    g_ctl3d_instances.erase((uintptr_t)hInst);
    g_ctl3d_autosub.erase((uintptr_t)hInst);
    g_ctl3d_styles.erase((uintptr_t)hInst);
    if (g_ctl3d_autosub.empty()) g_ctl3d_auto_global = false;
    lk2.unlock();
    return TRUE;
}

static WINAPI BOOL tt_Ctl3dAutoSubclassEx(HINSTANCE hInst, DWORD dwFlags)
{
    (void)dwFlags;
    uintptr_t k = (uintptr_t)hInst;
    tt::SysvScopedLock lk2(g_ctl3d_mu);
    bool add_inst = !g_ctl3d_instances.count(k);
    bool add_auto = !g_ctl3d_autosub.count(k);
    size_t need = 0, need2 = 0;
    if ((add_inst && !tt::hash_insert_probe_bytes(g_ctl3d_instances, &need)) ||
        (add_auto && (!tt::hash_insert_probe_bytes(g_ctl3d_autosub, &need2) ||
                      __builtin_add_overflow(need, need2, &need))) ||
        (need > 0 && !tt::try_alloc_probe(need))) {
        lk2.unlock();
        return FALSE;
    }
    if (add_inst) g_ctl3d_instances.insert(k);
    if (add_auto) g_ctl3d_autosub.insert(k);
    g_ctl3d_auto_global = true;
    lk2.unlock();
    return TRUE;
}

static WINAPI BOOL tt_Ctl3dAutoSubclass(HINSTANCE hInst) { return tt_Ctl3dAutoSubclassEx(hInst, 0); }

static WINAPI BOOL tt_Ctl3dIsAutoSubclass(void)
{
    tt::ScopedLock lk2(g_ctl3d_mu);
    bool r = g_ctl3d_auto_global;
    lk2.unlock();
    return r ? TRUE : FALSE;
}

static WINAPI BOOL tt_Ctl3dUnAutoSubclass(void)
{
    tt::SysvScopedLock lk2(g_ctl3d_mu);
    g_ctl3d_autosub.clear();
    g_ctl3d_auto_global = false;
    lk2.unlock();
    return TRUE;
}

static WINAPI BOOL tt_Ctl3dSubclassDlgEx(HWND hwndDlg, DWORD grbit)
{
    (void)grbit;
    if (!hwndDlg) return FALSE;
    uintptr_t k = (uintptr_t)hwndDlg;
    tt::SysvScopedLock lk2(g_ctl3d_mu);
    if (!g_ctl3d_controls.count(k)) {
        if (!tt::try_hash_insert_probe(g_ctl3d_controls)) { lk2.unlock(); return FALSE; }
        g_ctl3d_controls.insert(k);
    }
    lk2.unlock();
    return TRUE;
}

static WINAPI BOOL tt_Ctl3dSubclassDlg(HWND hwndDlg, WORD grbit) { return tt_Ctl3dSubclassDlgEx(hwndDlg, grbit); }

static WINAPI BOOL tt_Ctl3dSubclassCtlEx(HWND hwnd, int ct)
{
    (void)ct;
    if (!hwnd) return FALSE;
    uintptr_t k = (uintptr_t)hwnd;
    tt::SysvScopedLock lk2(g_ctl3d_mu);
    if (!g_ctl3d_controls.count(k)) {
        if (!tt::try_hash_insert_probe(g_ctl3d_controls)) { lk2.unlock(); return FALSE; }
        g_ctl3d_controls.insert(k);
    }
    lk2.unlock();
    return TRUE;
}

static WINAPI BOOL tt_Ctl3dSubclassCtl(HWND hwnd) { return tt_Ctl3dSubclassCtlEx(hwnd, 0); }

static WINAPI BOOL tt_Ctl3dUnsubclassCtl(HWND hwnd)
{
    if (!hwnd) return FALSE;
    tt::ScopedLock lk2(g_ctl3d_mu);
    bool ok = g_ctl3d_controls.erase((uintptr_t)hwnd) > 0;
    lk2.unlock();
    return ok ? TRUE : FALSE;
}

static WINAPI HBRUSH tt_Ctl3dCtlColor(HDC hdc, LONG lParam)
{
    (void)hdc; (void)lParam;
    typedef HBRUSH (WINAPI *get_sb_t)(int);
    auto fn = (get_sb_t)P4_CACHED_BUILTIN("user32", "GetSysColorBrush");
    return fn ? fn(15) : nullptr; /* COLOR_3DFACE */
}

static WINAPI HBRUSH tt_Ctl3dCtlColorEx(UINT wm, WPARAM wParam, LPARAM lParam)
{
    (void)wm;
    return tt_Ctl3dCtlColor((HDC)wParam, (LONG)lParam);
}

static WINAPI LRESULT tt_Ctl3dDlgFramePaint(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) { return ctl3d_def_proc(hwnd, msg, wp, lp); }
static WINAPI LRESULT tt_Ctl3dDlgProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) { return ctl3d_def_proc(hwnd, msg, wp, lp); }
static WINAPI LRESULT tt_BtnWndProc3d(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) { return ctl3d_def_proc(hwnd, msg, wp, lp); }
static WINAPI LRESULT tt_EditWndProc3d(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) { return ctl3d_def_proc(hwnd, msg, wp, lp); }
static WINAPI LRESULT tt_ListWndProc3d(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) { return ctl3d_def_proc(hwnd, msg, wp, lp); }
static WINAPI LRESULT tt_ComboWndProc3d(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) { return ctl3d_def_proc(hwnd, msg, wp, lp); }
static WINAPI LRESULT tt_StaticWndProc3d(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) { return ctl3d_def_proc(hwnd, msg, wp, lp); }

static WINAPI WORD tt_Ctl3dSetStyle(HANDLE hinst, LPSTR lpszName, WORD grbit)
{
    if (lpszName && ((uintptr_t)lpszName > 0xFFFFu)) {
        size_t n = 0;
        if (!tt_safe_cstrnlen(lpszName, SIZE_MAX, &n)) return 0;
    }
    tt::SysvScopedLock lk(g_ctl3d_mu);
    uintptr_t k = (uintptr_t)hinst;
    auto it = g_ctl3d_styles.find(k);
    if (it != g_ctl3d_styles.end()) {
        WORD prev = it->second;
        it->second = grbit;
        return prev ? prev : grbit;
    }
    if (!tt::try_hash_insert_probe(g_ctl3d_styles)) return 0;
    g_ctl3d_styles.emplace(k, grbit);
    return grbit;
}

/* ==================================================================
 * EXPORTED FUNCTIONS: 3. WMINET_UTILS (21 exports)
 * ================================================================== */

struct IComThreadingInfo_sat : tt::IUnknown {
    virtual HRESULT WINAPI GetCurrentApartmentType(DWORD *pAptType) = 0;
};

static std::atomic<bool> g_wminet_allow_qi{false};

static WINAPI HRESULT tt_wminet_Initialize(BOOLEAN bAllow)
{
    g_wminet_allow_qi.store(bAllow != 0, std::memory_order_relaxed);
    return S_OK;
}

static WINAPI void *tt_wminet_GetErrorInfo(void)
{
    typedef HRESULT (WINAPI *gei_t)(ULONG, void **);
    auto fn = (gei_t)P4_CACHED_BUILTIN("oleaut32", "GetErrorInfo");
    void *ei = nullptr;
    if (fn && SUCCEEDED(fn(0, &ei))) return ei;
    return nullptr;
}

static WINAPI HRESULT tt_wminet_ConnectServerWmi(BSTR strRes, BSTR strUser, BSTR strPass, BSTR strLocale,
                                                 LONG lSecFlags, BSTR strAuth, IWbemContext *pCtx,
                                                 IWbemServices **ppNs, DWORD impLevel, DWORD authLevel)
{
    (void)impLevel; (void)authLevel;
    if (!ppNs || !tt::com_clear(ppNs)) return E_POINTER;
    IWbemLocator *loc = nullptr;
    HRESULT hr = tt_com_create(CLSID_WbemLocator, IID_IWbemLocator, (void **)&loc);
    if (FAILED(hr) || !loc) return hr;
    tt::CallRefs refs;
    refs.hold(loc);
    hr = loc->ConnectServer(strRes, strUser, strPass, strLocale, lSecFlags, strAuth, pCtx, ppNs);
    return hr;
}

static WINAPI HRESULT tt_wminet_CreateInstanceEnumWmi(BSTR strFilter, LONG lFlags, IWbemContext *pCtx,
                                                      IEnumWbemClassObject **ppEnum, DWORD authLevel, DWORD impLevel,
                                                      IWbemServices *pNs, BSTR strUser, BSTR strPass, BSTR strAuth)
{
    (void)authLevel; (void)impLevel; (void)strUser; (void)strPass; (void)strAuth;
    if (!ppEnum || !tt::com_clear(ppEnum)) return E_POINTER;
    if (!tt_probe_com_slots(pNs, {18}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return pNs->CreateInstanceEnum(strFilter, lFlags, pCtx, ppEnum);
}

static WINAPI HRESULT tt_wminet_ExecQueryWmi(BSTR strLang, BSTR strQuery, LONG lFlags, IWbemContext *pCtx,
                                             IEnumWbemClassObject **ppEnum, DWORD authLevel, DWORD impLevel,
                                             IWbemServices *pNs, BSTR strUser, BSTR strPass, BSTR strAuth)
{
    (void)authLevel; (void)impLevel; (void)strUser; (void)strPass; (void)strAuth;
    if (!ppEnum || !tt::com_clear(ppEnum)) return E_POINTER;
    if (!tt_probe_com_slots(pNs, {20}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return pNs->ExecQuery(strLang, strQuery, lFlags, pCtx, ppEnum);
}

static WINAPI HRESULT tt_wminet_CloneEnumWbemClassObject(IEnumWbemClassObject **ppEnum, DWORD authLevel, DWORD impLevel,
                                                         IEnumWbemClassObject *pCur, BSTR strUser, BSTR strPass, BSTR strAuth)
{
    (void)authLevel; (void)impLevel; (void)strUser; (void)strPass; (void)strAuth;
    if (!ppEnum || !tt::com_clear(ppEnum)) return E_POINTER;
    if (!tt_probe_com_slots(pCur, {6}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return pCur->Clone(ppEnum);
}

static WINAPI HRESULT tt_wminet_Get(int vFunc, IWbemClassObject *ptr, LPCWSTR wszName, LONG lFlags, VARIANT *pVal, LONG *pvtType, LONG *plFlavor)
{
    (void)vFunc;
    if (!tt_probe_com_slots(ptr, {4}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->Get(wszName, lFlags, pVal, pvtType, plFlavor);
}

static WINAPI HRESULT tt_wminet_Put(int vFunc, IWbemClassObject *ptr, LPCWSTR wszName, LONG lFlags, VARIANT *pVal, LONG vtType)
{
    (void)vFunc;
    if (!tt_probe_com_slots(ptr, {5}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->Put(wszName, lFlags, pVal, vtType);
}

static WINAPI HRESULT tt_wminet_Delete(int vFunc, IWbemClassObject *ptr, LPCWSTR wszName)
{
    (void)vFunc;
    if (!tt_probe_com_slots(ptr, {6}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->Delete(wszName);
}

static WINAPI HRESULT tt_wminet_GetObjectText(int vFunc, IWbemClassObject *ptr, LONG lFlags, BSTR *pstrText)
{
    (void)vFunc;
    if (!tt_probe_com_slots(ptr, {13}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->GetObjectText(lFlags, pstrText);
}

static WINAPI HRESULT tt_wminet_GetCurrentApartmentType(int vFunc, IComThreadingInfo_sat *ptr, DWORD *aptType)
{
    (void)vFunc;
    if (!aptType || !tt_mem_writable(aptType, sizeof(DWORD))) return E_POINTER;
    if (ptr) {
        if (!tt_probe_com_slots(ptr, {3}, false)) return E_INVALIDARG;
        tt::AppCall app;
        return ptr->GetCurrentApartmentType(aptType);
    }
    return p4_poke_u32(aptType, 1u /* APTTYPE_MTA */) ? S_OK : E_POINTER;
}

static WINAPI HRESULT tt_wminet_GetNames(int vFunc, IWbemClassObject *ptr, LPCWSTR wszQual, LONG lFlags, VARIANT *pQualVal, SAFEARRAY **pNames)
{
    (void)vFunc;
    if (!tt_probe_com_slots(ptr, {7}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->GetNames(wszQual, lFlags, pQualVal, pNames);
}

static WINAPI HRESULT tt_wminet_BeginEnumeration(int vFunc, IWbemClassObject *ptr, LONG lEnumFlags)
{
    (void)vFunc;
    if (!tt_probe_com_slots(ptr, {8}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->BeginEnumeration(lEnumFlags);
}

static WINAPI HRESULT tt_wminet_Next(int vFunc, IWbemClassObject *ptr, LONG lFlags, BSTR *pstrName, VARIANT *pVal, LONG *pvtType, LONG *plFlavor)
{
    (void)vFunc;
    if (!tt_probe_com_slots(ptr, {9}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->Next(lFlags, pstrName, pVal, pvtType, plFlavor);
}

static WINAPI HRESULT tt_wminet_BeginMethodEnumeration(int vFunc, IWbemClassObject *ptr, LONG lEnumFlags)
{
    (void)vFunc;
    if (!tt_probe_com_slots(ptr, {22}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->BeginMethodEnumeration(lEnumFlags);
}

static WINAPI HRESULT tt_wminet_NextMethod(int vFunc, IWbemClassObject *ptr, LONG lFlags, BSTR *pstrName, IWbemClassObject **ppIn, IWbemClassObject **ppOut)
{
    (void)vFunc;
    if (!tt_probe_com_slots(ptr, {23}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->NextMethod(lFlags, pstrName, ppIn, ppOut);
}

static WINAPI HRESULT tt_wminet_EndMethodEnumeration(int vFunc, IWbemClassObject *ptr)
{
    (void)vFunc;
    if (!tt_probe_com_slots(ptr, {24}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->EndMethodEnumeration();
}

static WINAPI HRESULT tt_wminet_GetMethod(int vFunc, IWbemClassObject *ptr, LPCWSTR wszName, LONG lFlags, IWbemClassObject **ppIn, IWbemClassObject **ppOut)
{
    (void)vFunc;
    if (!tt_probe_com_slots(ptr, {19}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->GetMethod(wszName, lFlags, ppIn, ppOut);
}

static WINAPI HRESULT tt_wminet_GetMethodQualifierSet(int vFunc, IWbemClassObject *ptr, LPCWSTR wszMethod, IWbemQualifierSet **ppQual)
{
    (void)vFunc;
    if (!tt_probe_com_slots(ptr, {25}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->GetMethodQualifierSet(wszMethod, ppQual);
}

static WINAPI HRESULT tt_wminet_GetPropertyQualifierSet(int vFunc, IWbemClassObject *ptr, LPCWSTR wszProp, IWbemQualifierSet **ppQual)
{
    (void)vFunc;
    if (!tt_probe_com_slots(ptr, {11}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->GetPropertyQualifierSet(wszProp, ppQual);
}

static WINAPI HRESULT tt_wminet_QualifierSet_Get(int vFunc, IWbemQualifierSet *ptr, LPCWSTR wszName, LONG lFlags, VARIANT *pVal, LONG *plFlavor)
{
    (void)vFunc;
    if (!tt_probe_com_slots(ptr, {3}, false)) return E_INVALIDARG;
    tt::AppCall app;
    return ptr->Get(wszName, lFlags, pVal, plFlavor);
}

/* ==================================================================
 * EXPORTED FUNCTIONS: 4. INETCOMM (15 exports + COM plumbing)
 * ================================================================== */

static WINAPI HRESULT tt_MimeOleCreateVirtualStream(IStream_sat **ppStream)
{
    if (!ppStream || !tt::com_clear(ppStream)) return E_INVALIDARG;
    VirtualStreamImpl *s = new (std::nothrow) VirtualStreamImpl();
    if (!s) return E_OUTOFMEMORY;
    if (!p4_poke_ptr(ppStream, static_cast<IStream_sat *>(s))) {
        s->Release();
        return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HRESULT tt_MimeOleCreateMessage(tt::IUnknown *pUnkOuter, void **ppMessage)
{
    if (!ppMessage || !tt::com_clear(ppMessage)) return E_INVALIDARG;
    if (pUnkOuter) return (HRESULT)0x80040110;
    return create_inetcomm_object(CLSID_IMimeMessage_, IID_IMimeMessage_, ppMessage);
}

static WINAPI HRESULT tt_MimeOleCreateSecurity(void **ppSecurity)
{
    return create_inetcomm_object(CLSID_IMimeSecurity_, IID_IMimeSecurity_, ppSecurity);
}

static WINAPI HRESULT tt_MimeOleGetAllocator(void **ppMalloc)
{
    return create_inetcomm_object(CLSID_IMimeAllocator_, IID_IMimeAllocator_, ppMalloc);
}

static WINAPI HRESULT tt_MimeOleGetInternat(void **ppInternat)
{
    return create_inetcomm_service(IID_IMimeInternational_, ppInternat);
}

static WINAPI HRESULT tt_MimeOleGetPropertySchema(void **ppSchema)
{
    return create_inetcomm_service(IID_IMimePropertySchema_, ppSchema);
}

static WINAPI HRESULT tt_CreateSMTPTransport(void **ppTransport) { return create_inetcomm_object(CLSID_ISMTPTransport_, IID_ISMTPTransport_, ppTransport); }
static WINAPI HRESULT tt_CreatePOP3Transport(void **ppTransport) { return create_inetcomm_object(CLSID_IPOP3Transport_, IID_IPOP3Transport_, ppTransport); }
static WINAPI HRESULT tt_CreateIMAPTransport(void **ppTransport) { return create_inetcomm_object(CLSID_IIMAPTransport_, IID_IIMAPTransport_, ppTransport); }

static WINAPI HRESULT tt_MimeOleSetCompatMode(DWORD dwMode)
{
    g_mime_compat_mode.store(dwMode, std::memory_order_relaxed);
    return S_OK;
}

static WINAPI HRESULT tt_MimeOleFindCharset(LPCSTR pszCharset, HANDLE *phCharset)
{
    if (!pszCharset || !phCharset || !tt::com_clear(phCharset)) return E_INVALIDARG;
    std::string cs;
    bool oom = false;
    if (!tt_peek_guest_astr(pszCharset, cs, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    const CharsetEntry *c = find_charset_by_name(cs.c_str());
    if (!c) return MIME_E_NOT_FOUND_;
    return p4_poke_ptr(phCharset, (HANDLE)(uintptr_t)c->handle) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_MimeOleGetDefaultCharset(HANDLE *phCharset)
{
    if (!phCharset || !p4_poke_ptr(phCharset, (HANDLE)(uintptr_t)g_default_charset_handle.load()))
        return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_MimeOleGetCharsetInfo(HANDLE hCharset, INETCSETINFO_ *pCsetInfo)
{
    if (!pCsetInfo || !tt_mem_writable(pCsetInfo, sizeof(INETCSETINFO_))) return E_INVALIDARG;
    const CharsetEntry *c = find_charset_by_handle(hCharset);
    if (!c) return E_INVALIDARG;
    INETCSETINFO_ info{};
    snprintf(info.szName, sizeof(info.szName), "%s", c->name);
    info.hCharset = hCharset;
    info.cpiWindows = c->cpiWin;
    info.cpiInternet = c->cpiInet;
    return tt_poke_copy(pCsetInfo, &info, sizeof(info)) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_MimeGetAddressFormatW(void *pAdrTable, void *hAddress, DWORD addrtype, DWORD format, LPWSTR *ppszFormat)
{
    (void)pAdrTable; (void)hAddress; (void)addrtype; (void)format;
    if (!ppszFormat || !tt::com_clear(ppszFormat)) return E_INVALIDARG;
    return E_INVALIDARG;
}

static WINAPI HRESULT tt_MimeOleObjectFromMoniker(DWORD dwBindCtx, void *pmkOriginal, void *pBindCtx, const GUID *riid, void **ppvObject, void **ppmkNew)
{
    (void)dwBindCtx;
    if (!ppvObject || !tt_mem_writable(ppvObject, sizeof(void *))) return E_POINTER;
    if (ppmkNew && !tt_mem_writable(ppmkNew, sizeof(void *))) return E_POINTER;
    if (!tt::com_clear(ppvObject)) return E_POINTER;
    if (ppmkNew && !tt::com_clear(ppmkNew)) return E_POINTER;
    if (!pmkOriginal || !riid) return E_INVALIDARG;
    GUID iid{};
    if (!tt_peek_copy(&iid, riid, sizeof(iid))) return E_INVALIDARG;
    if (!sat_stream_vtable_ok(pmkOriginal, 20)) return E_INVALIDARG;

    WCHAR *disp = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = ((ttcom::IMoniker *)pmkOriginal)->GetDisplayName((ttcom::IBindCtx *)pBindCtx, nullptr, &disp); }
    if (FAILED(hr) || !disp) return FAILED(hr) ? hr : E_FAIL;

    std::u16string orig;
    bool ok_str = sat_read_u16(disp, orig);
    tt_CoTaskMemFree(disp);
    if (!ok_str) return E_INVALIDARG;

    std::u16string mhtml_url;
    if (u16_starts_with_ci(orig, "mhtml:")) {
        mhtml_url = orig;
    } else if (u16_starts_with_ci(orig, "file://")) {
        std::u16string wpath;
        if (tt_file_url_to_win_path(orig, &wpath))
            mhtml_url = u"mhtml:file://" + wpath;
        else
            mhtml_url = u"mhtml:" + orig;
    } else {
        mhtml_url = u"mhtml:" + orig;
    }

    auto create_url_mon = (HRESULT (WINAPI *)(void *, const WCHAR *, void **))P4_CACHED_BUILTIN("urlmon", "CreateURLMoniker");
    if (!create_url_mon) return (HRESULT)0x8000FFFF; /* E_UNEXPECTED */
    void *new_mk = nullptr;
    hr = create_url_mon(nullptr, (const WCHAR *)mhtml_url.c_str(), &new_mk);
    if (FAILED(hr) || !new_mk) return FAILED(hr) ? hr : (HRESULT)0x800401E4;

    tt::CallRefs refs;
    refs.hold(new_mk, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    void *out_obj = nullptr;
    hr = create_inetcomm_object(CLSID_IMimeMessage_, iid, &out_obj);
    if (FAILED(hr)) return hr;
    refs.hold(out_obj, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
    if (!p4_poke_ptr(ppvObject, out_obj)) return E_POINTER;
    if (ppmkNew && !p4_poke_ptr(ppmkNew, new_mk)) {
        (void)tt::com_clear(ppvObject);
        return E_POINTER;
    }
    refs.give(out_obj);
    if (ppmkNew) refs.give(new_mk);
    return S_OK;
}

static WINAPI HRESULT tt_inetcomm_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!ppv || !tt::com_clear(ppv)) return E_POINTER;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    if (!is_known_inetcomm_clsid(*rclsid)) return (HRESULT)0x80040111; /* CLASS_E_CLASSNOTAVAILABLE */
    return create_generic_cf_ms(*rclsid, *riid, ppv, create_inetcomm_object);
}
static WINAPI HRESULT tt_inetcomm_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_inetcomm_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_inetcomm_DllUnregisterServer(void) { return S_OK; }

/* ==================================================================
 * EXPORTED FUNCTIONS: 5. CAPI2032 (11 exports)
 * ================================================================== */
static constexpr DWORD CAPI_NO_ERROR       = 0x0000;
static constexpr DWORD CAPI_ERR_NOT_INST   = 0x1009;
static constexpr DWORD CAPI_ERR_ILL_APP    = 0x1101;
static constexpr DWORD CAPI_ERR_QUEUE_EMPTY = 0x1104;

static WINAPI DWORD tt_CAPI_INSTALLED(void)
{
    return (access("/dev/capi20", R_OK | W_OK) == 0) ? CAPI_NO_ERROR : CAPI_ERR_NOT_INST;
}

static WINAPI DWORD tt_CAPI_REGISTER(DWORD msgBufSize, DWORD maxConn, DWORD maxBlocks, DWORD maxDataLen, DWORD *pApplID)
{
    (void)msgBufSize; (void)maxConn; (void)maxBlocks; (void)maxDataLen;
    if (!pApplID || !tt_mem_writable(pApplID, sizeof(DWORD))) return 0x1004;
    if (tt_CAPI_INSTALLED() != CAPI_NO_ERROR) {
        DWORD zero = 0;
        if (!tt_probe_poke_copy(pApplID, &zero, sizeof(zero))) return 0x1004;
        return CAPI_ERR_NOT_INST;
    }
    tt::SysvScopedLock lk2(g_misc_mu);
    if (!tt::try_hash_insert_probe(g_capi_apps)) return 0x1008;
    DWORD id = g_next_capi_app++;
    g_capi_apps.insert(id);
    lk2.unlock();
    if (!tt_probe_poke_copy(pApplID, &id, sizeof(id))) {
        tt::SysvScopedLock lk3(g_misc_mu);
        g_capi_apps.erase(id);
        return 0x1004;
    }
    return CAPI_NO_ERROR;
}

static WINAPI DWORD tt_CAPI_RELEASE(DWORD applID)
{
    tt::SysvScopedLock lk2(g_misc_mu);
    bool ok = g_capi_apps.erase(applID) > 0;
    lk2.unlock();
    return ok ? CAPI_NO_ERROR : CAPI_ERR_ILL_APP;
}

static WINAPI DWORD tt_CAPI_PUT_MESSAGE(DWORD applID, void *pMsg)
{
    if (!pMsg) return CAPI_ERR_ILL_APP;
    tt::ScopedLock lk2(g_misc_mu);
    bool ok = g_capi_apps.count(applID) != 0;
    lk2.unlock();
    return ok ? CAPI_NO_ERROR : CAPI_ERR_ILL_APP;
}

static WINAPI DWORD tt_CAPI_GET_MESSAGE(DWORD applID, void **ppMsg)
{
    if (ppMsg) (void)tt::com_clear(ppMsg);
    tt::ScopedLock lk2(g_misc_mu);
    bool ok = g_capi_apps.count(applID) != 0;
    lk2.unlock();
    return ok ? CAPI_ERR_QUEUE_EMPTY : CAPI_ERR_ILL_APP;
}

static WINAPI DWORD tt_CAPI_WAIT_FOR_SIGNAL(DWORD applID)
{
    tt::ScopedLock lk2(g_misc_mu);
    bool ok = g_capi_apps.count(applID) != 0;
    lk2.unlock();
    return ok ? CAPI_NO_ERROR : CAPI_ERR_ILL_APP;
}

static WINAPI void tt_CAPI_GET_MANUFACTURER(char *szBuffer)
{
    if (szBuffer && tt_mem_writable(szBuffer, 64)) snprintf(szBuffer, 64, "Microsoft CAPI 2.0");
}

static WINAPI DWORD tt_CAPI_GET_VERSION(DWORD *pCapiMajor, DWORD *pCapiMinor, DWORD *pManufMajor, DWORD *pManufMinor)
{
    if (pCapiMajor)  (void)p4_poke_u32(pCapiMajor, 2u);
    if (pCapiMinor)  (void)p4_poke_u32(pCapiMinor, 0u);
    if (pManufMajor) (void)p4_poke_u32(pManufMajor, 1u);
    if (pManufMinor) (void)p4_poke_u32(pManufMinor, 0u);
    return CAPI_NO_ERROR;
}

static WINAPI DWORD tt_CAPI_GET_SERIAL_NUMBER(char *szBuffer)
{
    if (!szBuffer || !tt_mem_writable(szBuffer, 8)) return CAPI_ERR_NOT_INST;
    snprintf(szBuffer, 8, "0000000");
    return CAPI_NO_ERROR;
}

static WINAPI DWORD tt_CAPI_GET_PROFILE(void *szBuffer, DWORD ctrlNr)
{
    if (!szBuffer || !tt_poke_zero(szBuffer, 64)) return CAPI_ERR_NOT_INST;
    return ctrlNr == 0 ? CAPI_NO_ERROR : CAPI_ERR_NOT_INST;
}

static WINAPI DWORD tt_CAPI_MANUFACTURER(DWORD Class, DWORD Function, DWORD Cnum, void *Params, DWORD ParamsLen)
{
    (void)Class; (void)Function; (void)Cnum;
    if (Params && ParamsLen) (void)tt_poke_zero(Params, ParamsLen);
    return CAPI_ERR_NOT_INST;
}

/* ==================================================================
 * EXPORTED FUNCTIONS: 6. SERIALUI (7 exports)
 * ================================================================== */
struct DCB_SAT {
    DWORD DCBlength;
    DWORD BaudRate;
    DWORD flags;
    WORD  wReserved;
    WORD  XonLim;
    WORD  XoffLim;
    BYTE  ByteSize;
    BYTE  Parity;
    BYTE  StopBits;
    char  XonChar;
    char  XoffChar;
    char  ErrorChar;
    char  EofChar;
    char  EvtChar;
    WORD  wReserved1;
};

struct COMMCONFIG_SAT {
    DWORD   dwSize;
    WORD    wVersion;
    WORD    wReserved;
    DCB_SAT dcb;
    DWORD   dwProviderSubType;
    DWORD   dwProviderOffset;
    DWORD   dwProviderSize;
    WCHAR   wcProviderData[1];
};

static void fill_default_commconfig(COMMCONFIG_SAT *cc)
{
    memset(cc, 0, sizeof(*cc));
    cc->dwSize = sizeof(COMMCONFIG_SAT);
    cc->wVersion = 1;
    cc->dcb.DCBlength = sizeof(DCB_SAT);
    cc->dcb.BaudRate = 9600;
    cc->dcb.flags = 1; /* fBinary */
    cc->dcb.ByteSize = 8;
    cc->dcb.Parity = 0;   /* NOPARITY */
    cc->dcb.StopBits = 0; /* ONESTOPBIT */
    cc->dwProviderSubType = 1; /* PST_RS232 */
}

static WINAPI BOOL tt_EnumPropPages(void *pdi, void *pfnAdd, LPARAM lParam)
{
    (void)lParam;
    return (pdi && pfnAdd) ? TRUE : FALSE;
}

static bool is_valid_serial_port_name(const std::string &key)
{
    if (key.size() < 4 || key[0] != 'c' || key[1] != 'o' || key[2] != 'm') return false;
    if (key[3] < '1' || key[3] > '9') return false;
    unsigned long num = 0;
    for (size_t i = 3; i < key.size(); i++) {
        if (key[i] < '0' || key[i] > '9') return false;
        num = num * 10 + (unsigned long)(key[i] - '0');
        if (num > 255) return false;
    }
    return num >= 1;
}

static constexpr DWORD ERROR_BADKEY_SAT = 1010;

static WINAPI DWORD tt_drvGetDefaultCommConfigW(LPCWSTR lpszDevice, COMMCONFIG_SAT *lpCC, DWORD *lpdwSize)
{
    DWORD in_sz = 0;
    if (!lpszDevice || !lpCC || !lpdwSize || !tt_mem_writable(lpdwSize, sizeof(DWORD)) ||
        !tt_peek_copy(&in_sz, lpdwSize, sizeof(in_sz)))
        return ERROR_INVALID_PARAMETER;
    std::string key = lower_str(w2a(lpszDevice));
    std::vector<uint8_t> snap;
    bool has_saved = false;
    {
        tt::SysvScopedLock lk2(g_misc_mu);
        auto it = g_serial_cfg.find(key);
        if (it != g_serial_cfg.end()) {
            if (!tt::try_vec_grow(snap, it->second.size())) return ERROR_NOT_ENOUGH_MEMORY;
            snap = it->second;
            has_saved = true;
        }
        lk2.unlock();
    }
    DWORD need = has_saved ? (DWORD)snap.size() : (DWORD)sizeof(COMMCONFIG_SAT);
    if (in_sz < need) {
        if (!tt_poke_copy(lpdwSize, &need, sizeof(need))) return ERROR_INVALID_PARAMETER;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    if (!is_valid_serial_port_name(key)) return ERROR_BADKEY_SAT;
    if (!tt_mem_writable(lpCC, need)) return ERROR_INVALID_PARAMETER;
    if (has_saved) {
        if (!tt_poke_copy(lpCC, snap.data(), need)) return ERROR_INVALID_PARAMETER;
    } else {
        COMMCONFIG_SAT def;
        fill_default_commconfig(&def);
        if (!tt_poke_copy(lpCC, &def, sizeof(def))) return ERROR_INVALID_PARAMETER;
    }
    if (!tt_poke_copy(lpdwSize, &need, sizeof(need))) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_drvGetDefaultCommConfigA(LPCSTR lpszDevice, COMMCONFIG_SAT *lpCC, DWORD *lpdwSize)
{
    if (!lpszDevice) return ERROR_INVALID_PARAMETER;
    auto w = a2w(lpszDevice);
    return tt_drvGetDefaultCommConfigW((LPCWSTR)w.c_str(), lpCC, lpdwSize);
}

static WINAPI DWORD tt_drvSetDefaultCommConfigW(LPCWSTR lpszDevice, COMMCONFIG_SAT *lpCC, DWORD dwSize)
{
    if (!lpszDevice || !lpCC || dwSize < sizeof(COMMCONFIG_SAT) || !tt_mem_readable(lpCC, dwSize))
        return ERROR_INVALID_PARAMETER;
    std::string key = lower_str(w2a(lpszDevice));
    if (!is_valid_serial_port_name(key)) return ERROR_BADKEY_SAT;
    std::vector<uint8_t> data;
    if (!tt::try_vec_grow(data, dwSize)) return ERROR_NOT_ENOUGH_MEMORY;
    data.resize(dwSize);
    if (!tt_peek_copy(data.data(), lpCC, dwSize)) return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk2(g_misc_mu);
    auto it = g_serial_cfg.find(key);
    if (it != g_serial_cfg.end()) {
        it->second = std::move(data);
    } else {
        if (!tt::try_alloc_probe(sizeof(decltype(g_serial_cfg)::value_type) + sizeof(void *) * 4u + 64u)) {
            lk2.unlock();
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        g_serial_cfg.emplace(std::move(key), std::move(data));
    }
    lk2.unlock();
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_drvSetDefaultCommConfigA(LPCSTR lpszDevice, COMMCONFIG_SAT *lpCC, DWORD dwSize)
{
    if (!lpszDevice) return ERROR_INVALID_PARAMETER;
    auto w = a2w(lpszDevice);
    return tt_drvSetDefaultCommConfigW((LPCWSTR)w.c_str(), lpCC, dwSize);
}

static WINAPI DWORD tt_drvCommConfigDialogW(LPCWSTR lpszDevice, HWND hWnd, COMMCONFIG_SAT *lpCC)
{
    (void)hWnd;
    DWORD sz = 0;
    if (!lpszDevice || !lpCC || !tt_peek_copy(&sz, &lpCC->dwSize, sizeof(sz))) return ERROR_INVALID_PARAMETER;
    if (sz < sizeof(COMMCONFIG_SAT)) return ERROR_INSUFFICIENT_BUFFER;
    std::string key = lower_str(w2a(lpszDevice));
    if (!is_valid_serial_port_name(key)) return ERROR_BADKEY_SAT;
    if (!tt_mem_writable(lpCC, sizeof(COMMCONFIG_SAT))) return ERROR_INVALID_PARAMETER;
    return tt_drvGetDefaultCommConfigW(lpszDevice, lpCC, &sz);
}

static WINAPI DWORD tt_drvCommConfigDialogA(LPCSTR lpszDevice, HWND hWnd, COMMCONFIG_SAT *lpCC)
{
    if (!lpszDevice) return ERROR_INVALID_PARAMETER;
    auto w = a2w(lpszDevice);
    return tt_drvCommConfigDialogW((LPCWSTR)w.c_str(), hWnd, lpCC);
}

/* ==================================================================
 * EXPORTED FUNCTIONS: 7. WNASPI32 (6 CDECL exports!)
 * ================================================================== */
#pragma pack(push, 1)
struct SRB_HEADER_ {
    BYTE SRB_Cmd;
    BYTE SRB_Status;
    BYTE SRB_HaId;
    BYTE SRB_Flags;
    DWORD SRB_Hdr_Rsvd;
};
struct ASPI32BUFF_ {
    BYTE *AB_BufPointer;
    DWORD AB_BufLen;
    DWORD AB_ZeroFill;
    DWORD AB_Reserved;
};
#pragma pack(pop)

static CDECL DWORD tt_GetASPI32SupportInfo(void) { return 0x0000E800u; /* SS_NO_ADAPTERS << 8, 0 adapters */ }
static CDECL DWORD tt_GetASPI32DLLVersion(void)  { return 0x00000002u; }

static CDECL DWORD tt_SendASPI32Command(void *lpSRB)
{
    if (!lpSRB || !tt_mem_writable(lpSRB, sizeof(SRB_HEADER_))) return 0xE0; /* SS_INVALID_SRB */
    SRB_HEADER_ *h = (SRB_HEADER_ *)lpSRB;
    switch (h->SRB_Cmd) {
    case 0: /* SC_HA_INQUIRY */
        h->SRB_Status = 0xE8; /* SS_NO_ADAPTERS */
        return 0xE8;
    case 1: /* SC_GET_DEV_TYPE */
    case 2: /* SC_EXEC_SCSI_CMD */
    case 3: /* SC_ABORT_SRB */
    case 4: /* SC_RESET_DEV */
    case 6: /* SC_GET_DISK_INFO */
        h->SRB_Status = 0x82; /* SS_NO_DEVICE */
        return 0x82;
    case 7: /* SC_RESCAN_SCSI_BUS */
        h->SRB_Status = 0x01; /* SS_COMP */
        return 0x01;
    default:
        h->SRB_Status = 0xE0; /* SS_INVALID_SRB */
        return 0xE0;
    }
}

static CDECL BOOL tt_TranslateASPI32Address(DWORD *pdwPath, DWORD *pdwDevNode)
{
    if (!pdwPath || !pdwDevNode) return FALSE;
    return FALSE;
}

static CDECL BOOL tt_GetASPI32Buffer(ASPI32BUFF_ *pab)
{
    if (!pab || !tt_mem_writable(pab, sizeof(ASPI32BUFF_)) || pab->AB_BufLen == 0) return FALSE;
    void *p = tt_heap_alloc(pab->AB_BufLen, pab->AB_ZeroFill != 0);
    if (!p) return FALSE;
    pab->AB_BufPointer = (BYTE *)p;
    return TRUE;
}

static CDECL BOOL tt_FreeASPI32Buffer(ASPI32BUFF_ *pab)
{
    if (!pab || !tt_mem_writable(pab, sizeof(ASPI32BUFF_)) || !pab->AB_BufPointer) return FALSE;
    tt_heap_free(pab->AB_BufPointer);
    pab->AB_BufPointer = nullptr;
    return TRUE;
}

static CDECL DWORD tt_RegisterWOWPost(HANDLE hWnd)
{
    tt::ScopedLock lk(g_misc_mu);
    g_aspi_wow_hwnd = (uintptr_t)hWnd;
    return hWnd ? 0x01u /* SS_COMP */ : 0xE0u /* SS_INVALID_SRB */;
}

/* ==================================================================
 * EXPORTED FUNCTIONS: 8. Control Panel Applets (.cpl: inetcpl, joy, desk, appwiz)
 * ================================================================== */
struct CPLINFO_SAT {
    int idIcon;
    int idName;
    int idInfo;
    LONG_PTR lData;
};

static LONG_PTR cpl_applet_common(HWND hwnd, UINT msg, LPARAM lp1, LPARAM lp2, int iconId, int nameId, int infoId)
{
    (void)hwnd; (void)lp1;
    switch (msg) {
    case 1: /* CPL_INIT */ return TRUE;
    case 2: /* CPL_GETCOUNT */ return 1;
    case 3: /* CPL_INQUIRE */
        if (lp2 && tt_mem_writable((void *)lp2, sizeof(CPLINFO_SAT))) {
            CPLINFO_SAT *ci = (CPLINFO_SAT *)lp2;
            ci->idIcon = iconId;
            ci->idName = nameId;
            ci->idInfo = infoId;
            ci->lData = 0;
            return 0;
        }
        return 1;
    case 5: /* CPL_DBLCLK */
    case 6: /* CPL_STOP */
    case 7: /* CPL_EXIT */
        return 0;
    default:
        return 0;
    }
}

static WINAPI LONG tt_inetcpl_CPlApplet(HWND h, UINT m, LPARAM l1, LPARAM l2) { return (LONG)cpl_applet_common(h, m, l1, l2, 100, 101, 102); }
static WINAPI LONG tt_joy_CPlApplet(HWND h, UINT m, LPARAM l1, LPARAM l2)     { return (LONG)cpl_applet_common(h, m, l1, l2, 200, 201, 202); }
static WINAPI void tt_ShowJoyCPL(HWND hWnd)
{
    if (tt_joy_CPlApplet(hWnd, 1 /* CPL_INIT */, 0, 0)) {
        tt_joy_CPlApplet(hWnd, 5 /* CPL_DBLCLK */, 0, 0);
        tt_joy_CPlApplet(hWnd, 7 /* CPL_EXIT */, 0, 0);
    }
}
static WINAPI LONG tt_desk_CPlApplet(HWND h, UINT m, LPARAM l1, LPARAM l2)    { return (LONG)cpl_applet_common(h, m, l1, l2, 300, 301, 302); }
static WINAPI LONG tt_appwiz_CPlApplet(HWND h, UINT m, LPARAM l1, LPARAM l2)  { return (LONG)cpl_applet_common(h, m, l1, l2, 400, 401, 402); }

static WINAPI BOOL tt_LaunchInternetControlPanel(HWND parent) { return parent ? TRUE : TRUE; }
static WINAPI BOOL tt_LaunchConnectionDialog(HWND parent)     { return parent ? FALSE : FALSE; }
static WINAPI BOOL tt_LaunchPrivacyDialog(HWND parent)        { return parent ? FALSE : FALSE; }
static WINAPI BOOL tt_LaunchSiteCertDialog(HWND parent)       { return parent ? FALSE : FALSE; }
static WINAPI HRESULT tt_inetcpl_DllInstall(BOOL bInstall, LPCWSTR pszCmdLine) { (void)bInstall; (void)pszCmdLine; return S_OK; }

/* ==================================================================
 * EXPORTED FUNCTIONS: 9. CARDS (5 exports - Real GDI playing card renderer!)
 * ================================================================== */
static WINAPI BOOL tt_cdtInit(INT *dx, INT *dy)
{
    if (!dx || !dy || !tt_mem_writable(dx, sizeof(INT)) || !tt_mem_writable(dy, sizeof(INT)))
        return FALSE;
    if (!p4_poke_u32(dx, 71u) || !p4_poke_u32(dy, 96u))
        return FALSE;
    g_cards_inited.store(true, std::memory_order_relaxed);
    return TRUE;
}

static WINAPI BOOL tt_cdtDrawExt(HDC hdc, INT x, INT y, INT dx, INT dy, INT card, INT type, DWORD color)
{
    if (!hdc || dx <= 0 || dy <= 0) return FALSE;
    typedef HBRUSH (WINAPI *csb_t)(DWORD);
    typedef void *(WINAPI *cpen_t)(int, int, DWORD);
    typedef void *(WINAPI *sel_t)(HDC, void *);
    typedef BOOL (WINAPI *del_t)(void *);
    typedef BOOL (WINAPI *rrect_t)(HDC, int, int, int, int, int, int);
    typedef int (WINAPI *sbkm_t)(HDC, int);
    typedef DWORD (WINAPI *stc_t)(HDC, DWORD);
    typedef BOOL (WINAPI *tout_t)(HDC, int, int, LPCSTR, int);

    auto fn_csb  = (csb_t)P4_CACHED_BUILTIN("gdi32", "CreateSolidBrush");
    auto fn_cpen = (cpen_t)P4_CACHED_BUILTIN("gdi32", "CreatePen");
    auto fn_sel  = (sel_t)P4_CACHED_BUILTIN("gdi32", "SelectObject");
    auto fn_del  = (del_t)P4_CACHED_BUILTIN("gdi32", "DeleteObject");
    auto fn_rr   = (rrect_t)P4_CACHED_BUILTIN("gdi32", "RoundRect");
    auto fn_sbkm = (sbkm_t)P4_CACHED_BUILTIN("gdi32", "SetBkMode");
    auto fn_stc  = (stc_t)P4_CACHED_BUILTIN("gdi32", "SetTextColor");
    auto fn_tout = (tout_t)P4_CACHED_BUILTIN("gdi32", "TextOutA");
    if (!fn_csb || !fn_sel || !fn_del || !fn_rr) return TRUE;

    bool face_up = (type == 0 || type == 2) && (card >= 0 && card < 52);
    DWORD fill_col = face_up ? (type == 2 ? 0x00000000u : 0x00FFFFFFu) : (color ? color : 0x00800000u);
    HBRUSH br = fn_csb(fill_col);
    void *pen = fn_cpen ? fn_cpen(0, 1, 0x00000000u) : nullptr;
    void *old_br = br ? fn_sel(hdc, br) : nullptr;
    void *old_pen = pen ? fn_sel(hdc, pen) : nullptr;
    fn_rr(hdc, x, y, x + dx, y + dy, 6, 6);
    if (face_up && fn_tout) {
        static const char *ranks[13] = { "A","2","3","4","5","6","7","8","9","10","J","Q","K" };
        static const char suits[4] = { 'C', 'D', 'H', 'S' };
        int suit = card & 3, rank = card >> 2;
        bool red = (suit == 1 || suit == 2);
        int old_bkm = fn_sbkm ? fn_sbkm(hdc, 1) : 0; /* TRANSPARENT */
        DWORD old_tc = fn_stc ? fn_stc(hdc, red ? 0x000000CCu : 0x00000000u) : 0xFFFFFFFFu;
        char lbl[8];
        int n = snprintf(lbl, sizeof(lbl), "%s%c", ranks[rank % 13], suits[suit]);
        fn_tout(hdc, x + 5, y + 4, lbl, n);
        if (fn_stc && old_tc != 0xFFFFFFFFu) fn_stc(hdc, old_tc);
        if (fn_sbkm && old_bkm != 0) fn_sbkm(hdc, old_bkm);
    }
    if (old_pen) fn_sel(hdc, old_pen);
    if (old_br) fn_sel(hdc, old_br);
    if (pen) fn_del(pen);
    if (br) fn_del(br);
    return TRUE;
}

static WINAPI BOOL tt_cdtDraw(HDC hdc, INT x, INT y, INT card, INT type, DWORD color)
{
    return tt_cdtDrawExt(hdc, x, y, 71, 96, card, type, color);
}

static WINAPI BOOL tt_cdtAnimate(HDC hdc, INT cardback, INT x, INT y, INT frame)
{
    if (!hdc || frame < 0) return FALSE;
    return tt_cdtDrawExt(hdc, x, y, 71, 96, cardback, 1, 0x00800000u + (DWORD)(frame * 16));
}

static WINAPI void tt_cdtTerm(void) { g_cards_inited.store(false, std::memory_order_relaxed); }

/* ==================================================================
 * EXPORTED FUNCTIONS: 10. CRYPTEXT (4 exports + COM plumbing)
 * ================================================================== */
static WINAPI HRESULT tt_CryptExtAddPFXW(HWND hwnd, HINSTANCE hinst, LPCWSTR pszFile, int nCmdShow)
{
    (void)hwnd; (void)hinst; (void)nCmdShow;
    if (!pszFile) return E_INVALIDARG;
    size_t len = 0;
    if (!tt_safe_cwcsnlen(pszFile, SIZE_MAX / sizeof(WCHAR), &len) || len == 0) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_CryptExtAddPFX(HWND hwnd, HINSTANCE hinst, LPCSTR pszFile, int nCmdShow)
{
    if (!pszFile) return E_INVALIDARG;
    auto w = a2w(pszFile);
    return tt_CryptExtAddPFXW(hwnd, hinst, (LPCWSTR)w.c_str(), nCmdShow);
}

static WINAPI void tt_CryptExtOpenCERW(HWND hwnd, HINSTANCE hinst, LPCWSTR pszFile, int nCmdShow)
{
    (void)hwnd; (void)hinst; (void)nCmdShow;
    if (!pszFile) return;
    size_t len = 0;
    (void)tt_safe_cwcsnlen(pszFile, SIZE_MAX / sizeof(WCHAR), &len);
}

static WINAPI void tt_CryptExtOpenCER(HWND hwnd, HINSTANCE hinst, LPCSTR pszFile, int nCmdShow)
{
    if (!pszFile) return;
    auto w = a2w(pszFile);
    tt_CryptExtOpenCERW(hwnd, hinst, (LPCWSTR)w.c_str(), nCmdShow);
}

/* ==================================================================
 * EXPORTED FUNCTIONS: 11. STI (3 exports + COM plumbing)
 * ================================================================== */
static WINAPI HRESULT tt_StiCreateInstanceW(HINSTANCE hinst, DWORD dwVer, void **ppSti, tt::IUnknown *pUnkOuter)
{
    (void)hinst; (void)dwVer;
    if (!ppSti || !tt_mem_writable(ppSti, sizeof(void *))) return E_POINTER;
    return create_still_image_agg(pUnkOuter, pUnkOuter ? IID_IUnknown : IID_IStillImageW_, ppSti);
}

static WINAPI HRESULT tt_StiCreateInstanceA(HINSTANCE hinst, DWORD dwVer, void **ppSti, tt::IUnknown *pUnkOuter)
{
    (void)hinst; (void)dwVer;
    if (!ppSti || !tt_mem_writable(ppSti, sizeof(void *))) return E_POINTER;
    return create_still_image_agg(pUnkOuter, pUnkOuter ? IID_IUnknown : IID_IStillImageA_, ppSti);
}

static WINAPI HRESULT tt_sti_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!ppv || !tt::com_clear(ppv)) return E_POINTER;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    if (!(*rclsid == CLSID_StillImage_)) return (HRESULT)0x80040111;
    return create_generic_cf_ms(*rclsid, *riid, ppv, create_still_image);
}

/* ==================================================================
 * EXPORTED FUNCTIONS: 12. NTPRINT (3 exports)
 * ================================================================== */
struct NtPrintMonInfo {
    std::vector<std::u16string> names;
};

static std::unordered_set<NtPrintMonInfo *> g_ntprint_handles;

struct MONITOR_INFO_2W_SAT {
    LPWSTR pName;
    LPWSTR pEnvironment;
    LPWSTR pDLLName;
};

static WINAPI HANDLE tt_PSetupCreateMonitorInfo(DWORD dwFlags, LPCWSTR pServerName)
{
    (void)dwFlags;
    std::u16string srv;
    if (pServerName) {
        bool oom = false;
        if (!tt_peek_guest_wstr(pServerName, srv, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
            return nullptr;
        }
        if (!srv.empty() && (srv.size() < 3 || srv[0] != u'\\' || srv[1] != u'\\')) {
            tt_set_last_error(123 /* ERROR_INVALID_NAME */);
            return nullptr;
        }
    }
    const WCHAR *srv_ptr = pServerName ? (const WCHAR *)srv.c_str() : nullptr;
    typedef BOOL (WINAPI *em_t)(LPCWSTR, DWORD, BYTE *, DWORD, DWORD *, DWORD *);
    auto fn = (em_t)P4_CACHED_BUILTIN("winspool.drv", "EnumMonitorsW");
    NtPrintMonInfo *mi = new (std::nothrow) NtPrintMonInfo();
    if (!mi) return nullptr;
    if (fn) {
        DWORD needed = 0, returned = 0;
        fn(srv_ptr, 2, nullptr, 0, &needed, &returned);
        if (needed > 0) {
            std::vector<BYTE> buf;
            if (!tt_sized_read(needed, ERROR_INSUFFICIENT_BUFFER, [&](DWORD &n) -> DWORD {
                if (!tt::try_vec_grow(buf, n)) return ERROR_NOT_ENOUGH_MEMORY;
                buf.resize(n);
                return fn(srv_ptr, 2, buf.data(), n, &n, &returned) ? 0 : tt_get_last_error();
            })) {
                auto *arr = (const MONITOR_INFO_2W_SAT *)buf.data();
                for (DWORD i = 0; i < returned; i++) {
                    if (arr[i].pName) {
                        size_t l = tt_wcslen(arr[i].pName);
                        if (!tt::try_vec_grow(mi->names, mi->names.size() + 1)) {
                            delete mi; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr;
                        }
                        mi->names.emplace_back((const char16_t *)arr[i].pName, l);
                    }
                }
            }
        }
    }
    if (mi->names.empty()) {
        if (!tt::try_vec_grow(mi->names, 1)) { delete mi; tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
        mi->names.push_back(u"Local Port");
    }
    tt::SysvScopedLock lk2(g_misc_mu);
    if (!tt::try_hash_insert_probe(g_ntprint_handles)) {
        lk2.unlock();
        delete mi;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    g_ntprint_handles.insert(mi);
    lk2.unlock();
    return (HANDLE)mi;
}

static WINAPI void tt_PSetupDestroyMonitorInfo(HANDLE hMonInfo)
{
    if (!hMonInfo) return;
    NtPrintMonInfo *mi = (NtPrintMonInfo *)hMonInfo;
    tt::ScopedLock lk2(g_misc_mu);
    size_t erased = g_ntprint_handles.erase(mi);
    lk2.unlock();
    if (erased) delete mi;
}

static WINAPI BOOL tt_PSetupEnumMonitor(HANDLE hMonInfo, DWORD dwIndex, LPWSTR pBuffer, DWORD *pdwSize)
{
    NtPrintMonInfo *mi = (NtPrintMonInfo *)hMonInfo;
    DWORD cap = 0;
    if (!mi || !pdwSize || !tt_mem_writable(pdwSize, 4) || !tt_peek_copy(&cap, pdwSize, sizeof cap)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string nm;
    tt::SysvScopedLock lk2(g_misc_mu);
    if (!g_ntprint_handles.count(mi)) {
        lk2.unlock();
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (dwIndex >= mi->names.size()) {
        lk2.unlock();
        tt_set_last_error(ERROR_NO_MORE_ITEMS);
        return FALSE;
    }
    nm = mi->names[dwIndex];
    lk2.unlock();
    DWORD need = (DWORD)(nm.size() + 1);
    if (!pBuffer || cap < need) {
        if (!tt_poke_copy(pdwSize, &need, sizeof need)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_poke_copy(pBuffer, nm.c_str(), (size_t)need * sizeof(WCHAR)) ||
        !tt_poke_copy(pdwSize, &need, sizeof need)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

/* ==================================================================
 * EXPORTED FUNCTIONS: 13. CRYPTDLL (MD5* + Kerberos CDLocate*)
 * ================================================================== */
static WINAPI void tt_cryptdll_MD5Init(void *ctx)
{
    typedef void (WINAPI *fn_t)(void *);
    auto fn = (fn_t)P4_CACHED_BUILTIN("advapi32", "MD5Init");
    if (fn) fn(ctx);
}
static WINAPI void tt_cryptdll_MD5Update(void *ctx, const BYTE *data, UINT len)
{
    typedef void (WINAPI *fn_t)(void *, const BYTE *, UINT);
    auto fn = (fn_t)P4_CACHED_BUILTIN("advapi32", "MD5Update");
    if (fn) fn(ctx, data, len);
}
static WINAPI void tt_cryptdll_MD5Final(void *ctx)
{
    typedef void (WINAPI *fn_t)(void *);
    auto fn = (fn_t)P4_CACHED_BUILTIN("advapi32", "MD5Final");
    if (fn) fn(ctx);
}

static CRYPTO_SYSTEM_ *krb_find_csys_locked(ULONG type)
{
    auto it = g_krb_reg_csys.find(type);
    if (it != g_krb_reg_csys.end()) return it->second;
    if (type == 17) return &g_csys_aes128;
    if (type == 18) return &g_csys_aes256;
    if (type == 23) return &g_csys_rc4;
    return nullptr;
}

static CHECKSUM_FUNCTION_ *krb_find_csum_locked(ULONG type)
{
    auto it = g_krb_reg_csum.find(type);
    if (it != g_krb_reg_csum.end()) return it->second;
    if (type == 1)  return &g_csum_crc32;
    if (type == 7)  return &g_csum_md5;
    if (type == 15) return &g_csum_hmac1;
    if (type == 16) return &g_csum_hmac2;
    return nullptr;
}

static WINAPI NTSTATUS tt_CDLocateCSystem(ULONG type, CRYPTO_SYSTEM_ **ppCSys)
{
    if (!ppCSys || !tt_mem_writable(ppCSys, sizeof(void *))) return STATUS_INVALID_PARAMETER;
    CRYPTO_SYSTEM_ *found = nullptr;
    {
        tt::ScopedLock l(g_krb_ctx_lock);
        found = krb_find_csys_locked(type);
    }
    if (!p4_poke_ptr(ppCSys, found)) return STATUS_INVALID_PARAMETER;
    return found ? STATUS_SUCCESS : (NTSTATUS)0x80090331 /* SEC_E_ALGORITHM_MISMATCH */;
}

static WINAPI NTSTATUS tt_CDLocateCheckSum(ULONG type, CHECKSUM_FUNCTION_ **ppCSum)
{
    if (!ppCSum || !tt_mem_writable(ppCSum, sizeof(void *))) return STATUS_INVALID_PARAMETER;
    CHECKSUM_FUNCTION_ *found = nullptr;
    {
        tt::ScopedLock l(g_krb_ctx_lock);
        found = krb_find_csum_locked(type);
    }
    if (!p4_poke_ptr(ppCSum, found)) return STATUS_INVALID_PARAMETER;
    return found ? STATUS_SUCCESS : (NTSTATUS)0x80090331;
}

static WINAPI NTSTATUS tt_CDLocateRng(ULONG type, RANDOM_NUMBER_GENERATOR_ **ppRng)
{
    if (!ppRng || !tt_mem_writable(ppRng, sizeof(void *))) return STATUS_INVALID_PARAMETER;
    RANDOM_NUMBER_GENERATOR_ *found = nullptr;
    {
        tt::ScopedLock l(g_krb_ctx_lock);
        auto it = g_krb_reg_rng.find(type);
        if (it != g_krb_reg_rng.end()) found = it->second;
        else if (type == 0) found = &g_krb_rng;
    }
    if (!p4_poke_ptr(ppRng, found)) return STATUS_INVALID_PARAMETER;
    return found ? STATUS_SUCCESS : (NTSTATUS)0x80090331;
}

static WINAPI NTSTATUS tt_CDRegisterCSystem(const CRYPTO_SYSTEM_ *pCSys)
{
    CRYPTO_SYSTEM_ snap{};
    if (!pCSys || !tt_peek_copy(&snap, pCSys, sizeof(snap))) return STATUS_INVALID_PARAMETER;
    std::unique_ptr<CRYPTO_SYSTEM_> node(new (std::nothrow) CRYPTO_SYSTEM_(snap));
    if (!node) return (NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */;
    CRYPTO_SYSTEM_ *raw = node.get();
    ULONG etype = raw->EncryptionType;
    tt::SysvScopedLock l(g_krb_ctx_lock);
    bool exists = g_krb_reg_csys.find(etype) != g_krb_reg_csys.end();
    if (!tt::try_vec_grow(g_krb_csys_store, g_krb_csys_store.size() + 1) ||
        (!exists && !tt::try_hash_insert_probe(g_krb_reg_csys)))
        return (NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */;
    g_krb_csys_store.push_back(std::move(node));
    g_krb_reg_csys[etype] = raw;
    return STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_CDRegisterCheckSum(const CHECKSUM_FUNCTION_ *pCSum)
{
    CHECKSUM_FUNCTION_ snap{};
    if (!pCSum || !tt_peek_copy(&snap, pCSum, sizeof(snap))) return STATUS_INVALID_PARAMETER;
    std::unique_ptr<CHECKSUM_FUNCTION_> node(new (std::nothrow) CHECKSUM_FUNCTION_(snap));
    if (!node) return (NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */;
    CHECKSUM_FUNCTION_ *raw = node.get();
    ULONG ctype = raw->CheckSumType;
    tt::SysvScopedLock l(g_krb_ctx_lock);
    bool exists = g_krb_reg_csum.find(ctype) != g_krb_reg_csum.end();
    if (!tt::try_vec_grow(g_krb_csum_store, g_krb_csum_store.size() + 1) ||
        (!exists && !tt::try_hash_insert_probe(g_krb_reg_csum)))
        return (NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */;
    g_krb_csum_store.push_back(std::move(node));
    g_krb_reg_csum[ctype] = raw;
    return STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_CDRegisterRng(const RANDOM_NUMBER_GENERATOR_ *pRng)
{
    RANDOM_NUMBER_GENERATOR_ snap{};
    if (!pRng || !tt_peek_copy(&snap, pRng, sizeof(snap))) return STATUS_INVALID_PARAMETER;
    std::unique_ptr<RANDOM_NUMBER_GENERATOR_> node(new (std::nothrow) RANDOM_NUMBER_GENERATOR_(snap));
    if (!node) return (NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */;
    RANDOM_NUMBER_GENERATOR_ *raw = node.get();
    ULONG rtype = raw->Type;
    tt::SysvScopedLock l(g_krb_ctx_lock);
    bool exists = g_krb_reg_rng.find(rtype) != g_krb_reg_rng.end();
    if (!tt::try_vec_grow(g_krb_rng_store, g_krb_rng_store.size() + 1) ||
        (!exists && !tt::try_hash_insert_probe(g_krb_reg_rng)))
        return (NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */;
    g_krb_rng_store.push_back(std::move(node));
    g_krb_reg_rng[rtype] = raw;
    return STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_CDBuildVect(ULONG *pCount, ULONG *pEtypes)
{
    if (!pCount || !tt_mem_writable(pCount, sizeof(ULONG))) return STATUS_INVALID_PARAMETER;
    ULONG cap = 0;
    if (!tt_peek_copy(&cap, pCount, sizeof(cap))) return STATUS_INVALID_PARAMETER;
    std::vector<ULONG> types = { 18u, 17u, 23u };
    {
        tt::SysvScopedLock l(g_krb_ctx_lock);
        size_t need = 0;
        if (__builtin_add_overflow(types.size(), g_krb_reg_csys.size(), &need) ||
            !tt::try_vec_grow(types, need))
            return (NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */;
        for (const auto &kv : g_krb_reg_csys) {
            if (kv.first != 18u && kv.first != 17u && kv.first != 23u)
                types.push_back(kv.first);
        }
    }
    ULONG needed = (ULONG)types.size();
    if (!pEtypes) {
        return p4_poke_u32(pCount, needed) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
    }
    if (cap < needed) {
        if (!p4_poke_u32(pCount, needed)) return STATUS_INVALID_PARAMETER;
        return (NTSTATUS)0xC0000023u /* STATUS_BUFFER_TOO_SMALL */;
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)needed, sizeof(ULONG), &bytes) || !tt_poke_copy(pEtypes, types.data(), bytes) ||
        !p4_poke_u32(pCount, needed))
        return STATUS_INVALID_PARAMETER;
    return STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_CDBuildIntegrityVect(ULONG *pCount, ULONG *pCheckSums)
{
    if (!pCount || !tt_mem_writable(pCount, sizeof(ULONG))) return STATUS_INVALID_PARAMETER;
    ULONG cap = 0;
    if (!tt_peek_copy(&cap, pCount, sizeof(cap))) return STATUS_INVALID_PARAMETER;
    std::vector<ULONG> types = { 16u, 15u, 7u, 1u };
    {
        tt::SysvScopedLock l(g_krb_ctx_lock);
        size_t need = 0;
        if (__builtin_add_overflow(types.size(), g_krb_reg_csum.size(), &need) ||
            !tt::try_vec_grow(types, need))
            return (NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */;
        for (const auto &kv : g_krb_reg_csum) {
            if (kv.first != 16u && kv.first != 15u && kv.first != 7u && kv.first != 1u)
                types.push_back(kv.first);
        }
    }
    ULONG needed = (ULONG)types.size();
    if (!pCheckSums) {
        return p4_poke_u32(pCount, needed) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
    }
    if (cap < needed) {
        if (!p4_poke_u32(pCount, needed)) return STATUS_INVALID_PARAMETER;
        return (NTSTATUS)0xC0000023u /* STATUS_BUFFER_TOO_SMALL */;
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)needed, sizeof(ULONG), &bytes) || !tt_poke_copy(pCheckSums, types.data(), bytes) ||
        !p4_poke_u32(pCount, needed))
        return STATUS_INVALID_PARAMETER;
    return STATUS_SUCCESS;
}

static WINAPI NTSTATUS tt_CDFindCommonCSystem(ULONG ClientCount, const ULONG *ClientEtypes, ULONG *SelectedEtype)
{
    ULONG zero = 0;
    if (!SelectedEtype || !tt_mem_writable(SelectedEtype, sizeof(ULONG)) ||
        !tt_probe_poke_copy(SelectedEtype, &zero, sizeof(zero)))
        return STATUS_INVALID_PARAMETER;
    if (ClientCount == 0 || !ClientEtypes) return STATUS_INVALID_PARAMETER;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)ClientCount, sizeof(ULONG), &bytes) || !tt_mem_readable(ClientEtypes, bytes))
        return STATUS_INVALID_PARAMETER;
    ULONG found = 0;
    bool matched = false;
    ULONG chunk[256];
    for (size_t off = 0; off < (size_t)ClientCount && !matched; ) {
        size_t n = std::min<size_t>((size_t)ClientCount - off, sizeof(chunk) / sizeof(chunk[0]));
        if (!tt_probe_peek_copy(chunk, ClientEtypes + off, n * sizeof(ULONG)))
            return STATUS_INVALID_PARAMETER;
        tt::SysvScopedLock l(g_krb_ctx_lock);
        for (size_t i = 0; i < n; i++) {
            if (krb_find_csys_locked(chunk[i])) {
                found = chunk[i];
                matched = true;
                break;
            }
        }
        off += n;
    }
    if (matched) {
        if (!tt_probe_poke_copy(SelectedEtype, &found, sizeof(found))) return STATUS_INVALID_PARAMETER;
        return STATUS_SUCCESS;
    }
    return (NTSTATUS)0x80090331 /* SEC_E_ALGORITHM_MISMATCH */;
}

static WINAPI NTSTATUS tt_CDFindCommonCSystemWithKey(ULONG ClientCount, const ULONG *ClientEtypes,
                                                    ULONG KeyCount, const ULONG *KeyEtypes, ULONG *SelectedEtype)
{
    ULONG zero = 0;
    if (!SelectedEtype || !tt_mem_writable(SelectedEtype, sizeof(ULONG)) ||
        !tt_probe_poke_copy(SelectedEtype, &zero, sizeof(zero)))
        return STATUS_INVALID_PARAMETER;
    if (ClientCount == 0 || !ClientEtypes || KeyCount == 0 || !KeyEtypes)
        return STATUS_INVALID_PARAMETER;
    size_t cbytes = 0, kbytes = 0;
    if (!tt::checked_mul((size_t)ClientCount, sizeof(ULONG), &cbytes) || !tt_mem_readable(ClientEtypes, cbytes) ||
        !tt::checked_mul((size_t)KeyCount, sizeof(ULONG), &kbytes) || !tt_mem_readable(KeyEtypes, kbytes))
        return STATUS_INVALID_PARAMETER;
    std::vector<ULONG> k;
    if (!tt::try_vec_grow(k, (size_t)KeyCount)) return (NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */;
    k.resize((size_t)KeyCount);
    if (!tt_probe_peek_copy(k.data(), KeyEtypes, kbytes)) return STATUS_INVALID_PARAMETER;
    std::sort(k.begin(), k.end());
    k.erase(std::unique(k.begin(), k.end()), k.end());
    ULONG found = 0;
    bool matched = false;
    ULONG chunk[256];
    for (size_t off = 0; off < (size_t)ClientCount && !matched; ) {
        size_t n = std::min<size_t>((size_t)ClientCount - off, sizeof(chunk) / sizeof(chunk[0]));
        if (!tt_probe_peek_copy(chunk, ClientEtypes + off, n * sizeof(ULONG)))
            return STATUS_INVALID_PARAMETER;
        tt::SysvScopedLock l(g_krb_ctx_lock);
        for (size_t i = 0; i < n; i++) {
            ULONG et = chunk[i];
            if (krb_find_csys_locked(et) && std::binary_search(k.begin(), k.end(), et)) {
                found = et;
                matched = true;
                break;
            }
        }
        off += n;
    }
    if (matched) {
        if (!tt_probe_poke_copy(SelectedEtype, &found, sizeof(found))) return STATUS_INVALID_PARAMETER;
        return STATUS_SUCCESS;
    }
    return (NTSTATUS)0x80090331 /* SEC_E_ALGORITHM_MISMATCH */;
}

static WINAPI NTSTATUS tt_CDGenerateRandomBits(BYTE *pbBuffer, ULONG cbBuffer)
{
    if (cbBuffer == 0) return STATUS_SUCCESS;
    if (!pbBuffer || cbBuffer > (ULONG)INT32_MAX || !tt_mem_writable(pbBuffer, cbBuffer))
        return STATUS_INVALID_PARAMETER;
    return krb_gen_random(pbBuffer, cbBuffer) ? STATUS_SUCCESS : (NTSTATUS)0xC0000001u;
}

/* ==================================================================
 * EXPORTED FUNCTIONS: 14. WINNLS32 (2) & 15. RTUTILS (2)
 * ================================================================== */
static WINAPI BOOL tt_WINNLS32EnableIME(HWND hWnd, BOOL fEnable)
{
    uintptr_t k = (uintptr_t)hWnd;
    tt::SysvScopedLock lk2(g_misc_mu);
    auto it = g_ime_state.find(k);
    BOOL prev = FALSE;
    if (it != g_ime_state.end()) {
        prev = it->second;
        it->second = fEnable ? TRUE : FALSE;
    } else if (tt::try_hash_insert_probe(g_ime_state)) {
        g_ime_state.emplace(k, fEnable ? TRUE : FALSE);
    }
    g_ime_state_count.store(g_ime_state.size() + g_ime_conv_modes.size(), std::memory_order_release);
    lk2.unlock();
    return prev;
}

static WINAPI BOOL tt_WINNLS32GetEnableStatus(HWND hWnd)
{
    tt::SysvScopedLock lk2(g_misc_mu);
    BOOL cur = g_ime_state.count((uintptr_t)hWnd) ? g_ime_state[(uintptr_t)hWnd] : FALSE;
    lk2.unlock();
    return cur;
}

static WINAPI UINT tt_WINNLS32GetIMEHotKey(HWND hWnd)
{
    if (hWnd) {
        typedef BOOL (WINAPI *isw_t)(HWND);
        auto fn = (isw_t)P4_CACHED_BUILTIN("user32", "IsWindow");
        if (fn && !fn(hWnd)) return 0u;
    }
    return 0u;
}

static void winnls32_fill_default_profile(HWND hWnd, IMEPROA_ *out)
{
    memset(out, 0, sizeof(*out));
    out->hWnd = hWnd;
    out->year = 2026; out->month = 1; out->day = 1;
    out->wVersion = 0x000A0000u;
    memcpy(out->szDescription, "Microsoft IME", 14);
    memcpy(out->szName, "IMJP", 5);
}

static WINAPI BOOL tt_IMP32GetIME(HWND hWnd, IMEPROA_ *lpImePro)
{
    if (!lpImePro || !tt_mem_writable(lpImePro, sizeof(IMEPROA_))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    IMEPROA_ tmp;
    {
        tt::SysvScopedLock lk(g_misc_mu);
        if (g_ime_profile_set) tmp = g_ime_profile;
        else winnls32_fill_default_profile(hWnd, &tmp);
    }
    tmp.hWnd = hWnd;
    if (!tt_poke_copy(lpImePro, &tmp, sizeof(tmp))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_IMP32QueryIME(IMEPROA_ *lpImePro)
{
    if (!lpImePro || !tt_mem_writable(lpImePro, sizeof(IMEPROA_))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    IMEPROA_ tmp;
    {
        tt::SysvScopedLock lk(g_misc_mu);
        if (g_ime_profile_set) tmp = g_ime_profile;
        else winnls32_fill_default_profile(nullptr, &tmp);
    }
    if (!tt_poke_copy(lpImePro, &tmp, sizeof(tmp))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_IMP32SetIME(HWND hWnd, const IMEPROA_ *lpImePro)
{
    IMEPROA_ copy;
    if (!lpImePro || !tt_peek_copy(&copy, lpImePro, sizeof(copy))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    copy.hWnd = hWnd;
    tt::SysvScopedLock lk(g_misc_mu);
    g_ime_profile = copy;
    g_ime_profile_set = true;
    return TRUE;
}

static WINAPI LRESULT tt_IME32SendIMEMessageEx(HWND hWnd, LPARAM lParam)
{
    if (!lParam) return 0;
    void *hMem = (void *)lParam;
    IMESTRUCT_ st = {};
    bool from_global = false;
    SIZE_T gsz = tt_GlobalSize(hMem);
    if (gsz >= sizeof(IMESTRUCT_)) {
        void *p = tt_GlobalLock(hMem);
        if (!p) return 0;
        memcpy(&st, p, sizeof(st));
        from_global = true;
        tt_GlobalUnlock(hMem);
    } else if (lParam && tt_peek_copy(&st, (void *)lParam, sizeof(st))) {
    } else {
        return 0;
    }
    LRESULT ret = 0;
    switch (st.fnc) {
    case 0x0004u: /* IME_SETOPEN */
        tt_WINNLS32EnableIME(hWnd, st.wParam != 0);
        ret = 1;
        break;
    case 0x0005u: /* IME_GETOPEN */
        ret = tt_WINNLS32GetEnableStatus(hWnd) ? 1 : 0;
        break;
    case 0x0007u: /* IME_GETVERSION */
        ret = 0x000A0000;
        break;
    case 0x0010u: /* IME_SETCONVERSIONMODE */ {
        uintptr_t k = (uintptr_t)hWnd;
        tt::SysvScopedLock lk(g_misc_mu);
        auto it = g_ime_conv_modes.find(k);
        DWORD prev = 0u;
        if (it != g_ime_conv_modes.end()) {
            prev = it->second;
            it->second = (DWORD)st.wParam;
        } else if (tt::try_hash_insert_probe(g_ime_conv_modes)) {
            g_ime_conv_modes.emplace(k, (DWORD)st.wParam);
        }
        g_ime_state_count.store(g_ime_state.size() + g_ime_conv_modes.size(), std::memory_order_release);
        ret = (LRESULT)prev;
        break;
    }
    case 0x0011u: /* IME_GETCONVERSIONMODE */ {
        tt::SysvScopedLock lk(g_misc_mu);
        ret = (LRESULT)(g_ime_conv_modes.count((uintptr_t)hWnd) ? g_ime_conv_modes[(uintptr_t)hWnd] : 0u);
        break;
    }
    default:
        ret = 0;
        break;
    }
    if (from_global) {
        if (tt_GlobalSize(hMem) >= sizeof(IMESTRUCT_)) {
            void *p = tt_GlobalLock(hMem);
            if (p) {
                ((IMESTRUCT_ *)p)->wParam = (WPARAM)ret;
                tt_GlobalUnlock(hMem);
            }
        }
    }
    return ret;
}

extern "C" bool tt_rtutils_trace_query(DWORD dwTraceID, DWORD *outFlags)
{
    tt::SysvScopedLock lk(g_misc_mu);
    auto it = g_trace_clients.find(dwTraceID);
    if (it == g_trace_clients.end()) return false;
    if (outFlags) *outFlags = it->second.flags;
    return true;
}

static WINAPI DWORD tt_TraceRegisterExW(LPCWSTR lpszCallerName, DWORD dwFlags)
{
    if (!lpszCallerName) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0xFFFFFFFFu; }
    std::string nm = w2a(lpszCallerName);
    if (nm.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0xFFFFFFFFu; }
    tt::SysvScopedLock lk2(g_misc_mu);
    if (!tt::try_hash_insert_probe(g_trace_clients)) {
        lk2.unlock();
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0xFFFFFFFFu;
    }
    DWORD id = g_next_trace_id++;
    g_trace_clients.emplace(id, TraceClient_{ std::move(nm), dwFlags });
    lk2.unlock();
    return id;
}

static WINAPI DWORD tt_TraceRegisterExA(LPCSTR lpszCallerName, DWORD dwFlags)
{
    if (!lpszCallerName) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0xFFFFFFFFu; }
    auto w = a2w(lpszCallerName);
    return tt_TraceRegisterExW((LPCWSTR)w.c_str(), dwFlags);
}

static WINAPI DWORD tt_TraceDeregisterW(DWORD dwTraceID)
{
    tt::SysvScopedLock lk2(g_misc_mu);
    size_t erased = g_trace_clients.erase(dwTraceID);
    lk2.unlock();
    if (!erased) { tt_set_last_error(ERROR_INVALID_PARAMETER); return ERROR_INVALID_PARAMETER; }
    return 0;
}

static WINAPI DWORD tt_TraceDeregisterA(DWORD dwTraceID) { return tt_TraceDeregisterW(dwTraceID); }

static WINAPI DWORD tt_TraceDeregisterExW(DWORD dwTraceID, DWORD dwFlags)
{
    (void)dwFlags;
    return tt_TraceDeregisterW(dwTraceID);
}

static WINAPI DWORD tt_TraceDeregisterExA(DWORD dwTraceID, DWORD dwFlags)
{
    (void)dwFlags;
    return tt_TraceDeregisterW(dwTraceID);
}

static WINAPI DWORD tt_TracePutsExW(DWORD dwTraceID, DWORD dwTracingFlags, LPCWSTR lpszString)
{
    (void)dwTracingFlags;
    if (lpszString && !tt_safe_cwcsnlen(lpszString, SIZE_MAX / sizeof(WCHAR), NULL)) return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk2(g_misc_mu);
    bool ok = g_trace_clients.count(dwTraceID) != 0;
    lk2.unlock();
    return ok ? 0u : ERROR_INVALID_PARAMETER;
}

static WINAPI DWORD tt_TracePutsExA(DWORD dwTraceID, DWORD dwTracingFlags, LPCSTR lpszString)
{
    (void)dwTracingFlags;
    if (lpszString && !tt_safe_cstrnlen(lpszString, SIZE_MAX, NULL)) return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk2(g_misc_mu);
    bool ok = g_trace_clients.count(dwTraceID) != 0;
    lk2.unlock();
    return ok ? 0u : ERROR_INVALID_PARAMETER;
}

static WINAPI DWORD tt_RouterGetErrorStringW(DWORD dwError, LPWSTR *lplpErrorString)
{
    if (!lplpErrorString || !tt::com_clear(lplpErrorString)) return ERROR_INVALID_PARAMETER;
    typedef DWORD (WINAPI *ras_err_w_t)(UINT, WCHAR *, DWORD);
    auto ras_err = (ras_err_w_t)P4_CACHED_BUILTIN("rasapi32", "RasGetErrorStringW");
    if (!ras_err) return 317u /* ERROR_MR_MID_NOT_FOUND */;
    WCHAR buf[512] = {};
    if (ras_err(dwError, buf, 512) != 0 || !buf[0]) return 317u /* ERROR_MR_MID_NOT_FOUND */;
    size_t len = tt_wcslen(buf);
    WCHAR *out = (WCHAR *)tt_LocalAlloc(0x0040u /* LPTR */, (len + 1) * sizeof(WCHAR));
    if (!out) return ERROR_NOT_ENOUGH_MEMORY;
    memcpy(out, buf, (len + 1) * sizeof(WCHAR));
    if (!p4_poke_ptr(lplpErrorString, out)) {
        tt_LocalFree(out);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}

static WINAPI DWORD tt_RouterGetErrorStringA(DWORD dwError, LPSTR *lplpErrorString)
{
    if (!lplpErrorString || !tt::com_clear(lplpErrorString)) return ERROR_INVALID_PARAMETER;
    typedef DWORD (WINAPI *ras_err_a_t)(UINT, char *, DWORD);
    auto ras_err = (ras_err_a_t)P4_CACHED_BUILTIN("rasapi32", "RasGetErrorStringA");
    if (!ras_err) return 317u /* ERROR_MR_MID_NOT_FOUND */;
    char buf[512] = {};
    if (ras_err(dwError, buf, 512) != 0 || !buf[0]) return 317u /* ERROR_MR_MID_NOT_FOUND */;
    size_t len = strlen(buf);
    char *out = (char *)tt_LocalAlloc(0x0040u /* LPTR */, len + 1);
    if (!out) return ERROR_NOT_ENOUGH_MEMORY;
    memcpy(out, buf, len + 1);
    if (!p4_poke_ptr(lplpErrorString, out)) {
        tt_LocalFree(out);
        return ERROR_INVALID_PARAMETER;
    }
    return 0;
}

/* ==================================================================
 * EXPORTED FUNCTIONS: 16. MSCAT32 (28 wintrust forwarders)
 * ================================================================== */
#define MSCAT_FWD1(ret, name, t1) \
    static WINAPI ret tt_mscat_##name(t1 a1) { \
        typedef ret (WINAPI *fn_t)(t1); auto f = (fn_t)P4_CACHED_BUILTIN("wintrust", #name); \
        return f ? f(a1) : (ret)0; }
#define MSCAT_FWD2(ret, name, t1, t2) \
    static WINAPI ret tt_mscat_##name(t1 a1, t2 a2) { \
        typedef ret (WINAPI *fn_t)(t1, t2); auto f = (fn_t)P4_CACHED_BUILTIN("wintrust", #name); \
        return f ? f(a1, a2) : (ret)0; }
#define MSCAT_FWD3(ret, name, t1, t2, t3) \
    static WINAPI ret tt_mscat_##name(t1 a1, t2 a2, t3 a3) { \
        typedef ret (WINAPI *fn_t)(t1, t2, t3); auto f = (fn_t)P4_CACHED_BUILTIN("wintrust", #name); \
        return f ? f(a1, a2, a3) : (ret)0; }
#define MSCAT_FWD4(ret, name, t1, t2, t3, t4) \
    static WINAPI ret tt_mscat_##name(t1 a1, t2 a2, t3 a3, t4 a4) { \
        typedef ret (WINAPI *fn_t)(t1, t2, t3, t4); auto f = (fn_t)P4_CACHED_BUILTIN("wintrust", #name); \
        return f ? f(a1, a2, a3, a4) : (ret)0; }
#define MSCAT_FWD5(ret, name, t1, t2, t3, t4, t5) \
    static WINAPI ret tt_mscat_##name(t1 a1, t2 a2, t3 a3, t4 a4, t5 a5) { \
        typedef ret (WINAPI *fn_t)(t1, t2, t3, t4, t5); auto f = (fn_t)P4_CACHED_BUILTIN("wintrust", #name); \
        return f ? f(a1, a2, a3, a4, a5) : (ret)0; }
#define MSCAT_FWD6(ret, name, t1, t2, t3, t4, t5, t6) \
    static WINAPI ret tt_mscat_##name(t1 a1, t2 a2, t3 a3, t4 a4, t5 a5, t6 a6) { \
        typedef ret (WINAPI *fn_t)(t1, t2, t3, t4, t5, t6); auto f = (fn_t)P4_CACHED_BUILTIN("wintrust", #name); \
        return f ? f(a1, a2, a3, a4, a5, a6) : (ret)0; }
#define MSCAT_FWD7(ret, name, t1, t2, t3, t4, t5, t6, t7) \
    static WINAPI ret tt_mscat_##name(t1 a1, t2 a2, t3 a3, t4 a4, t5 a5, t6 a6, t7 a7) { \
        typedef ret (WINAPI *fn_t)(t1, t2, t3, t4, t5, t6, t7); auto f = (fn_t)P4_CACHED_BUILTIN("wintrust", #name); \
        return f ? f(a1, a2, a3, a4, a5, a6, a7) : (ret)0; }

MSCAT_FWD3(BOOL,   CryptCATAdminAcquireContext,         void *, const GUID *, DWORD)
MSCAT_FWD4(HANDLE, CryptCATAdminAddCatalog,             HANDLE, LPWSTR, LPWSTR, DWORD)
MSCAT_FWD4(BOOL,   CryptCATAdminCalcHashFromFileHandle, HANDLE, DWORD *, BYTE *, DWORD)
MSCAT_FWD5(HANDLE, CryptCATAdminEnumCatalogFromHash,    HANDLE, BYTE *, DWORD, DWORD, HANDLE *)
MSCAT_FWD3(BOOL,   CryptCATAdminReleaseCatalogContext,  HANDLE, HANDLE, DWORD)
MSCAT_FWD2(BOOL,   CryptCATAdminReleaseContext,         HANDLE, DWORD)
MSCAT_FWD1(BOOL,   CryptCATCDFClose,                    void *)
MSCAT_FWD5(void *, CryptCATCDFEnumAttributesWithCDFTag, void *, LPWSTR, void *, void *, void *)
MSCAT_FWD3(void *, CryptCATCDFEnumCatAttributes,        void *, void *, void *)
static WINAPI LPWSTR tt_mscat_CryptCATCDFEnumMembersByCDFTag(void *a1, LPWSTR a2, void *a3, void **a4)
{
    typedef LPWSTR (WINAPI *fn_t)(void *, LPWSTR, void *, void **, BOOL, void *);
    auto f = (fn_t)P4_CACHED_BUILTIN("wintrust", "CryptCATCDFEnumMembersByCDFTagEx");
    return f ? f(a1, a2, a3, a4, FALSE, nullptr) : nullptr;
}
MSCAT_FWD6(LPWSTR, CryptCATCDFEnumMembersByCDFTagEx,    void *, LPWSTR, void *, void **, BOOL, void *)
MSCAT_FWD2(void *, CryptCATCDFOpen,                     LPWSTR, void *)
MSCAT_FWD3(BOOL,   CryptCATCatalogInfoFromContext,      HANDLE, void *, DWORD)
MSCAT_FWD1(BOOL,   CryptCATClose,                       HANDLE)
MSCAT_FWD3(void *, CryptCATEnumerateAttr,               HANDLE, void *, void *)
MSCAT_FWD2(void *, CryptCATEnumerateCatAttr,            HANDLE, void *)
MSCAT_FWD2(void *, CryptCATEnumerateMember,             HANDLE, void *)
MSCAT_FWD3(void *, CryptCATGetAttrInfo,                 HANDLE, void *, LPWSTR)
MSCAT_FWD2(void *, CryptCATGetCatAttrInfo,              HANDLE, LPWSTR)
MSCAT_FWD2(void *, CryptCATGetMemberInfo,               HANDLE, LPWSTR)
MSCAT_FWD1(HANDLE, CryptCATHandleFromStore,             void *)
MSCAT_FWD5(HANDLE, CryptCATOpen,                        LPWSTR, DWORD, ULONG_PTR, DWORD, DWORD)
MSCAT_FWD1(BOOL,   CryptCATPersistStore,                HANDLE)
MSCAT_FWD6(void *, CryptCATPutAttrInfo,                 HANDLE, void *, LPWSTR, DWORD, DWORD, BYTE *)
MSCAT_FWD5(void *, CryptCATPutCatAttrInfo,              HANDLE, LPWSTR, DWORD, DWORD, BYTE *)
MSCAT_FWD7(void *, CryptCATPutMemberInfo,               HANDLE, LPWSTR, LPWSTR, GUID *, DWORD, DWORD, BYTE *)
MSCAT_FWD1(void *, CryptCATStoreFromHandle,             HANDLE)
MSCAT_FWD2(BOOL,   IsCatalogFile,                       HANDLE, LPWSTR)
MSCAT_FWD4(BOOL,   CatalogCompactHashDatabase,          LPCWSTR, LPCWSTR, LPCWSTR, DWORD)
MSCAT_FWD4(void *, CryptCATCDFEnumAttributes,           void *, void *, void *, void *)
MSCAT_FWD3(void *, CryptCATCDFEnumMembers,              void *, void *, void *)
MSCAT_FWD3(BOOL,   CryptCATVerifyMember,                HANDLE, void *, void *)
MSCAT_FWD3(BOOL,   MsCatConstructHashTag,               DWORD, BYTE *, LPWSTR *)
static WINAPI void tt_mscat_MsCatFreeHashTag(LPWSTR pwszHashTag)
{
    typedef void (WINAPI *fn_t)(LPWSTR);
    auto f = (fn_t)P4_CACHED_BUILTIN("wintrust", "MsCatFreeHashTag");
    if (f) f(pwszHashTag);
}

/* ==================================================================
 * EXPORTED FUNCTIONS: 17-30 Remaining Satellites
 * ================================================================== */

/* pidgen (2) */
static WINAPI int tt_PIDGenSimpA(LPCSTR key, int p1, int p2, int p3, int p4, int p5, int p6, int p7, int p8)
{
    (void)p1; (void)p2; (void)p3; (void)p4; (void)p5; (void)p6; (void)p7; (void)p8;
    if (!key) return 1; /* pgeProductKeyInvalid */
    size_t len = 0;
    if (!tt_safe_cstrnlen(key, SIZE_MAX, &len) || len == 0) return 1;
    return 0; /* pgeSuccess */
}

static WINAPI int tt_PIDGenSimpW(LPCWSTR key, int p1, int p2, int p3, int p4, int p5, int p6, int p7, int p8)
{
    if (!key) return 1;
    std::string a = w2a(key);
    return tt_PIDGenSimpA(a.c_str(), p1, p2, p3, p4, p5, p6, p7, p8);
}

/* atmlib (2) */
static WINAPI BOOL tt_ATMProperlyLoaded(void) { return g_atm_loaded.load(std::memory_order_relaxed) ? TRUE : FALSE; }
static WINAPI void tt_ATMFinish(void) { g_atm_loaded.store(false, std::memory_order_relaxed); }

/* winbrand (1) */
static WINAPI LPWSTR tt_BrandingFormatString(LPCWSTR format)
{
    if (!format) return nullptr;
    std::u16string s;
    if (!tt_peek_guest_wstr(format, s)) return nullptr;
    struct BrandTok { const char16_t *tok; size_t tlen; const char16_t *val; size_t vlen; };
    static constexpr BrandTok kToks[] = {
        { u"%WINDOWS_LONG%",      14, u"Microsoft Windows 11 Pro", 24 },
        { u"%WINDOWS_SHORT%",     15, u"Windows 11", 10 },
        { u"%WINDOWS_PRODUCT%",   17, u"Windows 11", 10 },
        { u"%WINDOWS_GENERIC%",   17, u"Windows", 7 },
        { u"%WINDOWS_COPYRIGHT%", 19, u"Copyright Microsoft Corporation. All rights reserved.", 53 },
    };
    std::u16string res;
    if (!tt::try_str_reserve(res, s.size())) return nullptr;
    size_t i = 0, n = s.size();
    while (i < n) {
        size_t pct = s.find(u'%', i);
        if (pct == std::u16string::npos) {
            size_t tail = n - i, need = 0;
            if (__builtin_add_overflow(res.size(), tail, &need) || !tt::try_str_reserve(res, need)) return nullptr;
            res.append(s, i, tail);
            break;
        }
        if (pct > i) {
            size_t seg = pct - i, need = 0;
            if (__builtin_add_overflow(res.size(), seg, &need) || !tt::try_str_reserve(res, need)) return nullptr;
            res.append(s, i, seg);
        }
        bool matched = false;
        for (const auto &t : kToks) {
            if (n - pct >= t.tlen && memcmp(s.data() + pct, t.tok, t.tlen * sizeof(char16_t)) == 0) {
                size_t need = 0;
                if (__builtin_add_overflow(res.size(), t.vlen, &need) || !tt::try_str_reserve(res, need)) return nullptr;
                res.append(t.val, t.vlen);
                i = pct + t.tlen;
                matched = true;
                break;
            }
        }
        if (!matched) {
            size_t need = 0;
            if (__builtin_add_overflow(res.size(), (size_t)1, &need) || !tt::try_str_reserve(res, need)) return nullptr;
            res.push_back(u'%');
            i = pct + 1;
        }
    }
    size_t chars = 0, bytes = 0;
    if (__builtin_add_overflow(res.size(), (size_t)1, &chars) ||
        __builtin_mul_overflow(chars, sizeof(WCHAR), &bytes))
        return nullptr;
    LPWSTR out = (LPWSTR)tt_GlobalAlloc(0x0040 /* GPTR */, bytes);
    if (!out) return nullptr;
    if (!res.empty()) memcpy(out, res.data(), res.size() * sizeof(WCHAR));
    out[res.size()] = 0;
    return out;
}

/* wiaservc (1) & srvsvc (1) */
static pthread_mutex_t g_wia_svc_mu = PTHREAD_MUTEX_INITIALIZER;
static void *g_wia_svc_status = nullptr;
static HANDLE g_wia_stop_event = nullptr;
static DWORD g_wia_svc_state = 1; /* SERVICE_STOPPED */
static bool g_wia_stop_requested = false;

static void wia_svc_send_status(void *h, DWORD state, DWORD exit_code, DWORD wait_hint)
{
    auto set_stat = (BOOL (WINAPI *)(void *, const DWORD *))P4_CACHED_BUILTIN("advapi32", "SetServiceStatus");
    DWORD accepted = (state == 4 /* SERVICE_RUNNING */) ? (1u /* STOP */ | 4u /* SHUTDOWN */) : 0u;
    DWORD st[7] = { 0x20u /* SERVICE_WIN32_SHARE_PROCESS */, state, accepted, exit_code, 0u, 0u, wait_hint };
    if (set_stat && h) set_stat(h, st);
}

static WINAPI DWORD wia_svc_ctrl(DWORD ctrl, DWORD, void *, void *)
{
    if (ctrl == 1 /* STOP */ || ctrl == 5 /* SHUTDOWN */) {
        void *h = nullptr;
        auto set_ev = (BOOL (WINAPI *)(HANDLE))P4_CACHED_BUILTIN("kernel32", "SetEvent");
        {
            tt::SysvScopedLock l(g_wia_svc_mu);
            g_wia_stop_requested = true;
            g_wia_svc_state = 3 /* SERVICE_STOP_PENDING */;
            h = g_wia_svc_status;
            if (set_ev && g_wia_stop_event) set_ev(g_wia_stop_event);
        }
        wia_svc_send_status(h, 3 /* SERVICE_STOP_PENDING */, 0, 0);
        return 0;
    }
    if (ctrl == 4 /* INTERROGATE */) {
        void *h = nullptr;
        DWORD state = 1;
        {
            tt::SysvScopedLock l(g_wia_svc_mu);
            h = g_wia_svc_status;
            state = g_wia_svc_state;
        }
        wia_svc_send_status(h, state, 0, 0);
        return 0;
    }
    return 120; /* ERROR_CALL_NOT_IMPLEMENTED */
}

static HRESULT create_wia_dispatch(const GUID &clsid, const GUID &riid, void **ppv)
{
    if (clsid == CLSID_WiaDevMgr2_) return create_wia_devmgr2(riid, ppv);
    return create_wia_devmgr(riid, ppv);
}

static WINAPI void tt_wiaservc_ServiceMain(DWORD argc, LPWSTR *argv)
{
    std::u16string name_buf;
    const WCHAR *name = (const WCHAR *)u"stisvc";
    if (argc) {
        LPWSTR arg0 = nullptr;
        if (!argv || !tt_peek_copy(&arg0, argv, sizeof(arg0)) || !arg0 ||
            !tt_peek_guest_wstr(arg0, name_buf) || name_buf.empty())
            return;
        name = (const WCHAR *)name_buf.c_str();
    }
    {
        tt::SysvScopedLock l(g_wia_svc_mu);
        g_wia_stop_requested = false;
        g_wia_stop_event = nullptr;
    }
    auto reg_ctrl = (void *(WINAPI *)(const WCHAR *, DWORD (WINAPI *)(DWORD, DWORD, void *, void *), void *))
        P4_CACHED_BUILTIN("advapi32", "RegisterServiceCtrlHandlerExW");
    void *h = reg_ctrl ? reg_ctrl(name, wia_svc_ctrl, nullptr) : nullptr;
    if (!h) return; /* Not started by the SCM */

    auto create_ev = (HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *))P4_CACHED_BUILTIN("kernel32", "CreateEventW");
    auto wait_one = (DWORD (WINAPI *)(HANDLE, DWORD))P4_CACHED_BUILTIN("kernel32", "WaitForSingleObject");
    auto close_h = (BOOL (WINAPI *)(HANDLE))P4_CACHED_BUILTIN("kernel32", "CloseHandle");
    HANDLE ev = create_ev ? create_ev(nullptr, TRUE, FALSE, nullptr) : nullptr;
    if (!ev) {
        DWORD err = tt_get_last_error();
        {
            tt::SysvScopedLock l(g_wia_svc_mu);
            g_wia_svc_state = 1 /* SERVICE_STOPPED */;
            g_wia_svc_status = nullptr;
        }
        wia_svc_send_status(h, 1 /* SERVICE_STOPPED */, err, 0);
        return;
    }

    bool stop_now = false;
    {
        tt::SysvScopedLock l(g_wia_svc_mu);
        g_wia_svc_status = h;
        g_wia_stop_event = ev;
        stop_now = g_wia_stop_requested;
        if (!stop_now) g_wia_svc_state = 2 /* SERVICE_START_PENDING */;
    }

    auto co_init = (HRESULT (WINAPI *)(void *, DWORD))P4_CACHED_BUILTIN("ole32", "CoInitializeEx");
    auto co_uninit = (void (WINAPI *)(void))P4_CACHED_BUILTIN("ole32", "CoUninitialize");
    auto co_reg = (HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, DWORD, DWORD *))P4_CACHED_BUILTIN("ole32", "CoRegisterClassObject");
    auto co_rev = (HRESULT (WINAPI *)(DWORD))P4_CACHED_BUILTIN("ole32", "CoRevokeClassObject");
    bool com_inited = false;
    DWORD cookie1 = 0, cookie2 = 0;

    if (!stop_now) {
        wia_svc_send_status(h, 2 /* SERVICE_START_PENDING */, 0, 3000);
        com_inited = co_init && SUCCEEDED(co_init(nullptr, 0 /* COINIT_MULTITHREADED */));
        if (com_inited && co_reg) {
            auto *cf1 = new (std::nothrow) GenericClassFactory(CLSID_WiaDevMgr_, create_wia_dispatch);
            if (cf1) { co_reg(&CLSID_WiaDevMgr_, cf1, 4 /* CLSCTX_LOCAL_SERVER */, 1 /* REGCLS_MULTIPLEUSE */, &cookie1); cf1->Release(); }
            auto *cf2 = new (std::nothrow) GenericClassFactory(CLSID_WiaDevMgr2_, create_wia_dispatch);
            if (cf2) { co_reg(&CLSID_WiaDevMgr2_, cf2, 4 /* CLSCTX_LOCAL_SERVER */, 1 /* REGCLS_MULTIPLEUSE */, &cookie2); cf2->Release(); }
        }
        {
            tt::SysvScopedLock l(g_wia_svc_mu);
            stop_now = g_wia_stop_requested;
            if (!stop_now) g_wia_svc_state = 4 /* SERVICE_RUNNING */;
        }
        if (!stop_now) {
            wia_svc_send_status(h, 4 /* SERVICE_RUNNING */, 0, 0);
            if (wait_one) wait_one(ev, 0xFFFFFFFFu /* INFINITE */);
        }
    }

    {
        tt::SysvScopedLock l(g_wia_svc_mu);
        g_wia_stop_event = nullptr;
    }
    if (co_rev) {
        if (cookie1) co_rev(cookie1);
        if (cookie2) co_rev(cookie2);
    }
    if (com_inited && co_uninit) co_uninit();
    if (close_h) close_h(ev);
    {
        tt::SysvScopedLock l(g_wia_svc_mu);
        g_wia_svc_state = 1 /* SERVICE_STOPPED */;
        g_wia_svc_status = nullptr;
    }
    wia_svc_send_status(h, 1 /* SERVICE_STOPPED */, 0, 0);
}
static WINAPI void tt_srvsvc_ServiceMain(DWORD argc, LPWSTR *argv)
{
    if (argc && argv && tt_mem_readable(argv, sizeof(LPWSTR))) (void)argv[0];
}

/* twaindsm (1) & twain_32 (1) */
static WINAPI uint16_t tt_DSM_Entry(TW_IDENTITY_ *pOrigin, TW_IDENTITY_ *pDest, uint32_t DG, uint16_t DAT, uint16_t MSG, void *pData)
{
    if (!pOrigin || !tt_mem_readable(pOrigin, sizeof(TW_IDENTITY_))) {
        tt::SysvScopedLock lk2(g_twain_mu);
        g_twain_cc = 9; /* TWCC_BADVALUE */
        lk2.unlock();
        return 1; /* TWRC_FAILURE */
    }
    if (pDest != nullptr && !tt_mem_readable(pDest, sizeof(TW_IDENTITY_))) {
        tt::SysvScopedLock lk2(g_twain_mu);
        g_twain_cc = 9;
        lk2.unlock();
        return 1;
    }
    tt::SysvScopedLock lk2(g_twain_mu);
    uint16_t rc = 1; /* TWRC_FAILURE */
    if (pDest != nullptr) {
        g_twain_cc = 3; /* TWCC_NODS */
        lk2.unlock();
        return rc;
    }
    if (DG == 1 /* DG_CONTROL */) {
        if (DAT == 4 /* DAT_PARENT */) {
            if (pData && !tt_mem_readable(pData, sizeof(HWND))) {
                g_twain_cc = 9; /* TWCC_BADVALUE */
            } else if (MSG == 0x0301 /* MSG_OPENDSM */) {
                g_twain_dsm_open = true;
                g_twain_cc = 0;
                rc = 0; /* TWRC_SUCCESS */
            } else if (MSG == 0x0302 /* MSG_CLOSEDSM */) {
                g_twain_dsm_open = false;
                g_twain_cc = 0;
                rc = 0;
            } else {
                g_twain_cc = 10; /* TWCC_BADPROTOCOL */
            }
        } else if (DAT == 8 /* DAT_STATUS */ && MSG == 1 /* MSG_GET */) {
            TW_STATUS_ st{};
            st.ConditionCode = g_twain_cc;
            st.Reserved = 0;
            if (pData && tt_mem_writable(pData, sizeof(st)) && tt_poke_copy(pData, &st, sizeof(st))) {
                g_twain_cc = 0;
                rc = 0;
            } else {
                g_twain_cc = 9; /* TWCC_BADVALUE */
            }
        } else if (DAT == 3 /* DAT_IDENTITY */) {
            if (pData && !tt_mem_writable(pData, sizeof(TW_IDENTITY_))) {
                g_twain_cc = 9;
            } else if (MSG == 4 /* MSG_GETFIRST */) {
                g_twain_cc = 3; /* TWCC_NODS */
                rc = 1; /* TWRC_FAILURE */
            } else if (MSG == 5 /* MSG_GETNEXT */) {
                g_twain_cc = 0;
                rc = 7; /* TWRC_ENDOFLIST */
            } else if (MSG == 3 /* MSG_GETDEFAULT */ || MSG == 0x0401 /* MSG_OPENDS */) {
                g_twain_cc = 3; /* TWCC_NODS */
                rc = 1;
            } else if (MSG == 0x0402 /* MSG_CLOSEDS */) {
                g_twain_cc = 0;
                rc = 0;
            } else {
                g_twain_cc = 10;
            }
        } else {
            g_twain_cc = 10;
        }
    } else {
        g_twain_cc = 10;
    }
    lk2.unlock();
    return rc;
}

/* pstorec (3 + COM plumbing) */
static WINAPI HRESULT tt_PStoreCreateInstance(void **ppProvider, const GUID *pProviderID, void *pReserved, DWORD dwFlags)
{
    (void)dwFlags;
    if (!ppProvider || !tt::com_clear(ppProvider)) return E_POINTER;
    if (pReserved != nullptr) return E_INVALIDARG;
    if (pProviderID != nullptr) {
        GUID id{};
        if (!tt_peek_copy(&id, pProviderID, sizeof(GUID))) return E_INVALIDARG;
        GUID zero{};
        if (!(id == zero) && !(id == CLSID_PStoreBase_)) return (HRESULT)0x80040111; /* CLASS_E_CLASSNOTAVAILABLE */
    }
    PStoreImpl *ps = new (std::nothrow) PStoreImpl();
    return tt::com_publish_owned(ppProvider, static_cast<IPStore_sat *>(ps), ps);
}

static WINAPI HRESULT tt_GetPStoreProvider(const GUID *pProviderID, void *pReserved, DWORD dwFlags, void **ppProvider)
{
    return tt_PStoreCreateInstance(ppProvider, pProviderID, pReserved, dwFlags);
}

static WINAPI HRESULT tt_PStoreEnumProviders(DWORD dwFlags, void **ppenum)
{
    if (!ppenum || !tt::com_clear(ppenum)) return E_POINTER;
    if (dwFlags != 0) return E_INVALIDARG;
    auto *en = new (std::nothrow) EnumPStoreProvidersImpl();
    return tt::com_publish_owned(ppenum, static_cast<IEnumPStoreProviders_sat *>(en), en);
}

static HRESULT create_pstore_com(const GUID &, const GUID &riid, void **ppv)
{
    PStoreImpl *ps = new (std::nothrow) PStoreImpl();
    if (!ps) return E_OUTOFMEMORY;
    HRESULT hr = ps->QueryInterface(riid, ppv);
    ps->Release();
    return hr;
}

static WINAPI HRESULT tt_pstorec_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!ppv || !tt::com_clear(ppv)) return E_POINTER;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    if (!(*rclsid == CLSID_PStoreBase_)) return (HRESULT)0x80040111; /* CLASS_E_CLASSNOTAVAILABLE */
    return create_generic_cf_ms(*rclsid, *riid, ppv, create_pstore_com);
}

/* connect (1 + DllCanUnloadNow) */
static WINAPI HRESULT tt_IsInternetConnected(void)
{
    struct ifaddrs *ifap = nullptr;
    if (getifaddrs(&ifap) != 0) return S_FALSE;
    bool up = false;
    for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if ((ifa->ifa_flags & IFF_UP) && (ifa->ifa_flags & IFF_RUNNING) && !(ifa->ifa_flags & IFF_LOOPBACK) && ifa->ifa_addr) {
            if (ifa->ifa_addr->sa_family == AF_INET || ifa->ifa_addr->sa_family == AF_INET6) {
                up = true;
                break;
            }
        }
    }
    freeifaddrs(ifap);
    return up ? S_OK : S_FALSE;
}

/* aclui (3: CreateSecurityPage, EditSecurity, extern IID_ISecurityInformation) */
static const GUID tt_IID_ISecurityInformation =
    { 0x965FC360, 0x16FF, 0x11D0, { 0x91, 0xCB, 0x00, 0xAA, 0x00, 0xBB, 0xB7, 0x23 } };

static WINAPI HANDLE tt_CreateSecurityPage(ISecurityInformation_sat *psi)
{
    if (!tt_probe_com_slots(psi, {3}, false)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    SI_OBJECT_INFO_ info{};
    { tt::AppCall app; (void)psi->GetObjectInformation(&info); }
    return (HANDLE)(uintptr_t)0x5EC00001u;
}

static WINAPI BOOL tt_EditSecurity(HWND hwndOwner, ISecurityInformation_sat *psi)
{
    (void)hwndOwner;
    if (!tt_probe_com_slots(psi, {3}, false)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    SI_OBJECT_INFO_ info{};
    HRESULT hr;
    { tt::AppCall app; hr = psi->GetObjectInformation(&info); }
    return SUCCEEDED(hr) ? TRUE : FALSE;
}

HRESULT tt_inetcomm_create_message_parts(void **ppParts)
{
    if (!ppParts || !tt::com_clear(ppParts)) return E_POINTER;
    auto *mp = new (std::nothrow) MimeMessagePartsImpl();
    return tt::com_publish_owned(ppParts, static_cast<IMimeMessageParts_sat *>(mp), mp);
}

/* acledit (1) */
static WINAPI LONG tt_FMExtensionProcW(HWND hwnd, WORD wMsg, LONG lParam)
{
    (void)hwnd; (void)lParam;
    if (wMsg == 100 /* FMEVENT_LOAD */) return TRUE;
    return 0;
}

/* ==================================================================
 * ISOLATED EXPORT TABLES FOR ALL 30 SATELLITE DLLs
 * ================================================================== */

TT_EXPORTS("nddeapi", nddeapi,
    TT_X(NDdeShareAddA), TT_X(NDdeShareDelA), TT_X(NDdeShareEnumA), TT_X(NDdeShareGetInfoA),
    TT_X(NDdeShareSetInfoA), TT_X(NDdeGetErrorStringA), TT_X(NDdeIsValidShareNameA),
    TT_X(NDdeIsValidAppTopicListA), TT_X(NDdeGetShareSecurityA), TT_X(NDdeSetShareSecurityA),
    TT_X(NDdeGetTrustedShareA), TT_X(NDdeSetTrustedShareA), TT_X(NDdeTrustedShareEnumA),
    TT_X(NDdeShareAddW), TT_X(NDdeShareDelW), TT_X(NDdeShareEnumW), TT_X(NDdeShareGetInfoW),
    TT_X(NDdeShareSetInfoW), TT_X(NDdeGetErrorStringW), TT_X(NDdeIsValidShareNameW),
    TT_X(NDdeIsValidAppTopicListW), TT_X(NDdeGetShareSecurityW), TT_X(NDdeSetShareSecurityW),
    TT_X(NDdeGetTrustedShareW), TT_X(NDdeSetTrustedShareW), TT_X(NDdeTrustedShareEnumW))

TT_EXPORTS("ctl3d32", ctl3d32,
    TT_X(Ctl3dGetVer), TT_X(Ctl3dSubclassDlg), TT_X(Ctl3dSubclassCtl), TT_X(Ctl3dCtlColor),
    TT_X(Ctl3dEnabled), TT_X(Ctl3dColorChange), TT_X(BtnWndProc3d), TT_X(EditWndProc3d),
    TT_X(ListWndProc3d), TT_X(ComboWndProc3d), TT_X(StaticWndProc3d), TT_X(Ctl3dRegister),
    TT_X(Ctl3dUnregister), TT_X(Ctl3dAutoSubclass), TT_X(Ctl3dDlgProc), TT_X(Ctl3dCtlColorEx),
    TT_X(Ctl3dDlgFramePaint), TT_X(Ctl3dSubclassDlgEx), TT_X(Ctl3dWinIniChange),
    TT_X(Ctl3dIsAutoSubclass), TT_X(Ctl3dUnAutoSubclass), TT_X(Ctl3dSubclassCtlEx),
    TT_X(Ctl3dUnsubclassCtl), TT_X(Ctl3dAutoSubclassEx), TT_X(Ctl3dSetStyle))

TT_EXPORTS("wminet_utils", wminet_utils,
    { "BeginEnumeration", (void *)tt_wminet_BeginEnumeration },
    { "BeginMethodEnumeration", (void *)tt_wminet_BeginMethodEnumeration },
    { "CloneEnumWbemClassObject", (void *)tt_wminet_CloneEnumWbemClassObject },
    { "ConnectServerWmi", (void *)tt_wminet_ConnectServerWmi },
    { "CreateInstanceEnumWmi", (void *)tt_wminet_CreateInstanceEnumWmi },
    { "Delete", (void *)tt_wminet_Delete },
    { "EndMethodEnumeration", (void *)tt_wminet_EndMethodEnumeration },
    { "ExecQueryWmi", (void *)tt_wminet_ExecQueryWmi },
    { "Get", (void *)tt_wminet_Get },
    { "GetCurrentApartmentType", (void *)tt_wminet_GetCurrentApartmentType },
    { "GetErrorInfo", (void *)tt_wminet_GetErrorInfo },
    { "GetMethod", (void *)tt_wminet_GetMethod },
    { "GetMethodQualifierSet", (void *)tt_wminet_GetMethodQualifierSet },
    { "GetNames", (void *)tt_wminet_GetNames },
    { "GetObjectText", (void *)tt_wminet_GetObjectText },
    { "GetPropertyQualifierSet", (void *)tt_wminet_GetPropertyQualifierSet },
    { "Initialize", (void *)tt_wminet_Initialize },
    { "Next", (void *)tt_wminet_Next },
    { "NextMethod", (void *)tt_wminet_NextMethod },
    { "Put", (void *)tt_wminet_Put },
    { "QualifierSet_Get", (void *)tt_wminet_QualifierSet_Get })

TT_EXPORTS("inetcomm", inetcomm,
    TT_X(CreateIMAPTransport), TT_X(CreatePOP3Transport), TT_X(CreateSMTPTransport),
    { "DllCanUnloadNow", (void *)tt_inetcomm_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_inetcomm_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_inetcomm_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_inetcomm_DllUnregisterServer },
    TT_X(MimeGetAddressFormatW), TT_X(MimeOleCreateMessage), TT_X(MimeOleCreateSecurity),
    TT_X(MimeOleCreateVirtualStream), TT_X(MimeOleFindCharset), TT_X(MimeOleGetAllocator),
    TT_X(MimeOleGetCharsetInfo), TT_X(MimeOleGetDefaultCharset), TT_X(MimeOleGetInternat),
    TT_X(MimeOleGetPropertySchema), TT_X(MimeOleObjectFromMoniker), TT_X(MimeOleSetCompatMode))

TT_EXPORTS("capi2032", capi2032,
    TT_X(CAPI_REGISTER), TT_X(CAPI_RELEASE), TT_X(CAPI_PUT_MESSAGE), TT_X(CAPI_GET_MESSAGE),
    TT_X(CAPI_WAIT_FOR_SIGNAL), TT_X(CAPI_GET_MANUFACTURER), TT_X(CAPI_GET_VERSION),
    TT_X(CAPI_GET_SERIAL_NUMBER), TT_X(CAPI_GET_PROFILE), TT_X(CAPI_INSTALLED), TT_X(CAPI_MANUFACTURER))

TT_EXPORTS("serialui", serialui,
    TT_X(EnumPropPages), TT_X(drvCommConfigDialogW), TT_X(drvCommConfigDialogA),
    TT_X(drvSetDefaultCommConfigW), TT_X(drvSetDefaultCommConfigA),
    TT_X(drvGetDefaultCommConfigW), TT_X(drvGetDefaultCommConfigA))

TT_EXPORTS("wnaspi32", wnaspi32,
    TT_X(GetASPI32SupportInfo), TT_X(SendASPI32Command), TT_X(GetASPI32DLLVersion),
    TT_X(TranslateASPI32Address), TT_X(GetASPI32Buffer), TT_X(FreeASPI32Buffer),
    TT_X(RegisterWOWPost))

TT_EXPORTS("inetcpl.cpl", inetcpl_cpl,
    { "CPlApplet", (void *)tt_inetcpl_CPlApplet },
    { "DllInstall", (void *)tt_inetcpl_DllInstall },
    TT_X(LaunchConnectionDialog), TT_X(LaunchInternetControlPanel),
    TT_X(LaunchPrivacyDialog), TT_X(LaunchSiteCertDialog))

TT_EXPORTS("cards", cards,
    TT_X(cdtAnimate), TT_X(cdtDraw), TT_X(cdtDrawExt), TT_X(cdtInit), TT_X(cdtTerm))

TT_EXPORTS("cryptext", cryptext,
    TT_X(CryptExtAddPFX), TT_X(CryptExtAddPFXW), TT_X(CryptExtOpenCER), TT_X(CryptExtOpenCERW),
    { "DllCanUnloadNow", (void *)tt_inetcomm_DllCanUnloadNow },
    { "DllRegisterServer", (void *)tt_inetcomm_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_inetcomm_DllUnregisterServer })

TT_EXPORTS("sti", sti,
    { "DllCanUnloadNow", (void *)tt_inetcomm_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_sti_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_inetcomm_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_inetcomm_DllUnregisterServer },
    { "StiCreateInstance", (void *)tt_StiCreateInstanceW },
    TT_X(StiCreateInstanceA), TT_X(StiCreateInstanceW))

TT_EXPORTS("ntprint", ntprint,
    TT_X(PSetupCreateMonitorInfo), TT_X(PSetupDestroyMonitorInfo), TT_X(PSetupEnumMonitor))

TT_EXPORTS("cryptdll", cryptdll,
    { "MD5Final", (void *)tt_cryptdll_MD5Final },
    { "MD5Init", (void *)tt_cryptdll_MD5Init },
    { "MD5Update", (void *)tt_cryptdll_MD5Update },
    TT_X(CDLocateCSystem), TT_X(CDLocateCheckSum), TT_X(CDLocateRng),
    TT_X(CDRegisterCSystem), TT_X(CDRegisterCheckSum), TT_X(CDRegisterRng),
    TT_X(CDBuildVect), TT_X(CDBuildIntegrityVect),
    TT_X(CDFindCommonCSystem), TT_X(CDFindCommonCSystemWithKey),
    TT_X(CDGenerateRandomBits))

TT_EXPORTS("winnls32", winnls32,
    TT_X(WINNLS32EnableIME), TT_X(WINNLS32GetEnableStatus),
    TT_X(WINNLS32GetIMEHotKey), TT_X(IMP32GetIME), TT_X(IMP32QueryIME),
    TT_X(IMP32SetIME), TT_X(IME32SendIMEMessageEx))

TT_EXPORTS("rtutils", rtutils,
    TT_X(TraceRegisterExA), TT_X(TraceRegisterExW),
    TT_X(TraceDeregisterA), TT_X(TraceDeregisterW),
    TT_X(TraceDeregisterExA), TT_X(TraceDeregisterExW),
    TT_X(TracePutsExA), TT_X(TracePutsExW),
    TT_X(RouterGetErrorStringA), TT_X(RouterGetErrorStringW))

TT_EXPORTS("mscat32", mscat32,
    { "CryptCATAdminAcquireContext", (void *)tt_mscat_CryptCATAdminAcquireContext },
    { "CryptCATAdminAddCatalog", (void *)tt_mscat_CryptCATAdminAddCatalog },
    { "CryptCATAdminCalcHashFromFileHandle", (void *)tt_mscat_CryptCATAdminCalcHashFromFileHandle },
    { "CryptCATAdminEnumCatalogFromHash", (void *)tt_mscat_CryptCATAdminEnumCatalogFromHash },
    { "CryptCATAdminReleaseCatalogContext", (void *)tt_mscat_CryptCATAdminReleaseCatalogContext },
    { "CryptCATAdminReleaseContext", (void *)tt_mscat_CryptCATAdminReleaseContext },
    { "CryptCATCDFClose", (void *)tt_mscat_CryptCATCDFClose },
    { "CryptCATCDFEnumAttributesWithCDFTag", (void *)tt_mscat_CryptCATCDFEnumAttributesWithCDFTag },
    { "CryptCATCDFEnumCatAttributes", (void *)tt_mscat_CryptCATCDFEnumCatAttributes },
    { "CryptCATCDFEnumMembersByCDFTag", (void *)tt_mscat_CryptCATCDFEnumMembersByCDFTag },
    { "CryptCATCDFEnumMembersByCDFTagEx", (void *)tt_mscat_CryptCATCDFEnumMembersByCDFTagEx },
    { "CryptCATCDFOpen", (void *)tt_mscat_CryptCATCDFOpen },
    { "CryptCATCatalogInfoFromContext", (void *)tt_mscat_CryptCATCatalogInfoFromContext },
    { "CryptCATClose", (void *)tt_mscat_CryptCATClose },
    { "CryptCATEnumerateAttr", (void *)tt_mscat_CryptCATEnumerateAttr },
    { "CryptCATEnumerateCatAttr", (void *)tt_mscat_CryptCATEnumerateCatAttr },
    { "CryptCATEnumerateMember", (void *)tt_mscat_CryptCATEnumerateMember },
    { "CryptCATGetAttrInfo", (void *)tt_mscat_CryptCATGetAttrInfo },
    { "CryptCATGetCatAttrInfo", (void *)tt_mscat_CryptCATGetCatAttrInfo },
    { "CryptCATGetMemberInfo", (void *)tt_mscat_CryptCATGetMemberInfo },
    { "CryptCATHandleFromStore", (void *)tt_mscat_CryptCATHandleFromStore },
    { "CryptCATOpen", (void *)tt_mscat_CryptCATOpen },
    { "CryptCATPersistStore", (void *)tt_mscat_CryptCATPersistStore },
    { "CryptCATPutAttrInfo", (void *)tt_mscat_CryptCATPutAttrInfo },
    { "CryptCATPutCatAttrInfo", (void *)tt_mscat_CryptCATPutCatAttrInfo },
    { "CryptCATPutMemberInfo", (void *)tt_mscat_CryptCATPutMemberInfo },
    { "CryptCATStoreFromHandle", (void *)tt_mscat_CryptCATStoreFromHandle },
    { "DllRegisterServer", (void *)tt_inetcomm_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_inetcomm_DllUnregisterServer },
    { "IsCatalogFile", (void *)tt_mscat_IsCatalogFile },
    { "CatalogCompactHashDatabase", (void *)tt_mscat_CatalogCompactHashDatabase },
    { "CryptCATCDFEnumAttributes", (void *)tt_mscat_CryptCATCDFEnumAttributes },
    { "CryptCATCDFEnumMembers", (void *)tt_mscat_CryptCATCDFEnumMembers },
    { "CryptCATVerifyMember", (void *)tt_mscat_CryptCATVerifyMember },
    { "MsCatConstructHashTag", (void *)tt_mscat_MsCatConstructHashTag },
    { "MsCatFreeHashTag", (void *)tt_mscat_MsCatFreeHashTag })

TT_EXPORTS("pidgen", pidgen,
    TT_X(PIDGenSimpA), TT_X(PIDGenSimpW))

TT_EXPORTS("atmlib", atmlib,
    TT_X(ATMFinish), TT_X(ATMProperlyLoaded))

TT_EXPORTS("winbrand", winbrand,
    TT_X(BrandingFormatString))

TT_EXPORTS("wiaservc", wiaservc,
    { "ServiceMain", (void *)tt_wiaservc_ServiceMain },
    { "DllRegisterServer", (void *)tt_inetcomm_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_inetcomm_DllUnregisterServer })

TT_EXPORTS("twaindsm", twaindsm,
    TT_X(DSM_Entry))

TT_EXPORTS("twain_32", twain_32,
    TT_X(DSM_Entry))

TT_EXPORTS("srvsvc", srvsvc,
    { "ServiceMain", (void *)tt_srvsvc_ServiceMain })

TT_EXPORTS("pstorec", pstorec,
    { "DllCanUnloadNow", (void *)tt_inetcomm_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_pstorec_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_inetcomm_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_inetcomm_DllUnregisterServer },
    TT_X(GetPStoreProvider),
    TT_X(PStoreCreateInstance),
    TT_X(PStoreEnumProviders))

TT_EXPORTS("joy.cpl", joy_cpl,
    { "CPlApplet", (void *)tt_joy_CPlApplet },
    TT_X(ShowJoyCPL))

TT_EXPORTS("desk.cpl", desk_cpl,
    { "CPlApplet", (void *)tt_desk_CPlApplet })

TT_EXPORTS("connect", connect,
    { "DllCanUnloadNow", (void *)tt_inetcomm_DllCanUnloadNow },
    TT_X(IsInternetConnected))

TT_EXPORTS("appwiz.cpl", appwiz_cpl,
    { "CPlApplet", (void *)tt_appwiz_CPlApplet })

TT_EXPORTS("aclui", aclui,
    TT_X(CreateSecurityPage), TT_X(EditSecurity)
#ifdef __x86_64__
    , { "IID_ISecurityInformation", (void *)&tt_IID_ISecurityInformation }
#endif
)

#ifndef __x86_64__
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
static tt_export aclui_data_exp[1];
static tt_export_table aclui_data_tab = { "aclui", aclui_data_exp, 1, NULL };
__attribute__((constructor)) static void aclui_data_init(void)
{
    auto *g = static_cast<GUID *>(tt_low_data_alloc(sizeof(GUID), alignof(GUID)));
    if (!g) return;
    *g = tt_IID_ISecurityInformation;
    aclui_data_exp[0] = { "IID_ISecurityInformation", (void *)g };
    tt_register_exports(&aclui_data_tab);
}
#endif

TT_EXPORTS("acledit", acledit,
    TT_X(FMExtensionProcW))

/* ================================================================== locationapi, portabledeviceapi, devobj */
namespace tt_w21_sat {

using tt::IUnknown;

TT_GUID(CLSID_Location_,             0xE5B8E079, 0xEE6D, 0x4E33, 0xA4, 0x38, 0xC8, 0x7F, 0x2E, 0x95, 0x92, 0x54);
TT_GUID(IID_ILocation_,              0xAB2ECE69, 0x56D9, 0x4F28, 0xB5, 0x25, 0xDE, 0x1B, 0x0E, 0xE4, 0x42, 0x37);
TT_GUID(CLSID_PortableDeviceMgr_,    0x0AF10CEC, 0x2ECD, 0x4B92, 0x95, 0x81, 0x34, 0xF6, 0xAE, 0x06, 0x37, 0xF3);
TT_GUID(IID_IPortableDeviceMgr_,     0xA1567595, 0x4C2F, 0x4574, 0xA6, 0xFA, 0xEC, 0xEF, 0x91, 0x7B, 0x9A, 0x40);

struct ILocation_sat : IUnknown {
    virtual HRESULT WINAPI RegisterForReport(void *pEvents, const GUID &reportType, DWORD dwRequestedReportInterval) = 0;
    virtual HRESULT WINAPI UnregisterForReport(const GUID &reportType) = 0;
    virtual HRESULT WINAPI GetReport(const GUID &reportType, void **ppLocationReport) = 0;
    virtual HRESULT WINAPI GetReportStatus(const GUID &reportType, DWORD *pStatus) = 0;
    virtual HRESULT WINAPI GetReportInterval(const GUID &reportType, DWORD *pMilliseconds) = 0;
    virtual HRESULT WINAPI SetReportInterval(const GUID &reportType, DWORD millisecondsRequested) = 0;
    virtual HRESULT WINAPI GetDesiredAccuracy(const GUID &reportType, DWORD *pDesiredAccuracy) = 0;
    virtual HRESULT WINAPI SetDesiredAccuracy(const GUID &reportType, DWORD desiredAccuracy) = 0;
    virtual HRESULT WINAPI RequestPermissions(HWND hParent, GUID *pReportTypes, ULONG count, BOOL fModal) = 0;
};

struct LocationImpl final : tt::Com<LocationImpl, ILocation_sat> {
    DWORD interval_ = 0;
    DWORD accuracy_ = 0;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        return qi(*p, out, { &IID_ILocation_ });
    }
    HRESULT WINAPI RegisterForReport(void *ev, const GUID &, DWORD) override { return ev ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI UnregisterForReport(const GUID &) override { return S_OK; }
    HRESULT WINAPI GetReport(const GUID &, void **pp) override
    {
        if (!tt::com_clear(pp)) return E_POINTER;
        return (HRESULT)0x80070490; /* HRESULT_FROM_WIN32(ERROR_NOT_FOUND) */
    }
    HRESULT WINAPI GetReportStatus(const GUID &, DWORD *st) override
    {
        if (!st || !p4_poke_u32(st, 0u)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetReportInterval(const GUID &, DWORD *ms) override
    {
        if (!ms || !p4_poke_u32(ms, interval_)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetReportInterval(const GUID &, DWORD ms) override { interval_ = ms; return S_OK; }
    HRESULT WINAPI GetDesiredAccuracy(const GUID &, DWORD *acc) override
    {
        if (!acc || !p4_poke_u32(acc, accuracy_)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetDesiredAccuracy(const GUID &, DWORD acc) override { accuracy_ = acc; return S_OK; }
    HRESULT WINAPI RequestPermissions(HWND, GUID *, ULONG, BOOL) override { return S_OK; }
};

struct IPortableDeviceManager_sat : IUnknown {
    virtual HRESULT WINAPI GetDevices(LPWSTR *pPnPDeviceIDs, DWORD *pcPnPDeviceIDs) = 0;
    virtual HRESULT WINAPI RefreshDeviceList() = 0;
    virtual HRESULT WINAPI GetDeviceFriendlyName(LPCWSTR pszPnPDeviceID, WCHAR *pDeviceFriendlyName, DWORD *pcchDeviceFriendlyName) = 0;
    virtual HRESULT WINAPI GetDeviceDescription(LPCWSTR pszPnPDeviceID, WCHAR *pDeviceDescription, DWORD *pcchDeviceDescription) = 0;
    virtual HRESULT WINAPI GetDeviceManufacturer(LPCWSTR pszPnPDeviceID, WCHAR *pDeviceManufacturer, DWORD *pcchDeviceManufacturer) = 0;
    virtual HRESULT WINAPI GetDeviceProperty(LPCWSTR pszPnPDeviceID, LPCWSTR pszDevicePropertyName, BYTE *pData, DWORD *pcbData, DWORD *pdwType) = 0;
    virtual HRESULT WINAPI GetPrivateDevices(LPWSTR *pPnPDeviceIDs, DWORD *pcPnPDeviceIDs) = 0;
};

struct PortableDeviceMgrImpl final : tt::Com<PortableDeviceMgrImpl, IPortableDeviceManager_sat> {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        return qi(*p, out, { &IID_IPortableDeviceMgr_ });
    }
    HRESULT WINAPI GetDevices(LPWSTR *, DWORD *pc) override
    {
        if (!pc || !p4_poke_u32(pc, 0u)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI RefreshDeviceList() override { return S_OK; }
    HRESULT WINAPI GetDeviceFriendlyName(LPCWSTR, WCHAR *, DWORD *) override { return (HRESULT)0x80070490; }
    HRESULT WINAPI GetDeviceDescription(LPCWSTR, WCHAR *, DWORD *) override { return (HRESULT)0x80070490; }
    HRESULT WINAPI GetDeviceManufacturer(LPCWSTR, WCHAR *, DWORD *) override { return (HRESULT)0x80070490; }
    HRESULT WINAPI GetDeviceProperty(LPCWSTR, LPCWSTR, BYTE *, DWORD *, DWORD *) override { return (HRESULT)0x80070490; }
    HRESULT WINAPI GetPrivateDevices(LPWSTR *, DWORD *pc) override
    {
        if (!pc || !p4_poke_u32(pc, 0u)) return E_POINTER;
        return S_OK;
    }
};

static HRESULT create_location_obj(const GUID &iid, void **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    auto *o = new (std::nothrow) LocationImpl();
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

static HRESULT create_pda_mgr_obj(const GUID &iid, void **out)
{
    if (!out || !tt::com_clear(out)) return E_POINTER;
    auto *o = new (std::nothrow) PortableDeviceMgrImpl();
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}

static pthread_mutex_t g_devobj_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<uintptr_t> g_devobj_handles;
static uintptr_t g_devobj_next = 0x444F0001u;

} // namespace tt_w21_sat

TT_COM_CLASS(Location,              tt_w21_sat::CLSID_Location_,          tt_w21_sat::create_location_obj)
TT_COM_CLASS(PortableDeviceManager, tt_w21_sat::CLSID_PortableDeviceMgr_, tt_w21_sat::create_pda_mgr_obj)

extern WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);

static WINAPI HRESULT tt_locationapi_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!ppv || !tt::com_clear(ppv)) return E_POINTER;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    if (*rclsid == tt_w21_sat::CLSID_Location_) return tt_com_builtin_class_object(*rclsid, *riid, ppv);
    return (HRESULT)0x80040111;
}

static WINAPI HRESULT tt_pda_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!ppv || !tt::com_clear(ppv)) return E_POINTER;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    if (*rclsid == tt_w21_sat::CLSID_PortableDeviceMgr_) return tt_com_builtin_class_object(*rclsid, *riid, ppv);
    return (HRESULT)0x80040111;
}

static WINAPI HANDLE tt_DevObjCreateDeviceInfoList(const GUID *ClassGuid, HWND hwndParent, LPCWSTR MachineName, LPCWSTR Reserved, void *Reserved2)
{
    (void)hwndParent; (void)Reserved; (void)Reserved2;
    if (ClassGuid && !tt_mem_readable(ClassGuid, sizeof(GUID))) {
        tt_set_last_error(87 /* ERROR_INVALID_PARAMETER */);
        return INVALID_HANDLE_VALUE;
    }
    if (MachineName) {
        size_t len = 0;
        if (!tt_safe_cwcsnlen(MachineName, SIZE_MAX / sizeof(WCHAR), &len)) {
            tt_set_last_error(87);
            return INVALID_HANDLE_VALUE;
        }
    }
    tt::SysvScopedLock l(tt_w21_sat::g_devobj_lock);
    if (!tt::try_vec_grow(tt_w21_sat::g_devobj_handles, tt_w21_sat::g_devobj_handles.size() + 1u)) {
        tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */);
        return INVALID_HANDLE_VALUE;
    }
    uintptr_t h = tt_w21_sat::g_devobj_next;
    tt_w21_sat::g_devobj_next += 4;
    tt_w21_sat::g_devobj_handles.push_back(h);
    return (HANDLE)h;
}

static WINAPI BOOL tt_DevObjDestroyDeviceInfoList(HANDLE DeviceInfoList)
{
    if (!DeviceInfoList || DeviceInfoList == INVALID_HANDLE_VALUE) {
        tt_set_last_error(6 /* ERROR_INVALID_HANDLE */);
        return FALSE;
    }
    tt::SysvScopedLock l(tt_w21_sat::g_devobj_lock);
    for (auto it = tt_w21_sat::g_devobj_handles.begin(); it != tt_w21_sat::g_devobj_handles.end(); ++it) {
        if (*it == (uintptr_t)DeviceInfoList) {
            tt_w21_sat::g_devobj_handles.erase(it);
            return TRUE;
        }
    }
    tt_set_last_error(6 /* ERROR_INVALID_HANDLE */);
    return FALSE;
}

TT_EXPORTS("locationapi", locationapi,
    { "DllCanUnloadNow", (void *)tt_inetcomm_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_locationapi_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_inetcomm_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_inetcomm_DllUnregisterServer })

TT_EXPORTS("portabledeviceapi", portabledeviceapi,
    { "DllCanUnloadNow", (void *)tt_inetcomm_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_pda_DllGetClassObject },
    { "DllRegisterServer", (void *)tt_inetcomm_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_inetcomm_DllUnregisterServer })

TT_EXPORTS("devobj", devobj,
    TT_X(DevObjCreateDeviceInfoList),
    TT_X(DevObjDestroyDeviceInfoList))
