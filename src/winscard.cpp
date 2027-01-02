/*
 * winscard.dll: Windows PC/SC Smart Card API (Resource Manager, Reader/Card DB,
 * Status Change notifications, Card Cache, and exported PCI globals).
 *
 * Implements a thread-safe in-memory PC/SC resource manager database, tracked
 * SCARD_AUTOALLOCATE allocations, monotonic-clock SCardGetStatusChange waits
 * woken by SCardCancel or reader DB changes, and the three exported
 * SCARD_IO_REQUEST data globals (g_rgSCardT0Pci, g_rgSCardT1Pci, g_rgSCardRawPci).
 */
#include "titania.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/io_threads.h"
#include "util/plain_lock.h"
#include "util/str_conv.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/unwind_lock.h"
#include "util/retire_drain.h"
#include "com.h"
#include <memory>

#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <time.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <limits>
#include <map>
#include <new>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

/* ================================================================== Constants & types */

typedef ULONG_PTR SCARDCONTEXT_;
typedef ULONG_PTR SCARDHANDLE_;
typedef const BYTE *LPCBYTE_;
typedef DWORD *LPDWORD;

constexpr LONG  SCARD_S_SUCCESS_             = 0x00000000L;
constexpr LONG  SCARD_F_INTERNAL_ERROR_      = (LONG)0x80100001UL;
constexpr LONG  SCARD_E_CANCELLED_           = (LONG)0x80100002UL;
constexpr LONG  SCARD_E_INVALID_HANDLE_      = (LONG)0x80100003UL;
constexpr LONG  SCARD_E_INVALID_PARAMETER_   = (LONG)0x80100004UL;
constexpr LONG  SCARD_E_NO_MEMORY_           = (LONG)0x80100006UL;
constexpr LONG  SCARD_E_INSUFFICIENT_BUFFER_ = (LONG)0x80100008UL;
constexpr LONG  SCARD_E_UNKNOWN_READER_      = (LONG)0x80100009UL;
constexpr LONG  SCARD_E_TIMEOUT_             = (LONG)0x8010000AUL;
constexpr LONG  SCARD_E_SHARING_VIOLATION_   = (LONG)0x8010000BUL;
constexpr LONG  SCARD_E_NO_SMARTCARD_        = (LONG)0x8010000CUL;
constexpr LONG  SCARD_E_UNKNOWN_CARD_        = (LONG)0x8010000DUL;
constexpr LONG  SCARD_E_PROTO_MISMATCH_      = (LONG)0x8010000FUL;
constexpr LONG  SCARD_E_INVALID_VALUE_       = (LONG)0x80100011UL;
constexpr LONG  SCARD_E_NOT_TRANSACTED_      = (LONG)0x80100016UL;
constexpr LONG  SCARD_E_DUPLICATE_READER_    = (LONG)0x8010001BUL;
constexpr LONG  SCARD_E_UNSUPPORTED_FEATURE_ = (LONG)0x80100022UL;
constexpr LONG  SCARD_E_NO_READERS_AVAILABLE_= (LONG)0x8010002EUL;
constexpr LONG  SCARD_W_CACHE_ITEM_NOT_FOUND_= (LONG)0x80100070UL;
constexpr LONG  SCARD_W_CACHE_ITEM_STALE_    = (LONG)0x80100071UL;

constexpr DWORD SCARD_AUTOALLOCATE_   = 0xFFFFFFFFu;
constexpr DWORD SCARD_SCOPE_USER_     = 0;
constexpr DWORD SCARD_SCOPE_TERMINAL_ = 1;
constexpr DWORD SCARD_SCOPE_SYSTEM_   = 2;

constexpr DWORD SCARD_PROTOCOL_UNDEFINED_ = 0x00000000u;
constexpr DWORD SCARD_PROTOCOL_T0_        = 0x00000001u;
constexpr DWORD SCARD_PROTOCOL_T1_        = 0x00000002u;
constexpr DWORD SCARD_PROTOCOL_RAW_       = 0x00010000u;

constexpr DWORD SCARD_SHARE_EXCLUSIVE_ = 1;
constexpr DWORD SCARD_SHARE_SHARED_    = 2;
constexpr DWORD SCARD_SHARE_DIRECT_    = 3;

constexpr DWORD SCARD_LEAVE_CARD_   = 0;
constexpr DWORD SCARD_RESET_CARD_   = 1;
constexpr DWORD SCARD_UNPOWER_CARD_ = 2;
constexpr DWORD SCARD_EJECT_CARD_   = 3;

constexpr DWORD SCARD_STATE_UNAWARE_ = 0x00000000u;
constexpr DWORD SCARD_STATE_IGNORE_  = 0x00000001u;
constexpr DWORD SCARD_STATE_CHANGED_ = 0x00000002u;
constexpr DWORD SCARD_STATE_UNKNOWN_ = 0x00000004u;
constexpr DWORD SCARD_STATE_EMPTY_   = 0x00000010u;

constexpr DWORD SCARD_ABSENT_        = 1;
constexpr DWORD SCARD_READER_TYPE_USB_ = 0x20;
constexpr DWORD MAX_ATR_LEN_         = 36;

struct SCARD_IO_REQUEST_ {
    DWORD dwProtocol;
    DWORD cbPciLength;
};
static_assert(sizeof(SCARD_IO_REQUEST_) == 8);

struct SCARD_READERSTATEA_ {
    LPCSTR szReader;
    void  *pvUserData;
    DWORD  dwCurrentState;
    DWORD  dwEventState;
    DWORD  cbAtr;
    BYTE   rgbAtr[36];
};

struct SCARD_READERSTATEW_ {
    LPCWSTR szReader;
    void   *pvUserData;
    DWORD   dwCurrentState;
    DWORD   dwEventState;
    DWORD   cbAtr;
    BYTE    rgbAtr[36];
};

struct SCARD_ATRMASK_ {
    DWORD cbAtr;
    BYTE  rgbAtr[36];
    BYTE  rgbMask[36];
};

/* ================================================================== String helpers */

static bool read_ansi_str(LPCSTR s, std::string &out, size_t max_len = 4096)
{
    std::string a;
    if (!tt_read_guest_astr(s, a, max_len)) return false;
    out = a.empty() ? std::string() : tt_u16_to_utf8(tt_acp_to_u16(a));
    return true;
}

static bool read_wide_to_utf8(LPCWSTR s, std::string &out, size_t max_len = 4096)
{
    std::u16string w;
    if (!tt_read_guest_wstr(s, w, max_len)) return false;
    out = tt_u16_to_utf8(w);
    return true;
}

static bool read_multi_ansi(LPCSTR ms, std::vector<std::string> &out)
{
    out.clear();
    if (!ms) return true;
    const char *p = ms;
    for (;;) {
        std::string a;
        if (!tt_peek_guest_astr(p, a)) { out.clear(); return false; }
        if (a.empty()) return true;
        std::u16string w;
        std::string u;
        if (!tt_acp_to_u16(a, w) || !tt_u16_to_utf8(w, u) || !tt::try_vec_grow(out, out.size() + 1)) {
            out.clear();
            return false;
        }
        out.push_back(std::move(u));
        if ((uintptr_t)p > UINTPTR_MAX - (a.size() + 1u)) { out.clear(); return false; }
        p += a.size() + 1u;
    }
}

static bool read_multi_wide(LPCWSTR ms, std::vector<std::string> &out)
{
    out.clear();
    if (!ms) return true;
    const WCHAR *p = ms;
    for (;;) {
        std::u16string w;
        if (!tt_peek_guest_wstr(p, w)) { out.clear(); return false; }
        if (w.empty()) return true;
        std::string s;
        if (!tt_u16_to_utf8(w, s) || !tt::try_vec_grow(out, out.size() + 1)) {
            out.clear();
            return false;
        }
        out.push_back(std::move(s));
        size_t step_bytes = 0;
        if (!tt::checked_mul(w.size() + 1u, sizeof(WCHAR), &step_bytes) ||
            (uintptr_t)p > UINTPTR_MAX - step_bytes) { out.clear(); return false; }
        p += w.size() + 1u;
    }
}

static bool is_pnp_notification(const std::string &name)
{
    return name == "\\\\?PnP?\\Notification";
}

/* ================================================================== Optional libpcsclite.so.1 Bridge */

/* Linux pcsclite uses native `unsigned long` / `long` (64-bit on x86-64, 32-bit on i386). */
struct PcscBridge {
    using ul_t = unsigned long;
    using l_t  = long;
    using establish_t  = l_t (*)(ul_t, const void *, const void *, ul_t *);
    using release_t    = l_t (*)(ul_t);
    using connect_t    = l_t (*)(ul_t, const char *, ul_t, ul_t, ul_t *, ul_t *);
    using disconnect_t = l_t (*)(ul_t, ul_t);
    using control_t    = l_t (*)(ul_t, ul_t, const void *, ul_t, void *, ul_t, ul_t *);
    using get_attrib_t = l_t (*)(ul_t, ul_t, BYTE *, ul_t *);

    void *so = nullptr;
    establish_t  establish  = nullptr;
    release_t    release    = nullptr;
    connect_t    connect    = nullptr;
    disconnect_t disconnect = nullptr;
    control_t    control    = nullptr;
    get_attrib_t get_attrib = nullptr;

    bool ready() const { return establish && release && connect && disconnect && control && get_attrib; }
};

static const PcscBridge *g_pcsc_bridge = nullptr;

static WINAPI __attribute__((noinline, cold)) const PcscBridge *pcsc_bridge_init()
{
    static const PcscBridge b = []() {
        PcscBridge api{};
        api.so = dlopen("libpcsclite.so.1", RTLD_LAZY | RTLD_LOCAL);
        if (!api.so) return api;
        api.establish  = (PcscBridge::establish_t)dlsym(api.so, "SCardEstablishContext");
        api.release    = (PcscBridge::release_t)dlsym(api.so, "SCardReleaseContext");
        api.connect    = (PcscBridge::connect_t)dlsym(api.so, "SCardConnect");
        api.disconnect = (PcscBridge::disconnect_t)dlsym(api.so, "SCardDisconnect");
        api.control    = (PcscBridge::control_t)dlsym(api.so, "SCardControl");
        api.get_attrib = (PcscBridge::get_attrib_t)dlsym(api.so, "SCardGetAttrib");
        return api;
    }();
    __atomic_store_n(&g_pcsc_bridge, &b, __ATOMIC_RELEASE);
    return &b;
}

static inline const PcscBridge &pcsc_bridge()
{
    const PcscBridge *p = __atomic_load_n(&g_pcsc_bridge, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *pcsc_bridge_init();
}

static unsigned long win_ctl_to_pcsc(DWORD code)
{
    /* Windows SCARD_CTL_CODE(n) = 0x00310000 | (n << 2); pcsclite SCARD_CTL_CODE(n) = 0x42000000 + n */
    if ((code & 0xFFFF0003u) == 0x00310000u)
        return 0x42000000ul + ((code >> 2) & 0x0FFFu);
    return (unsigned long)code;
}

/* ================================================================== Resource Manager State */

struct ReaderEntry {
    std::string name;
    std::string device_name;
    std::set<std::string> groups;
};

struct CardTypeEntry {
    std::string name;
    GUID primary_provider {};
    bool has_primary_provider = false;
    std::vector<GUID> interfaces;
    std::vector<BYTE> atr;
    std::vector<BYTE> atr_mask;
    std::unordered_map<DWORD, std::string> provider_names;
};

struct CacheKey {
    GUID card_id;
    std::string name;
    bool operator<(const CacheKey &o) const
    {
        int c = memcmp(&card_id, &o.card_id, sizeof(GUID));
        if (c != 0) return c < 0;
        return name < o.name;
    }
};

struct WipeVecGuard {
    std::vector<BYTE> &v;
    ~WipeVecGuard()
    {
        if (!v.empty()) explicit_bzero(v.data(), v.size());
    }
};

struct CacheEntry {
    DWORD freshness = 0;
    std::vector<BYTE> data;
    CacheEntry() = default;
    CacheEntry(CacheEntry &&o) noexcept : freshness(o.freshness), data(std::move(o.data)) {}
    CacheEntry &operator=(CacheEntry &&o) noexcept
    {
        if (this != &o) {
            if (!data.empty()) explicit_bzero(data.data(), data.size());
            freshness = o.freshness;
            data = std::move(o.data);
        }
        return *this;
    }
    ~CacheEntry()
    {
        if (!data.empty()) explicit_bzero(data.data(), data.size());
    }
};

struct ContextObj {
    SCARDCONTEXT_ handle = 0;
    DWORD scope = SCARD_SCOPE_USER_;
    uintptr_t pcsc_ctx = 0;
    bool alive = true;
    bool cancelled = false;
    uint32_t waiting = 0;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    ContextObj *next_retired = nullptr;
};

static ContextObj *g_retired_contexts = nullptr;
static void undo_scard_wait(void *p);
static void reap_retired_contexts(void);

struct CardHandleObj {
    SCARDHANDLE_ handle = 0;
    SCARDCONTEXT_ ctx = 0;
    uintptr_t pcsc_card = 0;
    std::string reader;
    DWORD share_mode = 0;
    DWORD active_protocol = 0;
    DWORD transmit_count = 0;
    bool in_transaction = false;
    std::unordered_map<DWORD, std::vector<BYTE>> attribs;
};

static pthread_mutex_t g_scard_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_db_initialized = false;
static ULONG_PTR g_next_ctx = 0x53430001u;
static ULONG_PTR g_next_card = 0x53480001u;
static uint64_t g_db_generation = 1;

static std::unordered_map<SCARDCONTEXT_, ContextObj *> g_contexts;
static std::unordered_map<SCARDHANDLE_, CardHandleObj *> g_cards;
static std::unordered_map<void *, SCARDCONTEXT_> g_auto_allocs;
static std::set<std::string> g_reader_groups;
static std::map<std::string, ReaderEntry> g_readers;
static std::map<std::string, CardTypeEntry> g_card_types;
static std::map<CacheKey, CacheEntry> g_cache;

static HANDLE g_started_event = nullptr;
static LONG   g_started_refs = 0;
static HANDLE g_new_reader_event = nullptr;
static LONG   g_new_reader_refs = 0;

static void ensure_db_locked(void)
{
    if (g_db_initialized) return;
    g_db_initialized = true;
    g_reader_groups.insert("SCard$DefaultReaders");
}

static bool context_valid_locked(SCARDCONTEXT_ h, bool allow_null)
{
    if (h == 0) return allow_null;
    auto it = g_contexts.find(h);
    return it != g_contexts.end() && it->second && it->second->alive;
}

static LONG context_invalid_err_locked(SCARDCONTEXT_ h)
{
    return (h >= 0x53430001u && h < g_next_ctx) ? SCARD_E_INVALID_HANDLE_ : (LONG)ERROR_INVALID_HANDLE;
}

static void notify_all_waiters_locked(void)
{
    g_db_generation++;
    for (auto &kv : g_contexts) {
        if (kv.second && kv.second->waiting > 0)
            pthread_cond_broadcast(&kv.second->cv);
    }
}

static void *scard_auto_alloc_locked(SCARDCONTEXT_ ctx, size_t bytes)
{
    if (bytes == 0) bytes = 1;
    void *p = tt_heap_alloc(bytes, true);
    if (!p) return nullptr;
    g_auto_allocs[p] = ctx;
    return p;
}

/* Output helper for ANSI/UTF-16 multi-string (elements separated by NUL, terminated by double NUL). */
static LONG write_multi_string_a(SCARDCONTEXT_ ctx, const std::vector<std::string> &items,
                                 LPSTR dst, LPDWORD pcch)
{
    if (!pcch || !tt_mem_writable(pcch, sizeof(DWORD))) return SCARD_E_INVALID_PARAMETER_;
    std::vector<char> buf;
    for (const auto &s : items) {
        std::string a = s.empty() ? std::string() : tt_u16_to_acp(tt_utf8_to_u16(s));
        buf.insert(buf.end(), a.begin(), a.end());
        buf.push_back('\0');
    }
    if (buf.empty()) buf.push_back('\0');
    buf.push_back('\0');
    if (buf.size() >= (size_t)SCARD_AUTOALLOCATE_) return SCARD_E_NO_MEMORY_;
    DWORD needed = (DWORD)buf.size();

    if (!dst) {
        *pcch = needed;
        return SCARD_S_SUCCESS_;
    }

    if (*pcch == SCARD_AUTOALLOCATE_) {
        if (!tt_mem_writable(dst, sizeof(void *))) return SCARD_E_INVALID_PARAMETER_;
        pthread_mutex_lock(&g_scard_lock);
        void *mem = scard_auto_alloc_locked(ctx, buf.size());
        pthread_mutex_unlock(&g_scard_lock);
        if (!mem) return SCARD_E_NO_MEMORY_;
        memcpy(mem, buf.data(), buf.size());
        memcpy(dst, &mem, sizeof(void *));
        *pcch = needed;
        return SCARD_S_SUCCESS_;
    }

    if (*pcch < needed) {
        *pcch = needed;
        return SCARD_E_INSUFFICIENT_BUFFER_;
    }
    if (!tt_mem_writable(dst, buf.size())) return SCARD_E_INVALID_PARAMETER_;
    memcpy(dst, buf.data(), buf.size());
    *pcch = needed;
    return SCARD_S_SUCCESS_;
}

static LONG write_multi_string_w(SCARDCONTEXT_ ctx, const std::vector<std::string> &items,
                                 LPWSTR dst, LPDWORD pcch)
{
    if (!pcch || !tt_mem_writable(pcch, sizeof(DWORD))) return SCARD_E_INVALID_PARAMETER_;
    std::vector<WCHAR> buf;
    for (const auto &s : items) {
        std::u16string w = tt_utf8_to_u16(s);
        for (char16_t ch : w) buf.push_back((WCHAR)ch);
        buf.push_back(0);
    }
    if (buf.empty()) buf.push_back(0);
    buf.push_back(0);
    size_t bytes = 0;
    if (buf.size() >= (size_t)SCARD_AUTOALLOCATE_ ||
        __builtin_mul_overflow(buf.size(), sizeof(WCHAR), &bytes))
        return SCARD_E_NO_MEMORY_;
    DWORD needed = (DWORD)buf.size();

    if (!dst) {
        *pcch = needed;
        return SCARD_S_SUCCESS_;
    }

    if (*pcch == SCARD_AUTOALLOCATE_) {
        if (!tt_mem_writable(dst, sizeof(void *))) return SCARD_E_INVALID_PARAMETER_;
        pthread_mutex_lock(&g_scard_lock);
        void *mem = scard_auto_alloc_locked(ctx, bytes);
        pthread_mutex_unlock(&g_scard_lock);
        if (!mem) return SCARD_E_NO_MEMORY_;
        memcpy(mem, buf.data(), bytes);
        memcpy(dst, &mem, sizeof(void *));
        *pcch = needed;
        return SCARD_S_SUCCESS_;
    }

    if (*pcch < needed) {
        *pcch = needed;
        return SCARD_E_INSUFFICIENT_BUFFER_;
    }
    if (!tt_mem_writable(dst, bytes)) return SCARD_E_INVALID_PARAMETER_;
    memcpy(dst, buf.data(), bytes);
    *pcch = needed;
    return SCARD_S_SUCCESS_;
}

static LONG write_single_string_a(SCARDCONTEXT_ ctx, const std::string &s, LPSTR dst, LPDWORD pcch)
{
    if (!pcch || !tt_mem_writable(pcch, sizeof(DWORD))) return SCARD_E_INVALID_PARAMETER_;
    std::string a = s.empty() ? std::string() : tt_u16_to_acp(tt_utf8_to_u16(s));
    if (a.size() >= (size_t)SCARD_AUTOALLOCATE_ - 1) return SCARD_E_NO_MEMORY_;
    DWORD needed = (DWORD)(a.size() + 1);
    if (!dst) {
        *pcch = needed;
        return SCARD_S_SUCCESS_;
    }
    if (*pcch == SCARD_AUTOALLOCATE_) {
        if (!tt_mem_writable(dst, sizeof(void *))) return SCARD_E_INVALID_PARAMETER_;
        pthread_mutex_lock(&g_scard_lock);
        void *mem = scard_auto_alloc_locked(ctx, needed);
        pthread_mutex_unlock(&g_scard_lock);
        if (!mem) return SCARD_E_NO_MEMORY_;
        memcpy(mem, a.c_str(), needed);
        memcpy(dst, &mem, sizeof(void *));
        *pcch = needed;
        return SCARD_S_SUCCESS_;
    }
    if (*pcch < needed) {
        *pcch = needed;
        return SCARD_E_INSUFFICIENT_BUFFER_;
    }
    if (!tt_mem_writable(dst, needed)) return SCARD_E_INVALID_PARAMETER_;
    memcpy(dst, a.c_str(), needed);
    *pcch = needed;
    return SCARD_S_SUCCESS_;
}

static LONG write_single_string_w(SCARDCONTEXT_ ctx, const std::string &s, LPWSTR dst, LPDWORD pcch)
{
    if (!pcch || !tt_mem_writable(pcch, sizeof(DWORD))) return SCARD_E_INVALID_PARAMETER_;
    std::u16string w = tt_utf8_to_u16(s);
    size_t bytes = 0;
    if (w.size() >= (size_t)SCARD_AUTOALLOCATE_ - 1 ||
        __builtin_mul_overflow(w.size() + 1, sizeof(WCHAR), &bytes))
        return SCARD_E_NO_MEMORY_;
    DWORD needed = (DWORD)(w.size() + 1);
    if (!dst) {
        *pcch = needed;
        return SCARD_S_SUCCESS_;
    }
    if (*pcch == SCARD_AUTOALLOCATE_) {
        if (!tt_mem_writable(dst, sizeof(void *))) return SCARD_E_INVALID_PARAMETER_;
        pthread_mutex_lock(&g_scard_lock);
        void *mem = scard_auto_alloc_locked(ctx, bytes);
        pthread_mutex_unlock(&g_scard_lock);
        if (!mem) return SCARD_E_NO_MEMORY_;
        if (!w.empty()) memcpy(mem, w.data(), w.size() * sizeof(WCHAR));
        ((WCHAR *)mem)[w.size()] = 0;
        memcpy(dst, &mem, sizeof(void *));
        *pcch = needed;
        return SCARD_S_SUCCESS_;
    }
    if (*pcch < needed) {
        *pcch = needed;
        return SCARD_E_INSUFFICIENT_BUFFER_;
    }
    if (!tt_mem_writable(dst, bytes)) return SCARD_E_INVALID_PARAMETER_;
    if (!w.empty()) memcpy(dst, w.data(), w.size() * sizeof(WCHAR));
    dst[w.size()] = 0;
    *pcch = needed;
    return SCARD_S_SUCCESS_;
}

static std::vector<std::string> query_readers_locked(const std::vector<std::string> &groups)
{
    ensure_db_locked();
    bool all = groups.empty();
    for (const auto &g : groups) {
        if (g == "SCard$AllReaders" || g == "SCard$LocalReaders" || g == "SCard$SystemReaders") {
            all = true;
            break;
        }
    }
    std::vector<std::string> res;
    for (const auto &kv : g_readers) {
        if (all) {
            res.push_back(kv.first);
            continue;
        }
        bool match = false;
        for (const auto &g : groups) {
            if (kv.second.groups.count(g)) {
                match = true;
                break;
            }
        }
        if (match) res.push_back(kv.first);
    }
    return res;
}

static bool atr_matches(const CardTypeEntry &ct, const BYTE *pbAtr)
{
    if (!pbAtr) return true;
    if (ct.atr.empty()) return false;
    for (size_t i = 0; i < ct.atr.size(); i++) {
        BYTE mask = i < ct.atr_mask.size() ? ct.atr_mask[i] : 0xFF;
        if ((pbAtr[i] & mask) != (ct.atr[i] & mask)) return false;
    }
    return true;
}

static bool interfaces_match(const CardTypeEntry &ct, const GUID *guids, DWORD count)
{
    if (!guids || count == 0) return true;
    for (DWORD i = 0; i < count; i++) {
        bool found = false;
        for (const GUID &g : ct.interfaces) {
            if (g == guids[i]) { found = true; break; }
        }
        if (!found) return false;
    }
    return true;
}

static LONG list_cards_impl(SCARDCONTEXT_ hContext, LPCBYTE_ pbAtr, const GUID *rgguidInterfaces,
                            DWORD cguidInterfaceCount, std::vector<std::string> &out)
{
    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, true)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    pthread_mutex_unlock(&g_scard_lock);

    BYTE atr_buf[MAX_ATR_LEN_] = {};
    size_t atr_avail = 0;
    if (pbAtr) {
        if (!tt_mem_readable(pbAtr, 1)) return SCARD_E_INVALID_PARAMETER_;
        while (atr_avail < MAX_ATR_LEN_ && tt_peek_copy(&atr_buf[atr_avail], pbAtr + atr_avail, 1))
            atr_avail++;
        if (atr_avail == 0) return SCARD_E_INVALID_PARAMETER_;
    }
    /* Per MSDN SCardListCards, cguidInterfaceCount is ignored when rgguidInterfaces is NULL. */
    if (!rgguidInterfaces) cguidInterfaceCount = 0;
    std::vector<GUID> ifaces;
    if (cguidInterfaceCount > 0) {
        size_t bytes = 0;
        if (__builtin_mul_overflow((size_t)cguidInterfaceCount, sizeof(GUID), &bytes) ||
            !tt_mem_readable(rgguidInterfaces, bytes))
            return SCARD_E_INVALID_PARAMETER_;
        if (!tt::try_alloc_probe(bytes)) return SCARD_E_NO_MEMORY_;
        ifaces.resize(cguidInterfaceCount);
        if (!tt_peek_copy(ifaces.data(), rgguidInterfaces, bytes))
            return SCARD_E_INVALID_PARAMETER_;
    }

    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, true)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    for (const auto &kv : g_card_types) {
        const CardTypeEntry &ct = kv.second;
        if (pbAtr) {
            if (ct.atr.empty() || ct.atr.size() > atr_avail) continue;
            if (!atr_matches(ct, atr_buf)) continue;
        }
        if (!interfaces_match(ct, ifaces.empty() ? nullptr : ifaces.data(), (DWORD)ifaces.size())) continue;
        out.push_back(kv.first);
    }
    pthread_mutex_unlock(&g_scard_lock);
    return SCARD_S_SUCCESS_;
}

static LONG introduce_card_type_impl(SCARDCONTEXT_ hContext, const std::string &name,
                                     const GUID *pguidPrimaryProvider, const GUID *rgguidInterfaces,
                                     DWORD dwInterfaceCount, LPCBYTE_ pbAtr, LPCBYTE_ pbAtrMask,
                                     DWORD cbAtrLen)
{
    if (name.empty() || cbAtrLen > MAX_ATR_LEN_) return SCARD_E_INVALID_PARAMETER_;
    CardTypeEntry entry;
    if (!tt::try_str_reserve(entry.name, name.size())) return SCARD_E_NO_MEMORY_;
    entry.name = name;
    if (pguidPrimaryProvider) {
        if (!tt_mem_readable(pguidPrimaryProvider, sizeof(GUID)) ||
            !tt_peek_copy(&entry.primary_provider, pguidPrimaryProvider, sizeof(GUID)))
            return SCARD_E_INVALID_PARAMETER_;
        entry.has_primary_provider = true;
    }
    if (dwInterfaceCount > 0) {
        if (!rgguidInterfaces) return SCARD_E_INVALID_PARAMETER_;
        size_t bytes = 0;
        if (__builtin_mul_overflow((size_t)dwInterfaceCount, sizeof(GUID), &bytes) ||
            !tt_mem_readable(rgguidInterfaces, bytes))
            return SCARD_E_INVALID_PARAMETER_;
        if (!tt::try_vec_grow(entry.interfaces, dwInterfaceCount)) return SCARD_E_NO_MEMORY_;
        entry.interfaces.resize(dwInterfaceCount);
        if (!tt_peek_copy(entry.interfaces.data(), rgguidInterfaces, bytes))
            return SCARD_E_INVALID_PARAMETER_;
    }
    if (cbAtrLen > 0) {
        if (!pbAtr || !tt_mem_readable(pbAtr, cbAtrLen)) return SCARD_E_INVALID_PARAMETER_;
        if (pbAtrMask && !tt_mem_readable(pbAtrMask, cbAtrLen)) return SCARD_E_INVALID_PARAMETER_;
        if (!tt::try_vec_grow(entry.atr, cbAtrLen) || !tt::try_vec_grow(entry.atr_mask, cbAtrLen))
            return SCARD_E_NO_MEMORY_;
        entry.atr.resize(cbAtrLen);
        if (!tt_peek_copy(entry.atr.data(), pbAtr, cbAtrLen)) return SCARD_E_INVALID_PARAMETER_;
        if (pbAtrMask) {
            entry.atr_mask.resize(cbAtrLen);
            if (!tt_peek_copy(entry.atr_mask.data(), pbAtrMask, cbAtrLen))
                return SCARD_E_INVALID_PARAMETER_;
        } else {
            entry.atr_mask.assign(cbAtrLen, 0xFF);
        }
    }

    std::string key_copy;
    if (!tt::try_str_reserve(key_copy, name.size())) return SCARD_E_NO_MEMORY_;
    key_copy = name;

    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, false)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    auto it = g_card_types.find(key_copy);
    if (it != g_card_types.end()) {
        it->second = std::move(entry);
    } else {
        if (!tt::try_alloc_probe(sizeof(decltype(g_card_types)::value_type) + sizeof(void *) * 4u + 64u)) {
            pthread_mutex_unlock(&g_scard_lock);
            return SCARD_E_NO_MEMORY_;
        }
        g_card_types.emplace(std::move(key_copy), std::move(entry));
    }
    pthread_mutex_unlock(&g_scard_lock);
    return SCARD_S_SUCCESS_;
}

template <class ReaderStateT>
static LONG get_status_change_impl(SCARDCONTEXT_ hContext, DWORD dwTimeout,
                                   ReaderStateT *rgReaderStates, DWORD cReaders, bool is_wide)
{
    pthread_mutex_lock(&g_scard_lock);
    bool ctx_ok = context_valid_locked(hContext, false);
    LONG ctx_err = ctx_ok ? SCARD_S_SUCCESS_ : context_invalid_err_locked(hContext);
    pthread_mutex_unlock(&g_scard_lock);
    if (!ctx_ok) return ctx_err;
    if (cReaders == 0) return SCARD_S_SUCCESS_;
    if (!rgReaderStates) return SCARD_E_INVALID_PARAMETER_;
    size_t total_bytes = 0;
    if (__builtin_mul_overflow((size_t)cReaders, sizeof(ReaderStateT), &total_bytes) ||
        !tt_mem_writable(rgReaderStates, total_bytes))
        return SCARD_E_INVALID_PARAMETER_;

    /* Snapshot reader names and current states outside the lock (fallible allocations). */
    std::unique_ptr<std::string[]> names(new (std::nothrow) std::string[cReaders]);
    std::unique_ptr<DWORD, decltype(&free)> cur_states((DWORD *)calloc(cReaders, sizeof(DWORD)), free);
    std::unique_ptr<DWORD, decltype(&free)> ev_states((DWORD *)calloc(cReaders, sizeof(DWORD)), free);
    std::unique_ptr<uint8_t, decltype(&free)> ignored((uint8_t *)calloc(cReaders, 1), free);
    if (!names || !cur_states || !ev_states || !ignored) return SCARD_E_NO_MEMORY_;
    for (DWORD i = 0; i < cReaders; i++) {
        ReaderStateT rs {};
        if (!tt_peek_copy(&rs, &rgReaderStates[i], sizeof(rs))) return SCARD_E_INVALID_PARAMETER_;
        cur_states.get()[i] = rs.dwCurrentState;
        if (rs.dwCurrentState & SCARD_STATE_IGNORE_) {
            ignored.get()[i] = 1;
            continue;
        }
        if (!rs.szReader) return SCARD_E_INVALID_PARAMETER_;
        bool ok = is_wide
            ? read_wide_to_utf8((LPCWSTR)rs.szReader, names[i])
            : read_ansi_str((LPCSTR)rs.szReader, names[i]);
        if (!ok) return SCARD_E_INVALID_PARAMETER_;
    }

    int64_t deadline_ns = -1;
    if (dwTimeout != 0 && dwTimeout != 0xFFFFFFFFu) {
        struct timespec now_ts {};
        clock_gettime(CLOCK_MONOTONIC, &now_ts);
        int64_t now_ns = (int64_t)now_ts.tv_sec * 1000000000LL + now_ts.tv_nsec;
        uint64_t add_ns = (uint64_t)dwTimeout * 1000000ULL;
        if (now_ns >= 0 && add_ns <= (uint64_t)(std::numeric_limits<int64_t>::max() - now_ns))
            deadline_ns = now_ns + (int64_t)add_ns;
    }

    tt::UnwindUndo wait_undo(nullptr, undo_scard_wait, /*at_end=*/true);
    tt::SysvScopedLock lk(g_scard_lock);
    ensure_db_locked();
    auto cit = g_contexts.find(hContext);
    if (cit == g_contexts.end() || !cit->second || !cit->second->alive) {
        return context_invalid_err_locked(hContext);
    }
    ContextObj *ctx = cit->second;

    auto evaluate = [&]() -> bool {
        bool any_changed = false;
        DWORD rdr_count = (DWORD)std::min(g_readers.size(), (size_t)0xFFFFu);
        for (DWORD i = 0; i < cReaders; i++) {
            if (ignored.get()[i]) {
                ev_states.get()[i] = SCARD_STATE_IGNORE_;
                continue;
            }
            DWORD cur = cur_states.get()[i];
            DWORD ev = 0;
            bool changed = false;
            if (is_pnp_notification(names[i])) {
                DWORD cur_cnt = (cur >> 16) & 0xFFFFu;
                ev = (rdr_count << 16);
                if (cur == SCARD_STATE_UNAWARE_ || cur_cnt != rdr_count) {
                    ev |= SCARD_STATE_CHANGED_;
                    changed = true;
                }
            } else if (g_readers.count(names[i])) {
                ev = SCARD_STATE_EMPTY_;
                if (cur == SCARD_STATE_UNAWARE_ || ((cur & ~SCARD_STATE_CHANGED_) != ev)) {
                    ev |= SCARD_STATE_CHANGED_;
                    changed = true;
                }
            } else {
                ev = SCARD_STATE_UNKNOWN_;
                if (cur == SCARD_STATE_UNAWARE_ || !(cur & SCARD_STATE_UNKNOWN_)) {
                    ev |= SCARD_STATE_CHANGED_;
                    changed = true;
                }
            }
            ev_states.get()[i] = ev;
            if (changed) any_changed = true;
        }
        return any_changed;
    };

    auto flush_states = [&]() -> bool {
        for (DWORD i = 0; i < cReaders; i++) {
            if (!tt_poke(&rgReaderStates[i].dwEventState, ev_states.get()[i])) return false;
            if (!ignored.get()[i] && !tt_poke(&rgReaderStates[i].cbAtr, (DWORD)0)) return false;
        }
        return true;
    };

    if (evaluate()) {
        lk.unlock();
        return flush_states() ? SCARD_S_SUCCESS_ : SCARD_E_INVALID_PARAMETER_;
    }
    if (dwTimeout == 0) {
        lk.unlock();
        return flush_states() ? SCARD_E_TIMEOUT_ : SCARD_E_INVALID_PARAMETER_;
    }

    ctx->waiting++;
    wait_undo.held(ctx);
    LONG result = SCARD_S_SUCCESS_;
    for (;;) {
        if (!ctx->alive || ctx->cancelled || tt_process_only_exiter()) {
            result = SCARD_E_CANCELLED_;
            break;
        }
        if (evaluate()) {
            result = SCARD_S_SUCCESS_;
            break;
        }
        if (!tt_cond_wait_look(&ctx->cv, &g_scard_lock, deadline_ns)) {
            if (!ctx->alive || ctx->cancelled || tt_process_only_exiter())
                result = SCARD_E_CANCELLED_;
            else if (evaluate())
                result = SCARD_S_SUCCESS_;
            else
                result = SCARD_E_TIMEOUT_;
            break;
        }
    }
    ctx->waiting--;
    wait_undo.end();
    if (ctx->waiting == 0) ctx->cancelled = false;
    bool should_free = (!ctx->alive && ctx->waiting == 0);
    lk.unlock();
    if (should_free) {
        pthread_cond_destroy(&ctx->cv);
        delete ctx;
    }
    if (!flush_states() && result != SCARD_E_CANCELLED_)
        return SCARD_E_INVALID_PARAMETER_;
    return result;
}

static void reap_retired_contexts(void);
TT_RETIRE_DRAIN_HOOK(g_scard_ctx_drain_hook, reap_retired_contexts)
static void repush_retired_contexts(void *p)
{
    auto *rem = static_cast<ContextObj *>(p);
    if (!rem) return;
    ContextObj *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    {
        tt::PlainLock lk(g_scard_lock);
        tail->next_retired = g_retired_contexts;
        __atomic_store_n(&g_retired_contexts, rem, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_scard_ctx_drain_hook);
}

static void reap_retired_contexts(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_contexts, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_scard_ctx_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_contexts, /*at_end=*/true);
    ContextObj *list = nullptr;
    {
        tt::ScopedLock lk(g_scard_lock);
        list = g_retired_contexts;
        __atomic_store_n(&g_retired_contexts, (ContextObj *)nullptr, __ATOMIC_RELEASE);
        repush.held(list);
    }
    while (list) {
        ContextObj *next = nullptr;
        {
            tt::NoStop ns;
            next = list->next_retired;
            repush.held(next);
            list->next_retired = nullptr;
        }
        pthread_cond_destroy(&list->cv);
        delete list;
        list = next;
    }
    repush.end();
}

static void undo_scard_wait(void *p)
{
    if (!p) return;
    auto *ctx = static_cast<ContextObj *>(p);
    bool should_free = false;
    {
        tt::PlainLock lk(g_scard_lock);
        if (ctx->waiting > 0) ctx->waiting--;
        if (ctx->waiting == 0) ctx->cancelled = false;
        should_free = (!ctx->alive && ctx->waiting == 0);
        if (should_free && (tt_unwind_ending || tt_nosuspend)) {
            ctx->next_retired = g_retired_contexts;
            __atomic_store_n(&g_retired_contexts, ctx, __ATOMIC_RELEASE);
            tt_retire_drain_mark(&g_scard_ctx_drain_hook);
            should_free = false;
        }
    }
    if (should_free) {
        pthread_cond_destroy(&ctx->cv);
        delete ctx;
    }
}

static LONG connect_impl(SCARDCONTEXT_ hContext, const std::string &reader, DWORD dwShareMode,
                         DWORD dwPreferredProtocols, SCARDHANDLE_ *phCard, LPDWORD pdwActiveProtocol)
{
    if (!phCard || !tt_mem_writable(phCard, sizeof(SCARDHANDLE_))) return SCARD_E_INVALID_PARAMETER_;
    if (pdwActiveProtocol && !tt_mem_writable(pdwActiveProtocol, sizeof(DWORD)))
        return SCARD_E_INVALID_PARAMETER_;

    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, false)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    pthread_mutex_unlock(&g_scard_lock);

    if (dwShareMode != SCARD_SHARE_EXCLUSIVE_ && dwShareMode != SCARD_SHARE_SHARED_ &&
        dwShareMode != SCARD_SHARE_DIRECT_)
        return SCARD_E_INVALID_VALUE_;
    if (dwShareMode != SCARD_SHARE_DIRECT_ && !pdwActiveProtocol)
        return SCARD_E_INVALID_PARAMETER_;
    if (dwShareMode != SCARD_SHARE_DIRECT_ && dwPreferredProtocols == 0)
        return SCARD_E_INVALID_VALUE_;

    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, false)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    bool in_db = g_readers.count(reader) != 0;
    unsigned long pctx = g_contexts[hContext]->pcsc_ctx;
    pthread_mutex_unlock(&g_scard_lock);

    unsigned long pcard = 0, pproto = SCARD_PROTOCOL_UNDEFINED_;
    if (!in_db) {
        const PcscBridge &pb = pcsc_bridge();
        if (!pctx || !pb.ready()) return SCARD_E_UNKNOWN_READER_;
        long prc = pb.connect(pctx, reader.c_str(), dwShareMode, dwPreferredProtocols, &pcard, &pproto);
        if (prc != 0) return (LONG)(uint32_t)prc;
    } else if (dwShareMode != SCARD_SHARE_DIRECT_) {
        return SCARD_E_NO_SMARTCARD_;
    }

    CardHandleObj *card = new (std::nothrow) CardHandleObj();
    if (!card) {
        if (pcard && pcsc_bridge().ready()) pcsc_bridge().disconnect(pcard, SCARD_LEAVE_CARD_);
        return SCARD_E_NO_MEMORY_;
    }
    pthread_mutex_lock(&g_scard_lock);
    if (!context_valid_locked(hContext, false)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        delete card;
        if (pcard && pcsc_bridge().ready()) pcsc_bridge().disconnect(pcard, SCARD_LEAVE_CARD_);
        return err;
    }
    if (!tt::try_hash_insert_probe(g_cards)) {
        pthread_mutex_unlock(&g_scard_lock);
        delete card;
        if (pcard && pcsc_bridge().ready()) pcsc_bridge().disconnect(pcard, SCARD_LEAVE_CARD_);
        return SCARD_E_NO_MEMORY_;
    }
    card->handle = g_next_card++;
    card->ctx = hContext;
    card->pcsc_card = pcard;
    card->reader = reader;
    card->share_mode = dwShareMode;
    card->active_protocol = (DWORD)pproto;
    SCARDHANDLE_ h = card->handle;
    g_cards[h] = card;
    pthread_mutex_unlock(&g_scard_lock);
    if ((pdwActiveProtocol && !tt_poke(pdwActiveProtocol, (DWORD)pproto)) || !tt_poke(phCard, h)) {
        unsigned long disc_pcard = 0;
        pthread_mutex_lock(&g_scard_lock);
        auto it = g_cards.find(h);
        if (it != g_cards.end()) {
            disc_pcard = (unsigned long)it->second->pcsc_card;
            delete it->second;
            g_cards.erase(it);
        }
        pthread_mutex_unlock(&g_scard_lock);
        if (disc_pcard && pcsc_bridge().ready()) pcsc_bridge().disconnect(disc_pcard, SCARD_LEAVE_CARD_);
        return SCARD_E_INVALID_PARAMETER_;
    }
    return SCARD_S_SUCCESS_;
}

static LONG read_cache_impl(SCARDCONTEXT_ hContext, const GUID *cardId, DWORD freshness,
                            const std::string &lookupName, BYTE *data, DWORD *dataLen)
{
    if (!cardId || !tt_mem_readable(cardId, sizeof(GUID))) return SCARD_E_INVALID_PARAMETER_;
    if (!dataLen || !tt_mem_writable(dataLen, sizeof(DWORD))) return SCARD_E_INVALID_PARAMETER_;
    if (lookupName.empty()) return SCARD_E_INVALID_PARAMETER_;

    CacheKey key { *cardId, lookupName };
    std::vector<BYTE> found;
    WipeVecGuard wipe_found { found };
    pthread_mutex_lock(&g_scard_lock);
    if (!context_valid_locked(hContext, false)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    auto it = g_cache.find(key);
    if (it == g_cache.end()) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_W_CACHE_ITEM_NOT_FOUND_;
    }
    if (it->second.freshness != freshness) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_W_CACHE_ITEM_STALE_;
    }
    found = it->second.data;
    pthread_mutex_unlock(&g_scard_lock);

    DWORD needed = (DWORD)found.size();
    if (!data) {
        *dataLen = needed;
        return SCARD_S_SUCCESS_;
    }
    if (*dataLen == SCARD_AUTOALLOCATE_) {
        if (!tt_mem_writable(data, sizeof(void *))) return SCARD_E_INVALID_PARAMETER_;
        pthread_mutex_lock(&g_scard_lock);
        void *mem = scard_auto_alloc_locked(hContext, needed);
        pthread_mutex_unlock(&g_scard_lock);
        if (!mem) return SCARD_E_NO_MEMORY_;
        if (needed) memcpy(mem, found.data(), needed);
        memcpy(data, &mem, sizeof(void *));
        *dataLen = needed;
        return SCARD_S_SUCCESS_;
    }
    if (*dataLen < needed) {
        *dataLen = needed;
        return SCARD_E_INSUFFICIENT_BUFFER_;
    }
    if (needed) {
        if (!tt_mem_writable(data, needed)) return SCARD_E_INVALID_PARAMETER_;
        memcpy(data, found.data(), needed);
    }
    *dataLen = needed;
    return SCARD_S_SUCCESS_;
}

static LONG write_cache_impl(SCARDCONTEXT_ hContext, const GUID *cardId, DWORD freshness,
                             const std::string &lookupName, const BYTE *data, DWORD dataLen)
{
    if (!cardId || !tt_mem_readable(cardId, sizeof(GUID))) return SCARD_E_INVALID_PARAMETER_;
    if (lookupName.empty()) return SCARD_E_INVALID_PARAMETER_;
    if (dataLen > 0 && (!data || !tt_mem_readable(data, dataLen))) return SCARD_E_INVALID_PARAMETER_;

    CacheKey key { *cardId, lookupName };
    CacheEntry entry;
    entry.freshness = freshness;
    if (dataLen > 0) {
        if (!tt::try_alloc_probe(dataLen)) return SCARD_E_NO_MEMORY_;
        entry.data.resize(dataLen);
        if (!tt_peek_copy(entry.data.data(), data, dataLen)) return SCARD_E_INVALID_PARAMETER_;
    }

    pthread_mutex_lock(&g_scard_lock);
    if (!context_valid_locked(hContext, false)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    g_cache[key] = std::move(entry);
    pthread_mutex_unlock(&g_scard_lock);
    return SCARD_S_SUCCESS_;
}

} // anonymous namespace

/* ================================================================== Exported PCI data globals */

#ifndef __x86_64__
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
#endif

static const SCARD_IO_REQUEST_ g_rgSCardT0Pci_data  = { SCARD_PROTOCOL_T0_,  sizeof(SCARD_IO_REQUEST_) };
static const SCARD_IO_REQUEST_ g_rgSCardT1Pci_data  = { SCARD_PROTOCOL_T1_,  sizeof(SCARD_IO_REQUEST_) };
static const SCARD_IO_REQUEST_ g_rgSCardRawPci_data = { SCARD_PROTOCOL_RAW_, sizeof(SCARD_IO_REQUEST_) };

/* ================================================================== Exported API functions */

static LONG WINAPI tt_SCardEstablishContext(DWORD dwScope, const void *pvReserved1,
                                            const void *pvReserved2, SCARDCONTEXT_ *phContext)
{
    reap_retired_contexts();
    if (pvReserved1 || pvReserved2)
        return SCARD_E_INVALID_VALUE_;
    if (dwScope != SCARD_SCOPE_USER_ && dwScope != SCARD_SCOPE_TERMINAL_ &&
        dwScope != SCARD_SCOPE_SYSTEM_)
        return SCARD_E_INVALID_VALUE_;
    if (!phContext || !tt_mem_writable(phContext, sizeof(SCARDCONTEXT_)))
        return SCARD_E_INVALID_PARAMETER_;

    ContextObj *ctx = new (std::nothrow) ContextObj();
    if (!ctx) return SCARD_E_NO_MEMORY_;
    if (const PcscBridge &pb = pcsc_bridge(); pb.ready()) {
        unsigned long pctx = 0;
        if (pb.establish(dwScope, nullptr, nullptr, &pctx) == 0) ctx->pcsc_ctx = pctx;
    }

    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!tt::try_hash_insert_probe(g_contexts)) {
        pthread_mutex_unlock(&g_scard_lock);
        if (ctx->pcsc_ctx && pcsc_bridge().ready()) pcsc_bridge().release((unsigned long)ctx->pcsc_ctx);
        pthread_cond_destroy(&ctx->cv);
        delete ctx;
        return SCARD_E_NO_MEMORY_;
    }
    SCARDCONTEXT_ h = g_next_ctx++;
    ctx->handle = h;
    ctx->scope = dwScope;
    g_contexts.emplace(h, ctx);
    pthread_mutex_unlock(&g_scard_lock);
    if (!tt_poke(phContext, h)) {
        ContextObj *to_delete = nullptr;
        unsigned long pctx_rollback = 0;
        pthread_mutex_lock(&g_scard_lock);
        auto it = g_contexts.find(h);
        if (it != g_contexts.end()) {
            ContextObj *d = it->second;
            d->alive = false;
            d->cancelled = true;
            pctx_rollback = (unsigned long)d->pcsc_ctx;
            d->pcsc_ctx = 0;
            g_contexts.erase(it);
            if (d->waiting > 0)
                pthread_cond_broadcast(&d->cv);
            else
                to_delete = d;
        }
        pthread_mutex_unlock(&g_scard_lock);
        if (pctx_rollback && pcsc_bridge().ready()) pcsc_bridge().release(pctx_rollback);
        if (to_delete) {
            pthread_cond_destroy(&to_delete->cv);
            delete to_delete;
        }
        return SCARD_E_INVALID_PARAMETER_;
    }
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardReleaseContext(SCARDCONTEXT_ hContext)
{
    reap_retired_contexts();
    if (!hContext) return ERROR_INVALID_HANDLE;
    ContextObj *to_delete = nullptr;
    unsigned long pctx_release = 0;
    std::vector<CardHandleObj *> dead_cards;

    pthread_mutex_lock(&g_scard_lock);
    auto it = g_contexts.find(hContext);
    if (it == g_contexts.end() || !it->second || !it->second->alive) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    ContextObj *ctx = it->second;
    ctx->alive = false;
    ctx->cancelled = true;
    pctx_release = ctx->pcsc_ctx;
    ctx->pcsc_ctx = 0;
    g_contexts.erase(it);
    if (ctx->waiting > 0)
        pthread_cond_broadcast(&ctx->cv);
    else
        to_delete = ctx;

    for (auto cit = g_cards.begin(); cit != g_cards.end(); ) {
        if (cit->second->ctx == hContext) {
            dead_cards.push_back(cit->second);
            cit = g_cards.erase(cit);
        } else {
            ++cit;
        }
    }
    pthread_mutex_unlock(&g_scard_lock);

    for (CardHandleObj *c : dead_cards) {
        if (c->pcsc_card && pcsc_bridge().ready()) pcsc_bridge().disconnect(c->pcsc_card, SCARD_LEAVE_CARD_);
        delete c;
    }
    if (pctx_release && pcsc_bridge().ready()) pcsc_bridge().release(pctx_release);
    if (to_delete) {
        pthread_cond_destroy(&to_delete->cv);
        delete to_delete;
    }
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardIsValidContext(SCARDCONTEXT_ hContext)
{
    if (!hContext) return ERROR_INVALID_HANDLE;
    pthread_mutex_lock(&g_scard_lock);
    bool ok = context_valid_locked(hContext, false);
    LONG err = ok ? SCARD_S_SUCCESS_ : context_invalid_err_locked(hContext);
    pthread_mutex_unlock(&g_scard_lock);
    return err;
}

static LONG WINAPI tt_SCardCancel(SCARDCONTEXT_ hContext)
{
    pthread_mutex_lock(&g_scard_lock);
    auto it = g_contexts.find(hContext);
    if (it == g_contexts.end() || !it->second || !it->second->alive) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    if (it->second->waiting > 0) {
        it->second->cancelled = true;
        pthread_cond_broadcast(&it->second->cv);
    }
    pthread_mutex_unlock(&g_scard_lock);
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardFreeMemory(SCARDCONTEXT_ hContext, const void *pvMem)
{
    pthread_mutex_lock(&g_scard_lock);
    if (!context_valid_locked(hContext, true)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    if (!pvMem) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_S_SUCCESS_;
    }
    auto it = g_auto_allocs.find((void *)pvMem);
    if (it == g_auto_allocs.end() || (hContext != 0 && it->second != 0 && it->second != hContext)) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_E_INVALID_PARAMETER_;
    }
    g_auto_allocs.erase(it);
    pthread_mutex_unlock(&g_scard_lock);
    tt_heap_free((void *)pvMem);
    return SCARD_S_SUCCESS_;
}

static HANDLE WINAPI tt_SCardAccessStartedEvent(void)
{
    auto create_ev = (HANDLE (WINAPI *)(void *, BOOL, BOOL, LPCWSTR))
        tt_builtin_lookup("kernel32", "CreateEventW");
    pthread_mutex_lock(&g_scard_lock);
    if (!g_started_event && create_ev)
        g_started_event = create_ev(nullptr, TRUE, TRUE, nullptr);
    if (g_started_event) g_started_refs++;
    HANDLE h = g_started_event;
    pthread_mutex_unlock(&g_scard_lock);
    tt_set_last_error(0);
    return h;
}

static void WINAPI tt_SCardReleaseStartedEvent(void)
{
    pthread_mutex_lock(&g_scard_lock);
    bool had_ref = (g_started_refs > 0);
    if (had_ref) g_started_refs--;
    pthread_mutex_unlock(&g_scard_lock);
    if (!had_ref) tt_set_last_error(1008u /* ERROR_NO_TOKEN */);
}

static HANDLE WINAPI tt_SCardAccessNewReaderEvent(void)
{
    auto create_ev = (HANDLE (WINAPI *)(void *, BOOL, BOOL, LPCWSTR))
        tt_builtin_lookup("kernel32", "CreateEventW");
    pthread_mutex_lock(&g_scard_lock);
    if (!g_new_reader_event && create_ev)
        g_new_reader_event = create_ev(nullptr, TRUE, FALSE, nullptr);
    if (g_new_reader_event) g_new_reader_refs++;
    HANDLE h = g_new_reader_event;
    pthread_mutex_unlock(&g_scard_lock);
    return h;
}

static void WINAPI tt_SCardReleaseNewReaderEvent(void)
{
    pthread_mutex_lock(&g_scard_lock);
    if (g_new_reader_refs > 0) g_new_reader_refs--;
    pthread_mutex_unlock(&g_scard_lock);
}

static LONG WINAPI tt_SCardReleaseAllEvents(void)
{
    pthread_mutex_lock(&g_scard_lock);
    g_started_refs = 0;
    g_new_reader_refs = 0;
    pthread_mutex_unlock(&g_scard_lock);
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardListReaderGroupsA(SCARDCONTEXT_ hContext, LPSTR mszGroups, LPDWORD pcchGroups)
{
    std::vector<std::string> groups;
    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, true)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    groups.assign(g_reader_groups.begin(), g_reader_groups.end());
    pthread_mutex_unlock(&g_scard_lock);
    if (!pcchGroups || !tt_mem_writable(pcchGroups, sizeof(DWORD))) {
        if (hContext == 0) tt_set_last_error(0);
        return SCARD_E_INVALID_PARAMETER_;
    }
    return write_multi_string_a(hContext, groups, mszGroups, pcchGroups);
}

static LONG WINAPI tt_SCardListReaderGroupsW(SCARDCONTEXT_ hContext, LPWSTR mszGroups, LPDWORD pcchGroups)
{
    std::vector<std::string> groups;
    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, true)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    groups.assign(g_reader_groups.begin(), g_reader_groups.end());
    pthread_mutex_unlock(&g_scard_lock);
    if (!pcchGroups || !tt_mem_writable(pcchGroups, sizeof(DWORD))) {
        if (hContext == 0) tt_set_last_error(0);
        return SCARD_E_INVALID_PARAMETER_;
    }
    return write_multi_string_w(hContext, groups, mszGroups, pcchGroups);
}

static LONG WINAPI tt_SCardListReadersA(SCARDCONTEXT_ hContext, LPCSTR mszGroups,
                                        LPSTR mszReaders, LPDWORD pcchReaders)
{
    pthread_mutex_lock(&g_scard_lock);
    if (!context_valid_locked(hContext, true)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    pthread_mutex_unlock(&g_scard_lock);

    if (!pcchReaders || !tt_mem_writable(pcchReaders, sizeof(DWORD))) {
        if (hContext == 0) tt_set_last_error(0);
        return SCARD_E_INVALID_PARAMETER_;
    }
    std::vector<std::string> groups;
    if (!read_multi_ansi(mszGroups, groups)) return SCARD_E_INVALID_PARAMETER_;

    pthread_mutex_lock(&g_scard_lock);
    if (!context_valid_locked(hContext, true)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    std::vector<std::string> readers = query_readers_locked(groups);
    pthread_mutex_unlock(&g_scard_lock);

    if (readers.empty()) return SCARD_E_NO_READERS_AVAILABLE_;
    return write_multi_string_a(hContext, readers, mszReaders, pcchReaders);
}

static LONG WINAPI tt_SCardListReadersW(SCARDCONTEXT_ hContext, LPCWSTR mszGroups,
                                        LPWSTR mszReaders, LPDWORD pcchReaders)
{
    pthread_mutex_lock(&g_scard_lock);
    if (!context_valid_locked(hContext, true)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    pthread_mutex_unlock(&g_scard_lock);

    if (!pcchReaders || !tt_mem_writable(pcchReaders, sizeof(DWORD))) {
        if (hContext == 0) tt_set_last_error(0);
        return SCARD_E_INVALID_PARAMETER_;
    }
    std::vector<std::string> groups;
    if (!read_multi_wide(mszGroups, groups)) return SCARD_E_INVALID_PARAMETER_;

    pthread_mutex_lock(&g_scard_lock);
    if (!context_valid_locked(hContext, true)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    std::vector<std::string> readers = query_readers_locked(groups);
    pthread_mutex_unlock(&g_scard_lock);

    if (readers.empty()) return SCARD_E_NO_READERS_AVAILABLE_;
    return write_multi_string_w(hContext, readers, mszReaders, pcchReaders);
}

static LONG WINAPI tt_SCardListCardsA(SCARDCONTEXT_ hContext, LPCBYTE_ pbAtr,
                                      const GUID *rgguidInterfaces, DWORD cguidInterfaceCount,
                                      LPSTR mszCards, LPDWORD pcchCards)
{
    std::vector<std::string> cards;
    LONG r = list_cards_impl(hContext, pbAtr, rgguidInterfaces, cguidInterfaceCount, cards);
    if (r != SCARD_S_SUCCESS_) return r;
    if (!pcchCards || !tt_mem_writable(pcchCards, sizeof(DWORD))) {
        if (hContext == 0) tt_set_last_error(0);
        return SCARD_E_INVALID_PARAMETER_;
    }
    return write_multi_string_a(hContext, cards, mszCards, pcchCards);
}

static LONG WINAPI tt_SCardListCardsW(SCARDCONTEXT_ hContext, LPCBYTE_ pbAtr,
                                      const GUID *rgguidInterfaces, DWORD cguidInterfaceCount,
                                      LPWSTR mszCards, LPDWORD pcchCards)
{
    std::vector<std::string> cards;
    LONG r = list_cards_impl(hContext, pbAtr, rgguidInterfaces, cguidInterfaceCount, cards);
    if (r != SCARD_S_SUCCESS_) return r;
    if (!pcchCards || !tt_mem_writable(pcchCards, sizeof(DWORD))) {
        if (hContext == 0) tt_set_last_error(0);
        return SCARD_E_INVALID_PARAMETER_;
    }
    return write_multi_string_w(hContext, cards, mszCards, pcchCards);
}

static LONG list_interfaces_impl(SCARDCONTEXT_ hContext, const std::string &cardName,
                                 GUID *pguidInterfaces, LPDWORD pcguidInterfaces)
{
    if (cardName.empty() || !pcguidInterfaces || !tt_mem_writable(pcguidInterfaces, sizeof(DWORD)))
        return SCARD_E_INVALID_PARAMETER_;

    std::vector<GUID> guids;
    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, true)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    auto it = g_card_types.find(cardName);
    if (it == g_card_types.end()) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_E_UNKNOWN_CARD_;
    }
    guids = it->second.interfaces;
    pthread_mutex_unlock(&g_scard_lock);

    size_t bytes = 0;
    if (guids.size() >= (size_t)SCARD_AUTOALLOCATE_ ||
        __builtin_mul_overflow(guids.size(), sizeof(GUID), &bytes))
        return SCARD_E_NO_MEMORY_;
    DWORD needed = (DWORD)guids.size();
    if (!pguidInterfaces) {
        *pcguidInterfaces = needed;
        return SCARD_S_SUCCESS_;
    }
    if (*pcguidInterfaces == SCARD_AUTOALLOCATE_) {
        if (!tt_mem_writable(pguidInterfaces, sizeof(void *))) return SCARD_E_INVALID_PARAMETER_;
        pthread_mutex_lock(&g_scard_lock);
        void *mem = scard_auto_alloc_locked(hContext, bytes);
        pthread_mutex_unlock(&g_scard_lock);
        if (!mem) return SCARD_E_NO_MEMORY_;
        if (bytes) memcpy(mem, guids.data(), bytes);
        memcpy(pguidInterfaces, &mem, sizeof(void *));
        *pcguidInterfaces = needed;
        return SCARD_S_SUCCESS_;
    }
    if (*pcguidInterfaces < needed) {
        *pcguidInterfaces = needed;
        return SCARD_E_INSUFFICIENT_BUFFER_;
    }
    if (bytes) {
        if (!tt_mem_writable(pguidInterfaces, bytes)) return SCARD_E_INVALID_PARAMETER_;
        memcpy(pguidInterfaces, guids.data(), bytes);
    }
    *pcguidInterfaces = needed;
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardListInterfacesA(SCARDCONTEXT_ hContext, LPCSTR szCard,
                                           GUID *pguidInterfaces, LPDWORD pcguidInterfaces)
{
    std::string card;
    if (!read_ansi_str(szCard, card)) return SCARD_E_INVALID_PARAMETER_;
    return list_interfaces_impl(hContext, card, pguidInterfaces, pcguidInterfaces);
}

static LONG WINAPI tt_SCardListInterfacesW(SCARDCONTEXT_ hContext, LPCWSTR szCard,
                                           GUID *pguidInterfaces, LPDWORD pcguidInterfaces)
{
    std::string card;
    if (!read_wide_to_utf8(szCard, card)) return SCARD_E_INVALID_PARAMETER_;
    return list_interfaces_impl(hContext, card, pguidInterfaces, pcguidInterfaces);
}

static LONG WINAPI tt_SCardIntroduceReaderGroupA(SCARDCONTEXT_ hContext, LPCSTR szGroupName)
{
    std::string grp;
    if (!read_ansi_str(szGroupName, grp) || grp.empty()) return SCARD_E_INVALID_PARAMETER_;
    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, false)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    if (g_reader_groups.find(grp) == g_reader_groups.end()) {
        if (!tt::try_alloc_probe(sizeof(std::string) + 64u)) {
            pthread_mutex_unlock(&g_scard_lock);
            return SCARD_E_NO_MEMORY_;
        }
        g_reader_groups.insert(std::move(grp));
    }
    pthread_mutex_unlock(&g_scard_lock);
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardIntroduceReaderGroupW(SCARDCONTEXT_ hContext, LPCWSTR szGroupName)
{
    std::string grp;
    if (!read_wide_to_utf8(szGroupName, grp) || grp.empty()) return SCARD_E_INVALID_PARAMETER_;
    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, false)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    if (g_reader_groups.find(grp) == g_reader_groups.end()) {
        if (!tt::try_alloc_probe(sizeof(std::string) + 64u)) {
            pthread_mutex_unlock(&g_scard_lock);
            return SCARD_E_NO_MEMORY_;
        }
        g_reader_groups.insert(std::move(grp));
    }
    pthread_mutex_unlock(&g_scard_lock);
    return SCARD_S_SUCCESS_;
}

static LONG forget_reader_group_impl(SCARDCONTEXT_ hContext, const std::string &grp)
{
    if (grp.empty()) return SCARD_E_INVALID_PARAMETER_;
    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, false)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    g_reader_groups.erase(grp);
    for (auto &kv : g_readers) kv.second.groups.erase(grp);
    pthread_mutex_unlock(&g_scard_lock);
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardForgetReaderGroupA(SCARDCONTEXT_ hContext, LPCSTR szGroupName)
{
    std::string grp;
    if (!read_ansi_str(szGroupName, grp)) return SCARD_E_INVALID_PARAMETER_;
    return forget_reader_group_impl(hContext, grp);
}

static LONG WINAPI tt_SCardForgetReaderGroupW(SCARDCONTEXT_ hContext, LPCWSTR szGroupName)
{
    std::string grp;
    if (!read_wide_to_utf8(szGroupName, grp)) return SCARD_E_INVALID_PARAMETER_;
    return forget_reader_group_impl(hContext, grp);
}

static LONG introduce_reader_impl(SCARDCONTEXT_ hContext, const std::string &name,
                                  const std::string &dev)
{
    if (name.empty() || dev.empty()) return SCARD_E_INVALID_PARAMETER_;
    std::string key_copy;
    ReaderEntry re;
    if (!tt::try_str_reserve(key_copy, name.size()) ||
        !tt::try_str_reserve(re.name, name.size()) ||
        !tt::try_str_reserve(re.device_name, dev.size()) ||
        !tt::try_alloc_probe(sizeof(decltype(re.groups)::value_type) + sizeof(void *) * 4u + 64u + 32u))
        return SCARD_E_NO_MEMORY_;
    key_copy = name;
    re.name = name;
    re.device_name = dev;
    re.groups.insert("SCard$DefaultReaders");
    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, false)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    auto it = g_readers.find(name);
    if (it != g_readers.end()) {
        if (it->second.device_name != dev) {
            pthread_mutex_unlock(&g_scard_lock);
            return SCARD_E_DUPLICATE_READER_;
        }
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_S_SUCCESS_;
    }
    if (!tt::try_alloc_probe(sizeof(decltype(g_readers)::value_type) + sizeof(void *) * 4u + 64u)) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_E_NO_MEMORY_;
    }
    g_readers.emplace(std::move(key_copy), std::move(re));
    notify_all_waiters_locked();
    pthread_mutex_unlock(&g_scard_lock);
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardIntroduceReaderA(SCARDCONTEXT_ hContext, LPCSTR szReaderName, LPCSTR szDeviceName)
{
    std::string r, d;
    if (!read_ansi_str(szReaderName, r) || !read_ansi_str(szDeviceName, d))
        return SCARD_E_INVALID_PARAMETER_;
    return introduce_reader_impl(hContext, r, d);
}

static LONG WINAPI tt_SCardIntroduceReaderW(SCARDCONTEXT_ hContext, LPCWSTR szReaderName, LPCWSTR szDeviceName)
{
    std::string r, d;
    if (!read_wide_to_utf8(szReaderName, r) || !read_wide_to_utf8(szDeviceName, d))
        return SCARD_E_INVALID_PARAMETER_;
    return introduce_reader_impl(hContext, r, d);
}

static LONG forget_reader_impl(SCARDCONTEXT_ hContext, const std::string &name)
{
    if (name.empty()) return SCARD_E_INVALID_PARAMETER_;
    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, false)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    auto it = g_readers.find(name);
    if (it == g_readers.end()) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_E_UNKNOWN_READER_;
    }
    g_readers.erase(it);
    notify_all_waiters_locked();
    pthread_mutex_unlock(&g_scard_lock);
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardForgetReaderA(SCARDCONTEXT_ hContext, LPCSTR szReaderName)
{
    std::string r;
    if (!read_ansi_str(szReaderName, r)) return SCARD_E_INVALID_PARAMETER_;
    return forget_reader_impl(hContext, r);
}

static LONG WINAPI tt_SCardForgetReaderW(SCARDCONTEXT_ hContext, LPCWSTR szReaderName)
{
    std::string r;
    if (!read_wide_to_utf8(szReaderName, r)) return SCARD_E_INVALID_PARAMETER_;
    return forget_reader_impl(hContext, r);
}

static LONG add_reader_to_group_impl(SCARDCONTEXT_ hContext, const std::string &reader, const std::string &group)
{
    if (reader.empty() || group.empty()) return SCARD_E_INVALID_PARAMETER_;
    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, false)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    auto it = g_readers.find(reader);
    if (it == g_readers.end()) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_E_UNKNOWN_READER_;
    }
    bool need_g = (g_reader_groups.find(group) == g_reader_groups.end());
    bool need_r = (it->second.groups.find(group) == it->second.groups.end());
    if (need_g || need_r) {
        std::string g1, g2;
        size_t need_nodes = (need_g ? 1u : 0u) + (need_r ? 1u : 0u);
        if ((need_g && !tt::try_str_reserve(g1, group.size())) ||
            (need_r && !tt::try_str_reserve(g2, group.size())) ||
            !tt::try_alloc_probe(need_nodes * (sizeof(std::string) + 64u))) {
            pthread_mutex_unlock(&g_scard_lock);
            return SCARD_E_NO_MEMORY_;
        }
        if (need_g) { g1 = group; g_reader_groups.insert(std::move(g1)); }
        if (need_r) { g2 = group; it->second.groups.insert(std::move(g2)); }
    }
    pthread_mutex_unlock(&g_scard_lock);
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardAddReaderToGroupA(SCARDCONTEXT_ hContext, LPCSTR szReaderName, LPCSTR szGroupName)
{
    pthread_mutex_lock(&g_scard_lock);
    if (!context_valid_locked(hContext, true)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    pthread_mutex_unlock(&g_scard_lock);

    std::string r, g;
    if (!read_ansi_str(szReaderName, r) || !read_ansi_str(szGroupName, g)) {
        if (hContext == 0) { tt_set_last_error(0); return SCARD_E_INVALID_VALUE_; }
        return SCARD_E_INVALID_PARAMETER_;
    }
    return add_reader_to_group_impl(hContext, r, g);
}

static LONG WINAPI tt_SCardAddReaderToGroupW(SCARDCONTEXT_ hContext, LPCWSTR szReaderName, LPCWSTR szGroupName)
{
    pthread_mutex_lock(&g_scard_lock);
    if (!context_valid_locked(hContext, true)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    pthread_mutex_unlock(&g_scard_lock);

    std::string r, g;
    if (!read_wide_to_utf8(szReaderName, r) || !read_wide_to_utf8(szGroupName, g)) {
        if (hContext == 0) { tt_set_last_error(0); return SCARD_E_INVALID_VALUE_; }
        return SCARD_E_INVALID_PARAMETER_;
    }
    return add_reader_to_group_impl(hContext, r, g);
}

static LONG remove_reader_from_group_impl(SCARDCONTEXT_ hContext, const std::string &reader, const std::string &group)
{
    if (reader.empty() || group.empty()) return SCARD_E_INVALID_PARAMETER_;
    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, false)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    auto it = g_readers.find(reader);
    if (it == g_readers.end()) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_E_UNKNOWN_READER_;
    }
    it->second.groups.erase(group);
    pthread_mutex_unlock(&g_scard_lock);
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardRemoveReaderFromGroupA(SCARDCONTEXT_ hContext, LPCSTR szReaderName, LPCSTR szGroupName)
{
    std::string r, g;
    if (!read_ansi_str(szReaderName, r) || !read_ansi_str(szGroupName, g))
        return SCARD_E_INVALID_PARAMETER_;
    return remove_reader_from_group_impl(hContext, r, g);
}

static LONG WINAPI tt_SCardRemoveReaderFromGroupW(SCARDCONTEXT_ hContext, LPCWSTR szReaderName, LPCWSTR szGroupName)
{
    std::string r, g;
    if (!read_wide_to_utf8(szReaderName, r) || !read_wide_to_utf8(szGroupName, g))
        return SCARD_E_INVALID_PARAMETER_;
    return remove_reader_from_group_impl(hContext, r, g);
}

static LONG WINAPI tt_SCardIntroduceCardTypeA(SCARDCONTEXT_ hContext, LPCSTR szCardName,
                                              const GUID *pguidPrimaryProvider,
                                              const GUID *rgguidInterfaces, DWORD dwInterfaceCount,
                                              LPCBYTE_ pbAtr, LPCBYTE_ pbAtrMask, DWORD cbAtrLen)
{
    std::string name;
    if (!read_ansi_str(szCardName, name)) return SCARD_E_INVALID_PARAMETER_;
    return introduce_card_type_impl(hContext, name, pguidPrimaryProvider, rgguidInterfaces,
                                    dwInterfaceCount, pbAtr, pbAtrMask, cbAtrLen);
}

static LONG WINAPI tt_SCardIntroduceCardTypeW(SCARDCONTEXT_ hContext, LPCWSTR szCardName,
                                              const GUID *pguidPrimaryProvider,
                                              const GUID *rgguidInterfaces, DWORD dwInterfaceCount,
                                              LPCBYTE_ pbAtr, LPCBYTE_ pbAtrMask, DWORD cbAtrLen)
{
    std::string name;
    if (!read_wide_to_utf8(szCardName, name)) return SCARD_E_INVALID_PARAMETER_;
    return introduce_card_type_impl(hContext, name, pguidPrimaryProvider, rgguidInterfaces,
                                    dwInterfaceCount, pbAtr, pbAtrMask, cbAtrLen);
}

static LONG forget_card_type_impl(SCARDCONTEXT_ hContext, const std::string &name)
{
    if (name.empty()) return SCARD_E_INVALID_PARAMETER_;
    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, false)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    auto it = g_card_types.find(name);
    if (it == g_card_types.end()) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_E_UNKNOWN_CARD_;
    }
    g_card_types.erase(it);
    pthread_mutex_unlock(&g_scard_lock);
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardForgetCardTypeA(SCARDCONTEXT_ hContext, LPCSTR szCardName)
{
    std::string name;
    if (!read_ansi_str(szCardName, name)) return SCARD_E_INVALID_PARAMETER_;
    return forget_card_type_impl(hContext, name);
}

static LONG WINAPI tt_SCardForgetCardTypeW(SCARDCONTEXT_ hContext, LPCWSTR szCardName)
{
    std::string name;
    if (!read_wide_to_utf8(szCardName, name)) return SCARD_E_INVALID_PARAMETER_;
    return forget_card_type_impl(hContext, name);
}

static LONG get_provider_id_impl(SCARDCONTEXT_ hContext, const std::string &card, GUID *pguid)
{
    if (card.empty() || !pguid || !tt_mem_writable(pguid, sizeof(GUID)))
        return SCARD_E_INVALID_PARAMETER_;
    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, true)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    auto it = g_card_types.find(card);
    if (it == g_card_types.end()) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_E_UNKNOWN_CARD_;
    }
    GUID g = it->second.primary_provider;
    pthread_mutex_unlock(&g_scard_lock);
    if (!tt_poke_copy(pguid, &g, sizeof(g))) return SCARD_E_INVALID_PARAMETER_;
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardGetProviderIdA(SCARDCONTEXT_ hContext, LPCSTR szCard, GUID *pguidProviderId)
{
    std::string card;
    if (!read_ansi_str(szCard, card)) return SCARD_E_INVALID_PARAMETER_;
    return get_provider_id_impl(hContext, card, pguidProviderId);
}

static LONG WINAPI tt_SCardGetProviderIdW(SCARDCONTEXT_ hContext, LPCWSTR szCard, GUID *pguidProviderId)
{
    std::string card;
    if (!read_wide_to_utf8(szCard, card)) return SCARD_E_INVALID_PARAMETER_;
    return get_provider_id_impl(hContext, card, pguidProviderId);
}

static LONG get_card_provider_name_impl(SCARDCONTEXT_ hContext, const std::string &card,
                                        DWORD dwProviderId, std::string &out)
{
    if (card.empty()) return SCARD_E_INVALID_PARAMETER_;
    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, true)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    auto it = g_card_types.find(card);
    if (it == g_card_types.end()) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_E_UNKNOWN_CARD_;
    }
    auto pit = it->second.provider_names.find(dwProviderId);
    if (pit == it->second.provider_names.end()) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_E_INVALID_VALUE_;
    }
    out = pit->second;
    pthread_mutex_unlock(&g_scard_lock);
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardGetCardTypeProviderNameA(SCARDCONTEXT_ hContext, LPCSTR szCardName,
                                                    DWORD dwProviderId, LPSTR szProvider,
                                                    LPDWORD pcchProvider)
{
    std::string card, prov;
    if (!read_ansi_str(szCardName, card)) return SCARD_E_INVALID_PARAMETER_;
    LONG r = get_card_provider_name_impl(hContext, card, dwProviderId, prov);
    if (r != SCARD_S_SUCCESS_) return r;
    return write_single_string_a(hContext, prov, szProvider, pcchProvider);
}

static LONG WINAPI tt_SCardGetCardTypeProviderNameW(SCARDCONTEXT_ hContext, LPCWSTR szCardName,
                                                    DWORD dwProviderId, LPWSTR szProvider,
                                                    LPDWORD pcchProvider)
{
    std::string card, prov;
    if (!read_wide_to_utf8(szCardName, card)) return SCARD_E_INVALID_PARAMETER_;
    LONG r = get_card_provider_name_impl(hContext, card, dwProviderId, prov);
    if (r != SCARD_S_SUCCESS_) return r;
    return write_single_string_w(hContext, prov, szProvider, pcchProvider);
}

static LONG set_card_provider_name_impl(SCARDCONTEXT_ hContext, const std::string &card,
                                        DWORD dwProviderId, const std::string &prov)
{
    if (card.empty() || prov.empty()) return SCARD_E_INVALID_PARAMETER_;
    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, false)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    auto it = g_card_types.find(card);
    if (it == g_card_types.end()) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_E_UNKNOWN_CARD_;
    }
    it->second.provider_names[dwProviderId] = prov;
    pthread_mutex_unlock(&g_scard_lock);
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardSetCardTypeProviderNameA(SCARDCONTEXT_ hContext, LPCSTR szCardName,
                                                    DWORD dwProviderId, LPCSTR szProvider)
{
    std::string card, prov;
    if (!read_ansi_str(szCardName, card) || !read_ansi_str(szProvider, prov))
        return SCARD_E_INVALID_PARAMETER_;
    return set_card_provider_name_impl(hContext, card, dwProviderId, prov);
}

static LONG WINAPI tt_SCardSetCardTypeProviderNameW(SCARDCONTEXT_ hContext, LPCWSTR szCardName,
                                                    DWORD dwProviderId, LPCWSTR szProvider)
{
    std::string card, prov;
    if (!read_wide_to_utf8(szCardName, card) || !read_wide_to_utf8(szProvider, prov))
        return SCARD_E_INVALID_PARAMETER_;
    return set_card_provider_name_impl(hContext, card, dwProviderId, prov);
}

template <class ReaderStateT>
static LONG locate_cards_impl(SCARDCONTEXT_ hContext, ReaderStateT *rgReaderStates,
                              DWORD cReaders, bool is_wide)
{
    if (cReaders == 0) {
        pthread_mutex_lock(&g_scard_lock);
        bool ok = context_valid_locked(hContext, false);
        LONG err = ok ? SCARD_S_SUCCESS_ : context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    if (!rgReaderStates) return SCARD_E_INVALID_PARAMETER_;
    size_t total = 0;
    if (__builtin_mul_overflow((size_t)cReaders, sizeof(ReaderStateT), &total) ||
        !tt_mem_writable(rgReaderStates, total))
        return SCARD_E_INVALID_PARAMETER_;

    std::unique_ptr<std::string[]> names(new (std::nothrow) std::string[cReaders]);
    std::unique_ptr<DWORD, decltype(&free)> ev_states((DWORD *)calloc(cReaders, sizeof(DWORD)), free);
    std::unique_ptr<uint8_t, decltype(&free)> ignored((uint8_t *)calloc(cReaders, 1), free);
    if (!names || !ev_states || !ignored) return SCARD_E_NO_MEMORY_;
    for (DWORD i = 0; i < cReaders; i++) {
        ReaderStateT rs {};
        if (!tt_peek_copy(&rs, &rgReaderStates[i], sizeof(rs))) return SCARD_E_INVALID_PARAMETER_;
        if (rs.dwCurrentState & SCARD_STATE_IGNORE_) {
            ignored.get()[i] = 1;
            continue;
        }
        bool ok = is_wide
            ? read_wide_to_utf8((LPCWSTR)rs.szReader, names[i])
            : read_ansi_str((LPCSTR)rs.szReader, names[i]);
        if (!ok) return SCARD_E_INVALID_PARAMETER_;
    }

    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, false)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    for (DWORD i = 0; i < cReaders; i++) {
        if (ignored.get()[i]) {
            ev_states.get()[i] = SCARD_STATE_IGNORE_;
            continue;
        }
        ev_states.get()[i] = g_readers.count(names[i]) ? SCARD_STATE_EMPTY_ : SCARD_STATE_UNKNOWN_;
    }
    pthread_mutex_unlock(&g_scard_lock);
    for (DWORD i = 0; i < cReaders; i++) {
        if (!tt_poke(&rgReaderStates[i].dwEventState, ev_states.get()[i])) return SCARD_E_INVALID_PARAMETER_;
        if (!ignored.get()[i] && !tt_poke(&rgReaderStates[i].cbAtr, (DWORD)0)) return SCARD_E_INVALID_PARAMETER_;
    }
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardLocateCardsA(SCARDCONTEXT_ hContext, LPCSTR mszCards,
                                        SCARD_READERSTATEA_ *rgReaderStates, DWORD cReaders)
{
    std::vector<std::string> cards;
    if (mszCards && !read_multi_ansi(mszCards, cards)) return SCARD_E_INVALID_PARAMETER_;
    return locate_cards_impl(hContext, rgReaderStates, cReaders, false);
}

static LONG WINAPI tt_SCardLocateCardsW(SCARDCONTEXT_ hContext, LPCWSTR mszCards,
                                        SCARD_READERSTATEW_ *rgReaderStates, DWORD cReaders)
{
    std::vector<std::string> cards;
    if (mszCards && !read_multi_wide(mszCards, cards)) return SCARD_E_INVALID_PARAMETER_;
    return locate_cards_impl(hContext, rgReaderStates, cReaders, true);
}

static LONG WINAPI tt_SCardLocateCardsByATRA(SCARDCONTEXT_ hContext, SCARD_ATRMASK_ *rgAtrMasks,
                                             DWORD cAtrs, SCARD_READERSTATEA_ *rgReaderStates,
                                             DWORD cReaders)
{
    if (cAtrs > 0) {
        size_t bytes = 0;
        if (!rgAtrMasks || __builtin_mul_overflow((size_t)cAtrs, sizeof(SCARD_ATRMASK_), &bytes) ||
            !tt_mem_readable(rgAtrMasks, bytes))
            return SCARD_E_INVALID_PARAMETER_;
    }
    return locate_cards_impl(hContext, rgReaderStates, cReaders, false);
}

static LONG WINAPI tt_SCardLocateCardsByATRW(SCARDCONTEXT_ hContext, SCARD_ATRMASK_ *rgAtrMasks,
                                             DWORD cAtrs, SCARD_READERSTATEW_ *rgReaderStates,
                                             DWORD cReaders)
{
    if (cAtrs > 0) {
        size_t bytes = 0;
        if (!rgAtrMasks || __builtin_mul_overflow((size_t)cAtrs, sizeof(SCARD_ATRMASK_), &bytes) ||
            !tt_mem_readable(rgAtrMasks, bytes))
            return SCARD_E_INVALID_PARAMETER_;
    }
    return locate_cards_impl(hContext, rgReaderStates, cReaders, true);
}

static LONG get_device_type_id_impl(SCARDCONTEXT_ hContext, const std::string &reader, LPDWORD pdwType)
{
    if (reader.empty() || !pdwType || !tt_mem_writable(pdwType, sizeof(DWORD)))
        return SCARD_E_INVALID_PARAMETER_;
    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, true)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    if (!g_readers.count(reader)) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_E_UNKNOWN_READER_;
    }
    pthread_mutex_unlock(&g_scard_lock);
    if (!tt_poke(pdwType, (DWORD)SCARD_READER_TYPE_USB_)) return SCARD_E_INVALID_PARAMETER_;
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardGetDeviceTypeIdA(SCARDCONTEXT_ hContext, LPCSTR szReaderName, LPDWORD pdwDeviceTypeId)
{
    std::string r;
    if (!read_ansi_str(szReaderName, r)) return SCARD_E_INVALID_PARAMETER_;
    return get_device_type_id_impl(hContext, r, pdwDeviceTypeId);
}

static LONG WINAPI tt_SCardGetDeviceTypeIdW(SCARDCONTEXT_ hContext, LPCWSTR szReaderName, LPDWORD pdwDeviceTypeId)
{
    std::string r;
    if (!read_wide_to_utf8(szReaderName, r)) return SCARD_E_INVALID_PARAMETER_;
    return get_device_type_id_impl(hContext, r, pdwDeviceTypeId);
}

static LONG get_reader_dev_inst_impl(SCARDCONTEXT_ hContext, const std::string &reader, std::string &dev)
{
    if (reader.empty()) return SCARD_E_INVALID_PARAMETER_;
    unsigned long pctx = 0;
    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, false)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    auto it = g_readers.find(reader);
    if (it != g_readers.end()) {
        dev = it->second.device_name;
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_S_SUCCESS_;
    }
    if (hContext) {
        auto cit = g_contexts.find(hContext);
        if (cit != g_contexts.end() && cit->second) pctx = cit->second->pcsc_ctx;
    }
    pthread_mutex_unlock(&g_scard_lock);

    /* Query host pcscd via libpcsclite.so.1 when available */
    const PcscBridge &pb = pcsc_bridge();
    if (pb.ready()) {
        unsigned long own_ctx = 0;
        if (!pctx) {
            if (pb.establish(SCARD_SCOPE_SYSTEM_, nullptr, nullptr, &own_ctx) == 0) pctx = own_ctx;
        }
        if (pctx) {
            unsigned long pcard = 0, proto = 0;
            if (pb.connect(pctx, reader.c_str(), SCARD_SHARE_DIRECT_, 0, &pcard, &proto) == 0) {
                char abuf[512] = {};
                unsigned long alen = sizeof(abuf) - 1;
                if (pb.get_attrib(pcard, 0x7FFF0004ul /* SCARD_ATTR_DEVICE_SYSTEM_NAME_A */, (BYTE *)abuf, &alen) == 0 && alen > 0) {
                    size_t n = strnlen(abuf, alen);
                    dev.assign(abuf, n);
                } else {
                    dev = reader;
                }
                pb.disconnect(pcard, SCARD_LEAVE_CARD_);
                if (own_ctx) pb.release(own_ctx);
                return SCARD_S_SUCCESS_;
            }
            if (own_ctx) pb.release(own_ctx);
        }
    }
    return SCARD_E_UNKNOWN_READER_;
}

static LONG WINAPI tt_SCardGetReaderDeviceInstanceIdA(SCARDCONTEXT_ hContext, LPCSTR szReaderName,
                                                      LPSTR szDeviceInstanceId, LPDWORD pcchDeviceInstanceId)
{
    std::string r, dev;
    if (!read_ansi_str(szReaderName, r)) return SCARD_E_INVALID_PARAMETER_;
    LONG rc = get_reader_dev_inst_impl(hContext, r, dev);
    if (rc != SCARD_S_SUCCESS_) return rc;
    return write_single_string_a(hContext, dev, szDeviceInstanceId, pcchDeviceInstanceId);
}

static LONG WINAPI tt_SCardGetReaderDeviceInstanceIdW(SCARDCONTEXT_ hContext, LPCWSTR szReaderName,
                                                      LPWSTR szDeviceInstanceId, LPDWORD pcchDeviceInstanceId)
{
    std::string r, dev;
    if (!read_wide_to_utf8(szReaderName, r)) return SCARD_E_INVALID_PARAMETER_;
    LONG rc = get_reader_dev_inst_impl(hContext, r, dev);
    if (rc != SCARD_S_SUCCESS_) return rc;
    return write_single_string_w(hContext, dev, szDeviceInstanceId, pcchDeviceInstanceId);
}

static LONG WINAPI tt_SCardAudit(SCARDCONTEXT_ hContext, DWORD dwEvent)
{
    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    bool ok = context_valid_locked(hContext, false);
    LONG err = ok ? SCARD_S_SUCCESS_ : context_invalid_err_locked(hContext);
    pthread_mutex_unlock(&g_scard_lock);
    if (!ok) return err;
    if (dwEvent > 1u) return SCARD_E_INVALID_PARAMETER_;
    return SCARD_S_SUCCESS_;
}

static LONG get_reader_icon_impl(SCARDCONTEXT_ hContext, const std::string &reader, BYTE *pbIcon, LPDWORD pcbIcon)
{
    if (reader.empty() || !pcbIcon || !tt_mem_writable(pcbIcon, sizeof(DWORD)))
        return SCARD_E_INVALID_PARAMETER_;
    (void)pbIcon;
    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, true)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    bool found = (g_readers.find(reader) != g_readers.end());
    pthread_mutex_unlock(&g_scard_lock);
    return found ? SCARD_E_UNSUPPORTED_FEATURE_ : SCARD_E_UNKNOWN_READER_;
}

static LONG WINAPI tt_SCardGetReaderIconA(SCARDCONTEXT_ hContext, LPCSTR szReaderName, BYTE *pbIcon, LPDWORD pcbIcon)
{
    std::string r;
    if (!read_ansi_str(szReaderName, r)) return SCARD_E_INVALID_PARAMETER_;
    return get_reader_icon_impl(hContext, r, pbIcon, pcbIcon);
}

static LONG WINAPI tt_SCardGetReaderIconW(SCARDCONTEXT_ hContext, LPCWSTR szReaderName, BYTE *pbIcon, LPDWORD pcbIcon)
{
    std::string r;
    if (!read_wide_to_utf8(szReaderName, r)) return SCARD_E_INVALID_PARAMETER_;
    return get_reader_icon_impl(hContext, r, pbIcon, pcbIcon);
}

static LONG list_readers_by_dev_impl(SCARDCONTEXT_ hContext, const std::string &dev_id, std::vector<std::string> &out)
{
    if (dev_id.empty()) return SCARD_E_INVALID_PARAMETER_;
    pthread_mutex_lock(&g_scard_lock);
    ensure_db_locked();
    if (!context_valid_locked(hContext, true)) {
        LONG err = context_invalid_err_locked(hContext);
        pthread_mutex_unlock(&g_scard_lock);
        return err;
    }
    for (const auto &kv : g_readers) {
        if (strcasecmp(kv.second.device_name.c_str(), dev_id.c_str()) == 0)
            out.push_back(kv.first);
    }
    pthread_mutex_unlock(&g_scard_lock);
    return out.empty() ? SCARD_E_NO_READERS_AVAILABLE_ : SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardListReadersWithDeviceInstanceIdA(SCARDCONTEXT_ hContext, LPCSTR szDeviceInstanceId,
                                                            LPSTR mszReaders, LPDWORD pcchReaders)
{
    std::string dev;
    if (!read_ansi_str(szDeviceInstanceId, dev)) return SCARD_E_INVALID_PARAMETER_;
    std::vector<std::string> readers;
    LONG rc = list_readers_by_dev_impl(hContext, dev, readers);
    if (rc != SCARD_S_SUCCESS_) return rc;
    return write_multi_string_a(hContext, readers, mszReaders, pcchReaders);
}

static LONG WINAPI tt_SCardListReadersWithDeviceInstanceIdW(SCARDCONTEXT_ hContext, LPCWSTR szDeviceInstanceId,
                                                            LPWSTR mszReaders, LPDWORD pcchReaders)
{
    std::string dev;
    if (!read_wide_to_utf8(szDeviceInstanceId, dev)) return SCARD_E_INVALID_PARAMETER_;
    std::vector<std::string> readers;
    LONG rc = list_readers_by_dev_impl(hContext, dev, readers);
    if (rc != SCARD_S_SUCCESS_) return rc;
    return write_multi_string_w(hContext, readers, mszReaders, pcchReaders);
}

static LONG WINAPI tt_SCardGetStatusChangeA(SCARDCONTEXT_ hContext, DWORD dwTimeout,
                                            SCARD_READERSTATEA_ *rgReaderStates, DWORD cReaders)
{
    return get_status_change_impl(hContext, dwTimeout, rgReaderStates, cReaders, false);
}

static LONG WINAPI tt_SCardGetStatusChangeW(SCARDCONTEXT_ hContext, DWORD dwTimeout,
                                            SCARD_READERSTATEW_ *rgReaderStates, DWORD cReaders)
{
    return get_status_change_impl(hContext, dwTimeout, rgReaderStates, cReaders, true);
}

static LONG WINAPI tt_SCardConnectA(SCARDCONTEXT_ hContext, LPCSTR szReader, DWORD dwShareMode,
                                    DWORD dwPreferredProtocols, SCARDHANDLE_ *phCard,
                                    LPDWORD pdwActiveProtocol)
{
    std::string r;
    if (!read_ansi_str(szReader, r)) return SCARD_E_INVALID_PARAMETER_;
    return connect_impl(hContext, r, dwShareMode, dwPreferredProtocols, phCard, pdwActiveProtocol);
}

static LONG WINAPI tt_SCardConnectW(SCARDCONTEXT_ hContext, LPCWSTR szReader, DWORD dwShareMode,
                                    DWORD dwPreferredProtocols, SCARDHANDLE_ *phCard,
                                    LPDWORD pdwActiveProtocol)
{
    std::string r;
    if (!read_wide_to_utf8(szReader, r)) return SCARD_E_INVALID_PARAMETER_;
    return connect_impl(hContext, r, dwShareMode, dwPreferredProtocols, phCard, pdwActiveProtocol);
}

static LONG WINAPI tt_SCardReconnect(SCARDHANDLE_ hCard, DWORD dwShareMode, DWORD dwPreferredProtocols,
                                     DWORD dwInitialization, LPDWORD pdwActiveProtocol)
{
    bool prot_ok = !pdwActiveProtocol || tt_mem_writable(pdwActiveProtocol, sizeof(DWORD));
    pthread_mutex_lock(&g_scard_lock);
    auto it = g_cards.find(hCard);
    if (it == g_cards.end()) {
        pthread_mutex_unlock(&g_scard_lock);
        return ERROR_INVALID_HANDLE;
    }
    if (dwShareMode != SCARD_SHARE_EXCLUSIVE_ && dwShareMode != SCARD_SHARE_SHARED_ &&
        dwShareMode != SCARD_SHARE_DIRECT_) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_E_INVALID_VALUE_;
    }
    if (dwInitialization > SCARD_EJECT_CARD_) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_E_INVALID_VALUE_;
    }
    if (!prot_ok) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_E_INVALID_PARAMETER_;
    }
    if (dwShareMode != SCARD_SHARE_DIRECT_) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_E_NO_SMARTCARD_;
    }
    it->second->share_mode = dwShareMode;
    it->second->active_protocol = SCARD_PROTOCOL_UNDEFINED_;
    (void)dwPreferredProtocols;
    pthread_mutex_unlock(&g_scard_lock);
    if (pdwActiveProtocol && !tt_poke(pdwActiveProtocol, (DWORD)SCARD_PROTOCOL_UNDEFINED_))
        return SCARD_E_INVALID_PARAMETER_;
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardDisconnect(SCARDHANDLE_ hCard, DWORD dwDisposition)
{
    CardHandleObj *card = nullptr;
    pthread_mutex_lock(&g_scard_lock);
    auto it = g_cards.find(hCard);
    if (it == g_cards.end()) {
        pthread_mutex_unlock(&g_scard_lock);
        return ERROR_INVALID_HANDLE;
    }
    if (dwDisposition > SCARD_EJECT_CARD_) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_E_INVALID_VALUE_;
    }
    card = it->second;
    g_cards.erase(it);
    pthread_mutex_unlock(&g_scard_lock);
    if (card->pcsc_card && pcsc_bridge().ready()) pcsc_bridge().disconnect(card->pcsc_card, dwDisposition);
    delete card;
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardBeginTransaction(SCARDHANDLE_ hCard)
{
    pthread_mutex_lock(&g_scard_lock);
    auto it = g_cards.find(hCard);
    if (it == g_cards.end()) {
        pthread_mutex_unlock(&g_scard_lock);
        return ERROR_INVALID_HANDLE;
    }
    it->second->in_transaction = true;
    pthread_mutex_unlock(&g_scard_lock);
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardEndTransaction(SCARDHANDLE_ hCard, DWORD dwDisposition)
{
    pthread_mutex_lock(&g_scard_lock);
    auto it = g_cards.find(hCard);
    if (it == g_cards.end()) {
        pthread_mutex_unlock(&g_scard_lock);
        return ERROR_INVALID_HANDLE;
    }
    if (dwDisposition > SCARD_EJECT_CARD_) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_E_INVALID_VALUE_;
    }
    if (!it->second->in_transaction) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_E_NOT_TRANSACTED_;
    }
    it->second->in_transaction = false;
    pthread_mutex_unlock(&g_scard_lock);
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardCancelTransaction(SCARDHANDLE_ hCard)
{
    pthread_mutex_lock(&g_scard_lock);
    auto it = g_cards.find(hCard);
    if (it == g_cards.end()) {
        pthread_mutex_unlock(&g_scard_lock);
        return ERROR_INVALID_HANDLE;
    }
    it->second->in_transaction = false;
    pthread_mutex_unlock(&g_scard_lock);
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardState(SCARDHANDLE_ hCard, LPDWORD pdwState, LPDWORD pdwProtocol,
                                 BYTE *pbAtr, LPDWORD pcbAtrLen)
{
    pthread_mutex_lock(&g_scard_lock);
    auto it = g_cards.find(hCard);
    if (it == g_cards.end()) {
        pthread_mutex_unlock(&g_scard_lock);
        return ERROR_INVALID_HANDLE;
    }
    DWORD proto = it->second->active_protocol;
    pthread_mutex_unlock(&g_scard_lock);

    if (pdwState && !tt_mem_writable(pdwState, sizeof(DWORD))) return SCARD_E_INVALID_PARAMETER_;
    if (pdwProtocol && !tt_mem_writable(pdwProtocol, sizeof(DWORD))) return SCARD_E_INVALID_PARAMETER_;
    if (pcbAtrLen && !tt_mem_writable(pcbAtrLen, sizeof(DWORD))) return SCARD_E_INVALID_PARAMETER_;
    (void)pbAtr;

    if (pdwState) *pdwState = SCARD_ABSENT_;
    if (pdwProtocol) *pdwProtocol = proto;
    if (pcbAtrLen) *pcbAtrLen = 0;
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardStatusA(SCARDHANDLE_ hCard, LPSTR szReaderName, LPDWORD pcchReaderLen,
                                   LPDWORD pdwState, LPDWORD pdwProtocol, BYTE *pbAtr, LPDWORD pcbAtrLen)
{
    std::string reader;
    SCARDCONTEXT_ ctx = 0;
    DWORD proto = 0;
    pthread_mutex_lock(&g_scard_lock);
    auto it = g_cards.find(hCard);
    if (it == g_cards.end()) {
        pthread_mutex_unlock(&g_scard_lock);
        return ERROR_INVALID_HANDLE;
    }
    reader = it->second->reader;
    ctx = it->second->ctx;
    proto = it->second->active_protocol;
    pthread_mutex_unlock(&g_scard_lock);

    if (szReaderName && !pcchReaderLen) return SCARD_E_INVALID_PARAMETER_;
    if (pbAtr && !pcbAtrLen) return SCARD_E_INVALID_PARAMETER_;
    if (pdwState && !tt_mem_writable(pdwState, sizeof(DWORD))) return SCARD_E_INVALID_PARAMETER_;
    if (pdwProtocol && !tt_mem_writable(pdwProtocol, sizeof(DWORD))) return SCARD_E_INVALID_PARAMETER_;
    if (pcbAtrLen && !tt_mem_writable(pcbAtrLen, sizeof(DWORD))) return SCARD_E_INVALID_PARAMETER_;
    (void)pbAtr;

    if (pcchReaderLen) {
        std::vector<std::string> items = { reader };
        LONG r = write_multi_string_a(ctx, items, szReaderName, pcchReaderLen);
        if (r != SCARD_S_SUCCESS_) return r;
    }
    if (pdwState) *pdwState = SCARD_ABSENT_;
    if (pdwProtocol) *pdwProtocol = proto;
    if (pcbAtrLen) *pcbAtrLen = 0;
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardStatusW(SCARDHANDLE_ hCard, LPWSTR szReaderName, LPDWORD pcchReaderLen,
                                   LPDWORD pdwState, LPDWORD pdwProtocol, BYTE *pbAtr, LPDWORD pcbAtrLen)
{
    std::string reader;
    SCARDCONTEXT_ ctx = 0;
    DWORD proto = 0;
    pthread_mutex_lock(&g_scard_lock);
    auto it = g_cards.find(hCard);
    if (it == g_cards.end()) {
        pthread_mutex_unlock(&g_scard_lock);
        return ERROR_INVALID_HANDLE;
    }
    reader = it->second->reader;
    ctx = it->second->ctx;
    proto = it->second->active_protocol;
    pthread_mutex_unlock(&g_scard_lock);

    if (szReaderName && !pcchReaderLen) return SCARD_E_INVALID_PARAMETER_;
    if (pbAtr && !pcbAtrLen) return SCARD_E_INVALID_PARAMETER_;
    if (pdwState && !tt_mem_writable(pdwState, sizeof(DWORD))) return SCARD_E_INVALID_PARAMETER_;
    if (pdwProtocol && !tt_mem_writable(pdwProtocol, sizeof(DWORD))) return SCARD_E_INVALID_PARAMETER_;
    if (pcbAtrLen && !tt_mem_writable(pcbAtrLen, sizeof(DWORD))) return SCARD_E_INVALID_PARAMETER_;
    (void)pbAtr;

    if (pcchReaderLen) {
        std::vector<std::string> items = { reader };
        LONG r = write_multi_string_w(ctx, items, szReaderName, pcchReaderLen);
        if (r != SCARD_S_SUCCESS_) return r;
    }
    if (pdwState) *pdwState = SCARD_ABSENT_;
    if (pdwProtocol) *pdwProtocol = proto;
    if (pcbAtrLen) *pcbAtrLen = 0;
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardTransmit(SCARDHANDLE_ hCard, const SCARD_IO_REQUEST_ *pioSendPci,
                                    LPCBYTE_ pbSendBuffer, DWORD cbSendLength,
                                    SCARD_IO_REQUEST_ *pioRecvPci, BYTE *pbRecvBuffer,
                                    LPDWORD pcbRecvLength)
{
    pthread_mutex_lock(&g_scard_lock);
    bool valid = g_cards.count(hCard) != 0;
    pthread_mutex_unlock(&g_scard_lock);
    if (!valid) return ERROR_INVALID_HANDLE;

    if (!pioSendPci || !tt_mem_readable(pioSendPci, sizeof(SCARD_IO_REQUEST_)))
        return SCARD_E_INVALID_PARAMETER_;
    if (cbSendLength > 0 && (!pbSendBuffer || !tt_mem_readable(pbSendBuffer, cbSendLength)))
        return SCARD_E_INVALID_PARAMETER_;
    if (!pcbRecvLength || !tt_mem_writable(pcbRecvLength, sizeof(DWORD)))
        return SCARD_E_INVALID_PARAMETER_;
    if (pioRecvPci && !tt_mem_writable(pioRecvPci, sizeof(SCARD_IO_REQUEST_)))
        return SCARD_E_INVALID_PARAMETER_;
    (void)pbRecvBuffer;

    pthread_mutex_lock(&g_scard_lock);
    auto it = g_cards.find(hCard);
    if (it == g_cards.end()) {
        pthread_mutex_unlock(&g_scard_lock);
        return ERROR_INVALID_HANDLE;
    }
    if (it->second->active_protocol == SCARD_PROTOCOL_UNDEFINED_) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_E_NO_SMARTCARD_;
    }
    it->second->transmit_count++;
    pthread_mutex_unlock(&g_scard_lock);
    return SCARD_E_NO_SMARTCARD_;
}

static LONG WINAPI tt_SCardControl(SCARDHANDLE_ hCard, DWORD dwControlCode,
                                   const void *lpInBuffer, DWORD nInBufferSize,
                                   void *lpOutBuffer, DWORD nOutBufferSize,
                                   LPDWORD lpBytesReturned)
{
    unsigned long pcard = 0;
    bool valid = false;
    pthread_mutex_lock(&g_scard_lock);
    auto it = g_cards.find(hCard);
    if (it != g_cards.end()) {
        valid = true;
        pcard = it->second->pcsc_card;
    }
    pthread_mutex_unlock(&g_scard_lock);
    if (!valid) return ERROR_INVALID_HANDLE;

    if (nInBufferSize > 0 && (!lpInBuffer || !tt_mem_readable(lpInBuffer, nInBufferSize)))
        return SCARD_E_INVALID_PARAMETER_;
    if (nOutBufferSize > 0 && (!lpOutBuffer || !tt_mem_writable(lpOutBuffer, nOutBufferSize)))
        return SCARD_E_INVALID_PARAMETER_;
    if (!lpBytesReturned || !tt_mem_writable(lpBytesReturned, sizeof(DWORD)))
        return SCARD_E_INVALID_PARAMETER_;
    *lpBytesReturned = 0;

    if (pcard && pcsc_bridge().ready()) {
        std::vector<BYTE> in_copy, out_buf;
        if (nInBufferSize > 0) {
            if (!tt::try_vec_grow(in_copy, nInBufferSize)) return SCARD_E_NO_MEMORY_;
            in_copy.resize(nInBufferSize);
            if (!tt_peek_copy(in_copy.data(), lpInBuffer, nInBufferSize)) return SCARD_E_INVALID_PARAMETER_;
        }
        if (nOutBufferSize > 0) {
            if (!tt::try_vec_grow(out_buf, nOutBufferSize)) return SCARD_E_NO_MEMORY_;
            out_buf.resize(nOutBufferSize);
        }
        unsigned long ret_len = 0;
        long rc = pcsc_bridge().control(pcard, win_ctl_to_pcsc(dwControlCode),
                                        in_copy.empty() ? nullptr : in_copy.data(), nInBufferSize,
                                        out_buf.empty() ? nullptr : out_buf.data(), nOutBufferSize, &ret_len);
        DWORD out_n = (DWORD)std::min<unsigned long>(ret_len, nOutBufferSize);
        if (rc == 0 && out_n > 0 && !tt_poke_copy(lpOutBuffer, out_buf.data(), out_n))
            return SCARD_E_INVALID_PARAMETER_;
        *lpBytesReturned = (DWORD)ret_len;
        return (LONG)(uint32_t)rc;
    }

    /* Virtual direct-connected reader handle (no host pcscd) */
    if (dwControlCode == 0x00313520u /* CM_IOCTL_GET_FEATURE_REQUEST */ ||
        dwControlCode == 0x42000D48u /* pcsclite SCARD_CTL_CODE(3400) */) {
        *lpBytesReturned = 0;
        return SCARD_S_SUCCESS_;
    }
    if (dwControlCode == 0x00310008u /* IOCTL_SMARTCARD_GET_ATTRIBUTE */) {
        if (nInBufferSize != sizeof(DWORD)) return SCARD_E_INVALID_PARAMETER_;
        DWORD attr_id = 0;
        if (!tt_peek_copy(&attr_id, lpInBuffer, sizeof(attr_id))) return SCARD_E_INVALID_PARAMETER_;
        std::vector<BYTE> val;
        bool found = false;
        pthread_mutex_lock(&g_scard_lock);
        auto cit = g_cards.find(hCard);
        if (cit != g_cards.end()) {
            auto ait = cit->second->attribs.find(attr_id);
            if (ait != cit->second->attribs.end()) { val = ait->second; found = true; }
        }
        pthread_mutex_unlock(&g_scard_lock);
        if (!found) return SCARD_E_UNSUPPORTED_FEATURE_;
        if (nOutBufferSize < val.size()) {
            *lpBytesReturned = (DWORD)val.size();
            return SCARD_E_INSUFFICIENT_BUFFER_;
        }
        if (!val.empty() && !tt_poke_copy(lpOutBuffer, val.data(), val.size()))
            return SCARD_E_INVALID_PARAMETER_;
        *lpBytesReturned = (DWORD)val.size();
        return SCARD_S_SUCCESS_;
    }
    return SCARD_E_UNSUPPORTED_FEATURE_;
}

static LONG WINAPI tt_SCardGetAttrib(SCARDHANDLE_ hCard, DWORD dwAttrId, BYTE *pbAttr, LPDWORD pcbAttrLen)
{
    bool len_ok = pcbAttrLen && tt_mem_writable(pcbAttrLen, sizeof(DWORD));
    std::vector<BYTE> val;
    SCARDCONTEXT_ ctx = 0;
    pthread_mutex_lock(&g_scard_lock);
    auto it = g_cards.find(hCard);
    if (it == g_cards.end()) {
        pthread_mutex_unlock(&g_scard_lock);
        return ERROR_INVALID_HANDLE;
    }
    if (!len_ok) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_E_INVALID_PARAMETER_;
    }
    ctx = it->second->ctx;
    auto ait = it->second->attribs.find(dwAttrId);
    if (ait == it->second->attribs.end()) {
        pthread_mutex_unlock(&g_scard_lock);
        return SCARD_E_UNSUPPORTED_FEATURE_;
    }
    val = ait->second;
    pthread_mutex_unlock(&g_scard_lock);

    DWORD needed = (DWORD)val.size();
    if (!pbAttr) {
        *pcbAttrLen = needed;
        return SCARD_S_SUCCESS_;
    }
    if (*pcbAttrLen == SCARD_AUTOALLOCATE_) {
        if (!tt_mem_writable(pbAttr, sizeof(void *))) return SCARD_E_INVALID_PARAMETER_;
        pthread_mutex_lock(&g_scard_lock);
        void *mem = scard_auto_alloc_locked(ctx, needed);
        pthread_mutex_unlock(&g_scard_lock);
        if (!mem) return SCARD_E_NO_MEMORY_;
        if (needed) memcpy(mem, val.data(), needed);
        memcpy(pbAttr, &mem, sizeof(void *));
        *pcbAttrLen = needed;
        return SCARD_S_SUCCESS_;
    }
    if (*pcbAttrLen < needed) {
        *pcbAttrLen = needed;
        return SCARD_E_INSUFFICIENT_BUFFER_;
    }
    if (needed) {
        if (!tt_mem_writable(pbAttr, needed)) return SCARD_E_INVALID_PARAMETER_;
        memcpy(pbAttr, val.data(), needed);
    }
    *pcbAttrLen = needed;
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardSetAttrib(SCARDHANDLE_ hCard, DWORD dwAttrId, LPCBYTE_ pbAttr, DWORD cbAttrLen)
{
    std::vector<BYTE> v;
    LONG attr_err = SCARD_S_SUCCESS_;
    if (cbAttrLen > 0) {
        if (!pbAttr || !tt_mem_readable(pbAttr, cbAttrLen)) {
            attr_err = SCARD_E_INVALID_PARAMETER_;
        } else if (!tt::try_alloc_probe(cbAttrLen)) {
            attr_err = SCARD_E_NO_MEMORY_;
        } else {
            v.resize(cbAttrLen);
            if (!tt_peek_copy(v.data(), pbAttr, cbAttrLen)) attr_err = SCARD_E_INVALID_PARAMETER_;
        }
    }
    pthread_mutex_lock(&g_scard_lock);
    auto it = g_cards.find(hCard);
    if (it == g_cards.end()) {
        pthread_mutex_unlock(&g_scard_lock);
        return ERROR_INVALID_HANDLE;
    }
    if (attr_err != SCARD_S_SUCCESS_) {
        pthread_mutex_unlock(&g_scard_lock);
        return attr_err;
    }
    it->second->attribs[dwAttrId] = std::move(v);
    pthread_mutex_unlock(&g_scard_lock);
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardGetTransmitCount(SCARDHANDLE_ hCard, LPDWORD pcTransmitCount)
{
    pthread_mutex_lock(&g_scard_lock);
    auto it = g_cards.find(hCard);
    if (it == g_cards.end()) {
        pthread_mutex_unlock(&g_scard_lock);
        return ERROR_INVALID_HANDLE;
    }
    DWORD count = it->second->transmit_count;
    pthread_mutex_unlock(&g_scard_lock);
    if (!pcTransmitCount || !tt_mem_writable(pcTransmitCount, sizeof(DWORD)) ||
        !tt_poke(pcTransmitCount, count))
        return SCARD_E_INVALID_PARAMETER_;
    return SCARD_S_SUCCESS_;
}

static LONG WINAPI tt_SCardReadCacheA(SCARDCONTEXT_ hContext, GUID *CardIdentifier,
                                      DWORD FreshnessCounter, LPSTR LookupName,
                                      BYTE *Data, DWORD *DataLen)
{
    std::string name;
    if (!read_ansi_str(LookupName, name)) return SCARD_E_INVALID_PARAMETER_;
    return read_cache_impl(hContext, CardIdentifier, FreshnessCounter, name, Data, DataLen);
}

static LONG WINAPI tt_SCardReadCacheW(SCARDCONTEXT_ hContext, GUID *CardIdentifier,
                                      DWORD FreshnessCounter, LPWSTR LookupName,
                                      BYTE *Data, DWORD *DataLen)
{
    std::string name;
    if (!read_wide_to_utf8(LookupName, name)) return SCARD_E_INVALID_PARAMETER_;
    return read_cache_impl(hContext, CardIdentifier, FreshnessCounter, name, Data, DataLen);
}

static LONG WINAPI tt_SCardWriteCacheA(SCARDCONTEXT_ hContext, GUID *CardIdentifier,
                                       DWORD FreshnessCounter, LPSTR LookupName,
                                       BYTE *Data, DWORD DataLen)
{
    std::string name;
    if (!read_ansi_str(LookupName, name)) return SCARD_E_INVALID_PARAMETER_;
    return write_cache_impl(hContext, CardIdentifier, FreshnessCounter, name, Data, DataLen);
}

static LONG WINAPI tt_SCardWriteCacheW(SCARDCONTEXT_ hContext, GUID *CardIdentifier,
                                       DWORD FreshnessCounter, LPWSTR LookupName,
                                       BYTE *Data, DWORD DataLen)
{
    std::string name;
    if (!read_wide_to_utf8(LookupName, name)) return SCARD_E_INVALID_PARAMETER_;
    return write_cache_impl(hContext, CardIdentifier, FreshnessCounter, name, Data, DataLen);
}

struct SP_DEVINFO_DATA_SC_ {
    DWORD     cbSize;
    GUID      ClassGuid;
    DWORD     DevInst;
    ULONG_PTR Reserved;
};
static_assert(sizeof(SP_DEVINFO_DATA_SC_) == (sizeof(void *) == 8 ? 32 : 28), "SP_DEVINFO_DATA ABI");

static DWORD WINAPI tt_ClassInstall32(DWORD InstallFunction, void *DeviceInfoSet, void *DeviceInfoData)
{
    constexpr DWORD ERR_DI_DO_DEFAULT_         = 0xE000020Eu;
    constexpr DWORD ERR_INVALID_USER_BUFFER_   = 1784u;

    if (!DeviceInfoSet || DeviceInfoSet == INVALID_HANDLE_VALUE)
        return ERROR_INVALID_HANDLE;
    if (InstallFunction == 0)
        return ERROR_INVALID_PARAMETER;
    if (DeviceInfoData) {
        if (!tt_mem_readable(DeviceInfoData, sizeof(SP_DEVINFO_DATA_SC_)))
            return ERR_INVALID_USER_BUFFER_;
        SP_DEVINFO_DATA_SC_ did{};
        memcpy(&did, DeviceInfoData, sizeof(did));
        if (did.cbSize != sizeof(SP_DEVINFO_DATA_SC_))
            return ERROR_INVALID_PARAMETER;
    }
    return ERR_DI_DO_DEFAULT_;   /* whatever the DIF_ function: the default action of setupapi does it */
}

/* ---- scarddlg.dll (smart card selection dialogs) ---- */

static WINAPI LONG tt_GetOpenCardNameA(void *ocn)
{
    if (!ocn || !tt_mem_readable(ocn, 4)) return SCARD_E_INVALID_PARAMETER_;
    return SCARD_E_CANCELLED_;
}
static WINAPI LONG tt_GetOpenCardNameW(void *ocn)
{
    if (!ocn || !tt_mem_readable(ocn, 4)) return SCARD_E_INVALID_PARAMETER_;
    return SCARD_E_CANCELLED_;
}
static WINAPI LONG tt_SCardUIDlgSelectCardA(void *ocn)
{
    if (!ocn || !tt_mem_readable(ocn, 4)) return SCARD_E_INVALID_PARAMETER_;
    return SCARD_E_CANCELLED_;
}
static WINAPI LONG tt_SCardUIDlgSelectCardW(void *ocn)
{
    if (!ocn || !tt_mem_readable(ocn, 4)) return SCARD_E_INVALID_PARAMETER_;
    return SCARD_E_CANCELLED_;
}
static WINAPI LONG tt_SCardDlgExtendedError(void)
{
    return 0;
}

TT_EXPORTS("scarddlg", scarddlg,
    TT_X(GetOpenCardNameA),
    TT_X(GetOpenCardNameW),
    TT_X(SCardDlgExtendedError),
    TT_X(SCardUIDlgSelectCardA),
    TT_X(SCardUIDlgSelectCardW))

TT_EXPORTS("winscard", winscard,
    TT_X(ClassInstall32),
    TT_X(SCardAccessNewReaderEvent),
    TT_X(SCardAccessStartedEvent),
    TT_X(SCardAddReaderToGroupA),
    TT_X(SCardAddReaderToGroupW),
    TT_X(SCardBeginTransaction),
    TT_X(SCardCancel),
    TT_X(SCardCancelTransaction),
    TT_X(SCardConnectA),
    TT_X(SCardConnectW),
    TT_X(SCardControl),
    TT_X(SCardDisconnect),
    TT_X(SCardEndTransaction),
    TT_X(SCardEstablishContext),
    TT_X(SCardForgetCardTypeA),
    TT_X(SCardForgetCardTypeW),
    TT_X(SCardForgetReaderA),
    TT_X(SCardForgetReaderGroupA),
    TT_X(SCardForgetReaderGroupW),
    TT_X(SCardForgetReaderW),
    TT_X(SCardFreeMemory),
    TT_X(SCardGetAttrib),
    TT_X(SCardGetCardTypeProviderNameA),
    TT_X(SCardGetCardTypeProviderNameW),
    TT_X(SCardGetDeviceTypeIdA),
    TT_X(SCardGetDeviceTypeIdW),
    TT_X(SCardGetProviderIdA),
    TT_X(SCardGetProviderIdW),
    TT_X(SCardGetReaderDeviceInstanceIdA),
    TT_X(SCardGetReaderDeviceInstanceIdW),
    TT_X(SCardGetStatusChangeA),
    TT_X(SCardGetStatusChangeW),
    TT_X(SCardGetTransmitCount),
    TT_X(SCardIntroduceCardTypeA),
    TT_X(SCardIntroduceCardTypeW),
    TT_X(SCardIntroduceReaderA),
    TT_X(SCardIntroduceReaderGroupA),
    TT_X(SCardIntroduceReaderGroupW),
    TT_X(SCardIntroduceReaderW),
    TT_X(SCardIsValidContext),
    TT_X(SCardListCardsA),
    TT_X(SCardListCardsW),
    TT_X(SCardListInterfacesA),
    TT_X(SCardListInterfacesW),
    TT_X(SCardListReaderGroupsA),
    TT_X(SCardListReaderGroupsW),
    TT_X(SCardListReadersA),
    TT_X(SCardListReadersW),
    TT_X(SCardLocateCardsA),
    TT_X(SCardLocateCardsByATRA),
    TT_X(SCardLocateCardsByATRW),
    TT_X(SCardLocateCardsW),
    TT_X(SCardReadCacheA),
    TT_X(SCardReadCacheW),
    TT_X(SCardReconnect),
    TT_X(SCardReleaseAllEvents),
    TT_X(SCardReleaseContext),
    TT_X(SCardReleaseNewReaderEvent),
    TT_X(SCardReleaseStartedEvent),
    TT_X(SCardRemoveReaderFromGroupA),
    TT_X(SCardRemoveReaderFromGroupW),
    TT_X(SCardSetAttrib),
    TT_X(SCardSetCardTypeProviderNameA),
    TT_X(SCardSetCardTypeProviderNameW),
    TT_X(SCardState),
    TT_X(SCardStatusA),
    TT_X(SCardStatusW),
    TT_X(SCardTransmit),
    TT_X(SCardWriteCacheA),
    TT_X(SCardWriteCacheW),
    TT_X(SCardAudit),
    TT_X(SCardGetReaderIconA),
    TT_X(SCardGetReaderIconW),
    TT_X(SCardListReadersWithDeviceInstanceIdA),
    TT_X(SCardListReadersWithDeviceInstanceIdW)
#ifdef __x86_64__
    , { "SCardPciRaw",     (void *)&g_rgSCardRawPci_data },
    { "SCardPciT0",      (void *)&g_rgSCardT0Pci_data },
    { "SCardPciT1",      (void *)&g_rgSCardT1Pci_data },
    { "g_rgSCardRawPci", (void *)&g_rgSCardRawPci_data },
    { "g_rgSCardT0Pci",  (void *)&g_rgSCardT0Pci_data },
    { "g_rgSCardT1Pci",  (void *)&g_rgSCardT1Pci_data }
#endif
)

#ifndef __x86_64__
static tt_export winscard_pci_data_exp[6];
static tt_export_table winscard_pci_data_tab = { "winscard", winscard_pci_data_exp, 6, NULL };
__attribute__((constructor)) static void winscard_pci_data_init(void)
{
    auto *p = static_cast<SCARD_IO_REQUEST_ *>(tt_low_data_alloc(3 * sizeof(SCARD_IO_REQUEST_), alignof(SCARD_IO_REQUEST_)));
    if (!p) return;
    p[0] = g_rgSCardT0Pci_data;
    p[1] = g_rgSCardT1Pci_data;
    p[2] = g_rgSCardRawPci_data;
    winscard_pci_data_exp[0] = { "SCardPciRaw",     (void *)&p[2] };
    winscard_pci_data_exp[1] = { "SCardPciT0",      (void *)&p[0] };
    winscard_pci_data_exp[2] = { "SCardPciT1",      (void *)&p[1] };
    winscard_pci_data_exp[3] = { "g_rgSCardRawPci", (void *)&p[2] };
    winscard_pci_data_exp[4] = { "g_rgSCardT0Pci",  (void *)&p[0] };
    winscard_pci_data_exp[5] = { "g_rgSCardT1Pci",  (void *)&p[1] };
    tt_register_exports(&winscard_pci_data_tab);
}
#endif
