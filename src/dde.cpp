/*
 * dde.cpp: Windows DDEML (Dynamic Data Exchange Management Library) in-process engine.
 *
 * Implements the user32 DDEML API: instance lifecycle, case-insensitive refcounted string
 * handles (HSZ), byte-buffer data handles (HDDEDATA) with HDATA_APPOWNED semantics, service
 * registration/unregistration notifications, synchronous/asynchronous conversations and
 * conversation lists, transactions (XTYP_REQUEST/POKE/EXECUTE/ADVSTART/ADVSTOP), advise
 * loops (DdePostAdvise), conversation queries, and DDE QOS/impersonation helpers.
 *
 * Locking discipline: all internal state is protected by dde_lock, and every guest
 * PFNCALLBACK is invoked strictly outside dde_lock using opaque handle lookups after
 * re-acquiring the lock so reentrant callbacks cannot cause deadlocks or use-after-free.
 */
#include "titania.h"
#define TT_BL_CACHED(dll, name) ({ static void *tt_bl_slot_ = nullptr; tt_cached_builtin(&tt_bl_slot_, "" dll, "" name); })
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/k32_alloc.h"
#include "util/take_msg.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "nls.h"
#include "user.h"
#include "xwindow.h"
#include <pthread.h>
#include <unistd.h>
#include <wctype.h>
#include <algorithm>
#include <climits>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

/* DDEML constants (ddeml.h) */
constexpr UINT CP_WINANSI_ = 1004;
constexpr UINT CP_WINUNICODE_ = 1200;

constexpr UINT DMLERR_NO_ERROR_ = 0x0000;
constexpr UINT DMLERR_ADVACKTIMEOUT_ = 0x4000;
constexpr UINT DMLERR_BUSY_ = 0x4001;
constexpr UINT DMLERR_DATAACKTIMEOUT_ = 0x4002;
constexpr UINT DMLERR_DLL_NOT_INITIALIZED_ = 0x4003;
constexpr UINT DMLERR_DLL_USAGE_ = 0x4004;
constexpr UINT DMLERR_EXECACKTIMEOUT_ = 0x4005;
constexpr UINT DMLERR_INVALIDPARAMETER_ = 0x4006;
constexpr UINT DMLERR_MEMORY_ERROR_ = 0x4008;
constexpr UINT DMLERR_NOTPROCESSED_ = 0x4009;
constexpr UINT DMLERR_NO_CONV_ESTABLISHED_ = 0x400A;
constexpr UINT DMLERR_POKEACKTIMEOUT_ = 0x400B;
constexpr UINT DMLERR_SERVER_DIED_ = 0x400E;
constexpr UINT DMLERR_SYS_ERROR_ = 0x400F;
constexpr UINT DMLERR_UNFOUND_QUEUE_ID_ = 0x4011;

constexpr UINT XTYPF_NOBLOCK_ = 0x0002;
constexpr UINT XTYPF_NODATA_ = 0x0004;
constexpr UINT XTYPF_ACKREQ_ = 0x0008;

constexpr UINT XCLASS_BOOL_ = 0x1000;
constexpr UINT XCLASS_DATA_ = 0x2000;
constexpr UINT XCLASS_FLAGS_ = 0x4000;
constexpr UINT XCLASS_NOTIFICATION_ = 0x8000;

constexpr UINT XTYP_ADVDATA_ = (0x0010 | XCLASS_FLAGS_);
constexpr UINT XTYP_ADVREQ_ = (0x0020 | XCLASS_DATA_ | XTYPF_NOBLOCK_);
constexpr UINT XTYP_ADVSTART_ = (0x0030 | XCLASS_BOOL_);
constexpr UINT XTYP_ADVSTOP_ = (0x0040 | XCLASS_NOTIFICATION_);
constexpr UINT XTYP_EXECUTE_ = (0x0050 | XCLASS_FLAGS_);
constexpr UINT XTYP_CONNECT_ = (0x0060 | XCLASS_BOOL_ | XTYPF_NOBLOCK_);
constexpr UINT XTYP_CONNECT_CONFIRM_ = (0x0070 | XCLASS_NOTIFICATION_ | XTYPF_NOBLOCK_);
constexpr UINT XTYP_XACT_COMPLETE_ = (0x0080 | XCLASS_NOTIFICATION_);
constexpr UINT XTYP_POKE_ = (0x0090 | XCLASS_FLAGS_);
constexpr UINT XTYP_REGISTER_ = (0x00A0 | XCLASS_NOTIFICATION_ | XTYPF_NOBLOCK_);
constexpr UINT XTYP_REQUEST_ = (0x00B0 | XCLASS_DATA_);
constexpr UINT XTYP_DISCONNECT_ = (0x00C0 | XCLASS_NOTIFICATION_ | XTYPF_NOBLOCK_);
constexpr UINT XTYP_UNREGISTER_ = (0x00D0 | XCLASS_NOTIFICATION_ | XTYPF_NOBLOCK_);
constexpr UINT XTYP_WILDCONNECT_ = (0x00E0 | XCLASS_DATA_ | XTYPF_NOBLOCK_);
constexpr UINT XTYP_MASK_ = 0x00F0;

constexpr DWORD TIMEOUT_ASYNC_ = 0xFFFFFFFFu;
constexpr DWORD QID_SYNC_ = 0xFFFFFFFFu;

constexpr UINT XST_NULL_ = 0;
constexpr UINT XST_CONNECTED_ = 2;
constexpr UINT XST_DATARCVD_ = 6;
constexpr UINT XST_POKEACKRCVD_ = 8;
constexpr UINT XST_EXECACKRCVD_ = 10;
constexpr UINT XST_ADVACKRCVD_ = 13;
constexpr UINT XST_UNADVACKRCVD_ = 14;

constexpr UINT ST_CONNECTED_ = 0x0001;
constexpr UINT ST_ADVISE_ = 0x0002;
constexpr UINT ST_ISLOCAL_ = 0x0004;
constexpr UINT ST_BLOCKED_ = 0x0008;
constexpr UINT ST_CLIENT_ = 0x0010;
constexpr UINT ST_TERMINATED_ = 0x0020;
constexpr UINT ST_INLIST_ = 0x0040;
constexpr UINT ST_BLOCKNEXT_ = 0x0080;
constexpr UINT ST_ISSELF_ = 0x0100;

constexpr DWORD CBF_FAIL_SELFCONNECTIONS_ = 0x00001000u;
constexpr DWORD CBF_FAIL_CONNECTIONS_ = 0x00002000u;
constexpr DWORD CBF_FAIL_ADVISES_ = 0x00004000u;
constexpr DWORD CBF_FAIL_EXECUTES_ = 0x00008000u;
constexpr DWORD CBF_FAIL_POKES_ = 0x00010000u;
constexpr DWORD CBF_FAIL_REQUESTS_ = 0x00020000u;
constexpr DWORD CBF_SKIP_CONNECT_CONFIRMS_ = 0x00040000u;
constexpr DWORD CBF_SKIP_REGISTRATIONS_ = 0x00080000u;
constexpr DWORD CBF_SKIP_UNREGISTRATIONS_ = 0x00100000u;
constexpr DWORD CBF_SKIP_DISCONNECTS_ = 0x00200000u;

constexpr DWORD APPCMD_CLIENTONLY_ = 0x00000010u;
constexpr DWORD APPCMD_FILTERINITS_ = 0x00000020u;

constexpr UINT EC_ENABLEALL_ = 0;
constexpr UINT EC_ENABLEONE_ = ST_BLOCKNEXT_;
constexpr UINT EC_DISABLE_ = ST_BLOCKED_;
constexpr UINT EC_QUERYWAITING_ = 2;

constexpr UINT DNS_REGISTER_ = 0x0001;
constexpr UINT DNS_UNREGISTER_ = 0x0002;
constexpr UINT DNS_FILTERON_ = 0x0004;
constexpr UINT DNS_FILTEROFF_ = 0x0008;

constexpr UINT HDATA_APPOWNED_ = 0x0001;

constexpr UINT DDE_FACK_ = 0x8000;
constexpr UINT DDE_FBUSY_ = 0x4000;
constexpr UINT DDE_FNOTPROCESSED_ = 0x0000;

constexpr size_t MAX_DDE_STRING_CHARS = 65535u;

static inline HANDLE cbr_block() { return (HANDLE)(intptr_t)-1; }
static inline HANDLE dde_true_handle() { return (HANDLE)(uintptr_t)1; }

typedef HANDLE (WINAPI *PFNCALLBACK_)(UINT wType, UINT wFmt, HANDLE hConv, HANDLE hsz1, HANDLE hsz2,
                                      HANDLE hData, ULONG_PTR dwData1, ULONG_PTR dwData2);

struct SQOS_ {
    DWORD Length;
    DWORD ImpersonationLevel;
    BYTE ContextTrackingMode;
    BYTE EffectiveOnly;
};
static_assert(sizeof(SQOS_) == 12, "SECURITY_QUALITY_OF_SERVICE size");

struct CONVCONTEXT_ {
    UINT cb;
    UINT wFlags;
    UINT wCountryID;
    int iCodePage;
    DWORD dwLangID;
    DWORD dwSecurity;
    SQOS_ qos;
};
static_assert(sizeof(CONVCONTEXT_) == 36, "CONVCONTEXT size");

struct CONVINFO_ {
    DWORD cb;
    DWORD_PTR hUser;
    HANDLE hConvPartner;
    HANDLE hszSvcPartner;
    HANDLE hszServiceReq;
    HANDLE hszTopic;
    HANDLE hszItem;
    UINT wFmt;
    UINT wType;
    UINT wStatus;
    UINT wConvst;
    UINT wLastError;
    HANDLE hConvList;
    CONVCONTEXT_ ConvCtxt;
    HWND hwnd;
    HWND hwndPartner;
};
static_assert(sizeof(CONVINFO_) == (TT_64 ? 144 : 96), "CONVINFO size");

struct HSZPAIR_ {
    HANDLE hszSvc;
    HANDLE hszTopic;
};
static_assert(sizeof(HSZPAIR_) == (TT_64 ? 16 : 8), "HSZPAIR size");

struct DdeString {
    HANDLE handle = nullptr;
    std::u16string text;
    std::u16string lower;
    WORD local_atom = 0;
    uint32_t internal_refs = 0;
    std::unordered_map<DWORD, uint32_t> inst_refs;

    ~DdeString() {
        if (local_atom) {
            typedef WORD (WINAPI *da_t)(WORD);
            if (auto da = (da_t)TT_BL_CACHED("kernel32", "DeleteAtom")) da(local_atom);
        }
    }

    uint64_t total_refs() const {
        uint64_t n = internal_refs;
        for (const auto &kv : inst_refs) n += kv.second;
        return n;
    }
};

struct DdeBytes {
    uint8_t *p = nullptr;
    size_t n = 0;
    DdeBytes() = default;
    ~DdeBytes() { free(p); }
    DdeBytes(const DdeBytes &) = delete;
    DdeBytes &operator=(const DdeBytes &) = delete;
    DdeBytes(DdeBytes &&o) noexcept : p(o.p), n(o.n) { o.p = nullptr; o.n = 0; }
    DdeBytes &operator=(DdeBytes &&o) noexcept
    {
        if (this != &o) { free(p); p = o.p; n = o.n; o.p = nullptr; o.n = 0; }
        return *this;
    }
    uint8_t *data() const { return p; }
    size_t size() const { return n; }
    bool empty() const { return n == 0; }
    bool resize_zero(size_t want)
    {
        if (want <= n) { n = want; return true; }
        if (!tt::can_alloc_hw(want)) return false;
        uint8_t *q = p ? (uint8_t *)realloc(p, want) : (uint8_t *)calloc(1, want);
        if (!q) return false;
        if (p) memset(q + n, 0, want - n);
        p = q; n = want;
        return true;
    }
};

struct DdeData {
    HANDLE handle = nullptr;
    DWORD owner_inst = 0;
    DdeBytes bytes;
    UINT fmt = 0;
    bool app_owned = false;
    uint32_t access_count = 0;
};

struct AdviseLink {
    HANDLE hszItem = nullptr;
    UINT fmt = 0;
    bool nodata = false;
    bool ackreq = false;
};

struct DdeConv {
    HANDLE handle = nullptr;
    HANDLE partner = nullptr;
    DWORD inst_id = 0;
    DWORD partner_inst_id = 0;
    bool is_client = false;
    DWORD_PTR user_handle = 0;
    HANDLE hsz_svc_partner = nullptr;
    HANDLE hsz_service_req = nullptr;
    HANDLE hsz_topic = nullptr;
    HANDLE hsz_item = nullptr;
    UINT fmt = 0;
    UINT last_type = 0;
    UINT status = 0;
    UINT convst = XST_NULL_;
    UINT last_error = DMLERR_NO_ERROR_;
    HANDLE conv_list = nullptr;
    CONVCONTEXT_ ctx = {};
    std::vector<AdviseLink> advises;
    HWND raw_client = nullptr;
    HWND raw_server = nullptr;
};

struct DdeConvList {
    HANDLE handle = nullptr;
    DWORD inst_id = 0;
    std::vector<HANDLE> convs;
};

struct DdeInstance {
    DWORD id = 0;
    PFNCALLBACK_ cb = nullptr;
    DWORD af_cmd = 0;
    bool unicode = true;
    bool filter_on = false;
    UINT cb_state = EC_ENABLEALL_;
    UINT last_error = DMLERR_NO_ERROR_;
    pid_t tid = 0; /* creating thread: target of errors that name no valid instance */
    bool uninitializing = false;
    HWND srv_hwnd = nullptr;
    std::vector<HANDLE> services;
};

static pthread_mutex_t dde_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t next_inst_id = 1;
static uint32_t next_hsz_id = 1;
static uint32_t next_data_id = 1;
static uint32_t next_conv_id = 1;
static uint32_t next_list_id = 1;
static DWORD next_tx_id = 1;

static std::unordered_map<DWORD, std::unique_ptr<DdeInstance>> instances;
static std::unordered_map<uintptr_t, std::unique_ptr<DdeString>> strings_by_handle;
static std::unordered_map<std::u16string, uintptr_t> strings_by_lower;
static std::unordered_map<uintptr_t, std::unique_ptr<DdeData>> data_handles;
static std::unordered_map<uintptr_t, std::unique_ptr<DdeConv>> convs;
static std::unordered_map<uintptr_t, std::unique_ptr<DdeConvList>> conv_lists;
static std::unordered_map<HWND, SQOS_> hwnd_qos;
static size_t hwnd_qos_prune_at = 256;
static uint32_t hwnd_qos_live = 0;
static uint8_t empty_data_sentinel[1] = { 0 };

extern "C" void tt_dde_window_destroyed(HWND h)
{
    if (!h || !__atomic_load_n(&hwnd_qos_live, __ATOMIC_ACQUIRE)) return;
    pthread_mutex_lock(&dde_lock);
    hwnd_qos.erase(h);
    if (hwnd_qos.empty()) hwnd_qos_prune_at = 256;
    __atomic_store_n(&hwnd_qos_live, hwnd_qos.empty() ? 0u : 1u, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&dde_lock);
}

static inline uintptr_t make_tag_handle(uint32_t tag_hi, uint32_t seq)
{
    return ((uintptr_t)tag_hi << 20) | (uintptr_t)(seq & 0xFFFFFu);
}

static std::u16string to_lower_u16(const std::u16string &s)
{
    std::u16string out;
    out.reserve(s.size());
    for (char16_t c : s) out.push_back((char16_t)tt_downcase16_hot((wint_t)c));
    return out;
}

static CONVCONTEXT_ default_conv_context(bool unicode)
{
    CONVCONTEXT_ cc = {};
    cc.cb = sizeof(CONVCONTEXT_);
    cc.iCodePage = unicode ? (int)CP_WINUNICODE_ : (int)CP_WINANSI_;
    cc.qos.Length = sizeof(SQOS_);
    cc.qos.ImpersonationLevel = 2; /* SecurityImpersonation */
    cc.qos.ContextTrackingMode = 1; /* SECURITY_DYNAMIC_TRACKING */
    cc.qos.EffectiveOnly = 1;
    return cc;
}

static DdeInstance *find_inst_locked(DWORD id)
{
    auto it = instances.find(id);
    if (it == instances.end() || it->second->uninitializing) return nullptr;
    return it->second.get();
}

/* Windows: an error with no valid instance to charge (bad idInst, bad HDDEDATA) lands on every
 * instance the calling thread created. */
static void set_thread_err_locked(UINT err)
{
    pid_t tid = gettid();
    for (auto &kv : instances)
        if (kv.second && !kv.second->uninitializing && kv.second->tid == tid) kv.second->last_error = err;
}

/* Internal paths: an instance uninitialized meanwhile takes no error (no stale error on its siblings). */
static void set_inst_err_locked(DWORD id, UINT err)
{
    if (DdeInstance *in = find_inst_locked(id)) in->last_error = err;
}

/* Public entry points handed idInst by the caller: an invalid one charges the thread's instances. */
static void set_entry_err_locked(DWORD id, UINT err)
{
    if (DdeInstance *in = find_inst_locked(id)) in->last_error = err;
    else set_thread_err_locked(err);
}

/* Entry-point instance lookup: an invalid idInst fails with DMLERR_INVALIDPARAMETER. */
static DdeInstance *find_inst_or_err_locked(DWORD id)
{
    DdeInstance *in = find_inst_locked(id);
    if (!in) set_thread_err_locked(DMLERR_INVALIDPARAMETER_);
    return in;
}

static DdeString *find_hsz_locked(HANDLE h)
{
    if (!h) return nullptr;
    auto it = strings_by_handle.find((uintptr_t)h);
    return it != strings_by_handle.end() ? it->second.get() : nullptr;
}

static void hsz_add_internal_ref_locked(HANDLE h)
{
    if (DdeString *s = find_hsz_locked(h)) {
        if (s->internal_refs < UINT32_MAX) s->internal_refs++;
    }
}

static void hsz_release_internal_ref_locked(HANDLE h)
{
    DdeString *s = find_hsz_locked(h);
    if (!s) return;
    if (s->internal_refs > 0) s->internal_refs--;
    if (s->total_refs() == 0) {
        strings_by_lower.erase(s->lower);
        strings_by_handle.erase((uintptr_t)h);
    }
}

static HANDLE hsz_intern_locked(DWORD inst_id, const std::u16string &text, bool internal = false)
{
    std::u16string low;
    if (!tt::try_str_reserve(low, text.size())) return nullptr;
    low.assign(text.data(), text.size());
    for (char16_t &c : low) if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
    auto it = strings_by_lower.find(low);
    if (it != strings_by_lower.end()) {
        auto sit = strings_by_handle.find(it->second);
        if (sit != strings_by_handle.end()) {
            if (internal) {
                if (sit->second->internal_refs < UINT32_MAX) sit->second->internal_refs++;
            } else {
                auto rit = sit->second->inst_refs.find(inst_id);
                if (rit != sit->second->inst_refs.end()) {
                    if (rit->second < UINT32_MAX) rit->second++;
                } else {
                    if (!tt::try_hash_insert_probe(sit->second->inst_refs)) return nullptr;
                    sit->second->inst_refs.emplace(inst_id, 1u);
                }
            }
            return sit->second->handle;
        }
        strings_by_lower.erase(it);
    }
    uintptr_t hval = 0;
    for (uint32_t tries = 0; tries < 0x100000u; tries++) {
        uint32_t seq = next_hsz_id++;
        if ((seq & 0xFFFFFu) == 0) seq = next_hsz_id++;
        uintptr_t cand = make_tag_handle(0x535u, seq);
        if (strings_by_handle.find(cand) == strings_by_handle.end()) { hval = cand; break; }
    }
    if (!hval) return nullptr;
    std::unique_ptr<DdeString> entry(new (std::nothrow) DdeString());
    if (!entry) return nullptr;
    if (!tt::try_str_reserve(entry->text, text.size()) ||
        !tt::try_str_reserve(entry->lower, low.size()))
        return nullptr;
    entry->handle = (HANDLE)hval;
    entry->text = text;
    entry->lower = low;
    if (internal) {
        entry->internal_refs = 1;
    } else {
        if (!tt::try_hash_insert_probe(entry->inst_refs)) return nullptr;
        entry->inst_refs.emplace(inst_id, 1u);
    }
    {
        typedef WORD (WINAPI *aa_t)(const WCHAR *);
        if (auto aa = (aa_t)TT_BL_CACHED("kernel32", "AddAtomW"))
            entry->local_atom = aa(reinterpret_cast<const WCHAR *>(text.c_str()));
    }
    size_t b_low = 0, b_hnd = 0, b_tot = 0;
    if (!tt::hash_insert_probe_bytes(strings_by_lower, &b_low) ||
        !tt::hash_insert_probe_bytes(strings_by_handle, &b_hnd) ||
        __builtin_add_overflow(b_low, b_hnd, &b_tot) ||
        !tt::try_alloc_probe(b_tot)) {
        if (entry->local_atom) {
            typedef WORD (WINAPI *da_t)(WORD);
            if (auto da = (da_t)TT_BL_CACHED("kernel32", "DeleteAtom")) da(entry->local_atom);
        }
        return nullptr;
    }
    HANDLE res = entry->handle;
    strings_by_lower.emplace(std::move(low), hval);
    strings_by_handle.emplace(hval, std::move(entry));
    return res;
}

static HANDLE data_alloc_locked(DWORD inst_id, const void *src, size_t cb, size_t off, UINT fmt, bool app_owned)
{
    size_t total = 0;
    if (__builtin_add_overflow(cb, off, &total) || total > (size_t)UINT32_MAX) return nullptr;
    uintptr_t hval = 0;
    for (uint32_t tries = 0; tries < 0x100000u; tries++) {
        uint32_t seq = next_data_id++;
        if ((seq & 0xFFFFFu) == 0) seq = next_data_id++;
        uintptr_t cand = make_tag_handle(0x444u, seq);
        if (data_handles.find(cand) == data_handles.end()) { hval = cand; break; }
    }
    if (!hval) return nullptr;
    std::unique_ptr<DdeData> d(new (std::nothrow) DdeData());
    if (!d) return nullptr;
    d->handle = (HANDLE)hval;
    d->owner_inst = inst_id;
    d->fmt = fmt;
    d->app_owned = app_owned;
    if (total > 0 && !d->bytes.resize_zero(total)) return nullptr;
    if (src && cb > 0) memcpy(d->bytes.data() + off, src, cb);
    if (!tt::try_hash_insert_probe(data_handles)) return nullptr;
    HANDLE res = d->handle;
    data_handles.emplace(hval, std::move(d));
    return res;
}

static DdeData *find_data_locked(HANDLE h)
{
    if (!h || h == cbr_block() || h == dde_true_handle()) return nullptr;
    auto it = data_handles.find((uintptr_t)h);
    return it != data_handles.end() ? it->second.get() : nullptr;
}

static DdeConv *find_conv_locked(HANDLE h)
{
    if (!h) return nullptr;
    auto it = convs.find((uintptr_t)h);
    return it != convs.end() ? it->second.get() : nullptr;
}

static DdeConvList *find_list_locked(HANDLE h)
{
    if (!h) return nullptr;
    auto it = conv_lists.find((uintptr_t)h);
    return it != conv_lists.end() ? it->second.get() : nullptr;
}

static HANDLE alloc_conv_handle_locked()
{
    for (uint32_t tries = 0; tries < 0x100000u; tries++) {
        uint32_t seq = next_conv_id++;
        if ((seq & 0xFFFFFu) == 0) seq = next_conv_id++;
        uintptr_t cand = make_tag_handle(0x434u, seq);
        if (convs.find(cand) == convs.end()) return (HANDLE)cand;
    }
    return nullptr;
}

static HANDLE alloc_list_handle_locked()
{
    for (uint32_t tries = 0; tries < 0x100000u; tries++) {
        uint32_t seq = next_list_id++;
        if ((seq & 0xFFFFFu) == 0) seq = next_list_id++;
        uintptr_t cand = make_tag_handle(0x4C4u, seq);
        if (conv_lists.find(cand) == conv_lists.end()) return (HANDLE)cand;
    }
    return nullptr;
}

static void conv_release_refs_locked(DdeConv *c)
{
    if (!c) return;
    hsz_release_internal_ref_locked(c->hsz_svc_partner);
    hsz_release_internal_ref_locked(c->hsz_service_req);
    hsz_release_internal_ref_locked(c->hsz_topic);
    hsz_release_internal_ref_locked(c->hsz_item);
    for (const auto &a : c->advises) hsz_release_internal_ref_locked(a.hszItem);
    c->advises.clear();
    c->hsz_svc_partner = c->hsz_service_req = c->hsz_topic = c->hsz_item = nullptr;
}

static bool inst_cb_allowed_locked(DdeInstance *in, DdeConv *c)
{
    if (!in || !in->cb) return false;
    if (in->cb_state == EC_DISABLE_) return false;
    if (c && (c->status & ST_BLOCKED_)) return false;
    if (in->cb_state == EC_ENABLEONE_) in->cb_state = EC_DISABLE_;
    if (c && (c->status & ST_BLOCKNEXT_)) {
        c->status &= ~ST_BLOCKNEXT_;
        c->status |= ST_BLOCKED_;
    }
    return true;
}

static bool inst_has_service_locked(const DdeInstance *in, HANDLE hsz)
{
    for (HANDLE s : in->services) if (s == hsz) return true;
    return false;
}

static bool read_conv_context(const CONVCONTEXT_ *pCC, bool unicode, CONVCONTEXT_ &out)
{
    out = default_conv_context(unicode);
    if (!pCC) return true;
    if (!tt_mem_readable(pCC, sizeof(UINT))) return false;
    UINT cb = 0;
    if (!tt_probe_peek_copy(&cb, pCC, sizeof cb)) return false;
    if (cb < sizeof(UINT)) return false;
    size_t n = std::min<size_t>(cb, sizeof(CONVCONTEXT_));
    if (!tt_mem_readable(pCC, n)) return false;
    CONVCONTEXT_ tmp = default_conv_context(unicode);
    if (!tt_probe_peek_copy(&tmp, pCC, n)) return false;
    tmp.cb = sizeof(CONVCONTEXT_);
    if (!tmp.iCodePage) tmp.iCodePage = unicode ? (int)CP_WINUNICODE_ : (int)CP_WINANSI_;
    out = tmp;
    return true;
}

struct PendingNotify {
    DWORD target_inst = 0;
    UINT type = 0;
    UINT fmt = 0;
    HANDLE conv = nullptr;
    HANDLE hsz1 = nullptr;
    HANDLE hsz2 = nullptr;
    HANDLE data = nullptr;
    ULONG_PTR d1 = 0;
    ULONG_PTR d2 = 0;
};

static HANDLE call_dde_cb(PFNCALLBACK_ cb, UINT uType, UINT uFmt, HANDLE hConv,
                          HANDLE hsz1, HANDLE hsz2, HANDLE hData,
                          ULONG_PTR dwData1, ULONG_PTR dwData2)
{
    if (!tt_code_callable((const void *)cb)) return nullptr;
    tt::AppCall ac;
    return cb(uType, uFmt, hConv, hsz1, hsz2, hData, dwData1, dwData2);
}

static void dde_unwind_release_hsz(void *h)
{
    if (!h) return;
    pthread_mutex_lock(&dde_lock);
    hsz_release_internal_ref_locked((HANDLE)h);
    pthread_mutex_unlock(&dde_lock);
}

static void dde_unwind_erase_data(void *h)
{
    if (!h) return;
    pthread_mutex_lock(&dde_lock);
    if (DdeData *d = find_data_locked((HANDLE)h)) {
        if (!d->app_owned) data_handles.erase((uintptr_t)h);
    }
    pthread_mutex_unlock(&dde_lock);
}

static void dde_unwind_hsz_pairs(void *p)
{
    auto *pairs = (std::vector<HSZPAIR_> *)p;
    if (!pairs) return;
    pthread_mutex_lock(&dde_lock);
    for (const auto &hp : *pairs) {
        hsz_release_internal_ref_locked(hp.hszSvc);
        hsz_release_internal_ref_locked(hp.hszTopic);
    }
    pthread_mutex_unlock(&dde_lock);
    delete pairs;
}

static void dde_unwind_hsz_vec(void *p)
{
    auto *v = (std::vector<HANDLE> *)p;
    if (!v) return;
    if (!v->empty()) {
        pthread_mutex_lock(&dde_lock);
        for (HANDLE h : *v) hsz_release_internal_ref_locked(h);
        pthread_mutex_unlock(&dde_lock);
    }
    delete v;
}

struct DdeUninitCleanup {
    DWORD idInst = 0;
    std::vector<HANDLE> held_hszs;
};

static void dde_unwind_uninit(void *p)
{
    auto *uc = (DdeUninitCleanup *)p;
    if (!uc) return;
    pthread_mutex_lock(&dde_lock);
    for (HANDLE h : uc->held_hszs) hsz_release_internal_ref_locked(h);
    for (auto it = strings_by_handle.begin(); it != strings_by_handle.end(); ) {
        DdeString *s = it->second.get();
        s->inst_refs.erase(uc->idInst);
        if (s->total_refs() == 0) {
            strings_by_lower.erase(s->lower);
            it = strings_by_handle.erase(it);
        } else {
            ++it;
        }
    }
    instances.erase(uc->idInst);
    pthread_mutex_unlock(&dde_lock);
    delete uc;
}

static void dispatch_notifications_unlocked(const std::vector<PendingNotify> &list)
{
    for (const auto &n : list) {
        PFNCALLBACK_ cb = nullptr;
        pthread_mutex_lock(&dde_lock);
        DdeInstance *target = find_inst_locked(n.target_inst);
        if (target && target->cb) {
            bool skip = (n.type == XTYP_REGISTER_ && (target->af_cmd & CBF_SKIP_REGISTRATIONS_)) ||
                        (n.type == XTYP_UNREGISTER_ && (target->af_cmd & CBF_SKIP_UNREGISTRATIONS_));
            if (!skip && inst_cb_allowed_locked(target, nullptr)) cb = target->cb;
        }
        pthread_mutex_unlock(&dde_lock);
        if (cb) call_dde_cb(cb, n.type, n.fmt, n.conv, n.hsz1, n.hsz2, n.data, n.d1, n.d2);
    }
}

static bool list_has_active_conv_locked(DdeConvList *cl, DWORD server_inst_id, HANDLE hszService, HANDLE hszTopic)
{
    if (!cl) return false;
    for (HANDLE h : cl->convs) {
        DdeConv *c = find_conv_locked(h);
        if (!c || !(c->status & ST_CONNECTED_) || (c->status & ST_TERMINATED_)) continue;
        if (c->partner_inst_id == server_inst_id && c->hsz_service_req == hszService && c->hsz_topic == hszTopic) {
            return true;
        }
    }
    return false;
}

/* Connect a single pair (client_inst -> server_inst) on (hszService, hszTopic).
 * Caller must NOT hold dde_lock. */
static HANDLE establish_single_conv(DWORD client_inst_id, DWORD server_inst_id, HANDLE hszService, HANDLE hszTopic,
                                    const CONVCONTEXT_ &cc, HANDLE hConvList, bool already_accepted)
{
    PFNCALLBACK_ srv_cb = nullptr;
    bool is_self = (client_inst_id == server_inst_id);

    pthread_mutex_lock(&dde_lock);
    DdeInstance *cli = find_inst_locked(client_inst_id);
    DdeInstance *srv = find_inst_locked(server_inst_id);
    if (!cli || !srv || !srv->cb) { pthread_mutex_unlock(&dde_lock); return nullptr; }
    if ((srv->af_cmd & APPCMD_CLIENTONLY_) || (srv->af_cmd & CBF_FAIL_CONNECTIONS_)) {
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    if (is_self && (srv->af_cmd & CBF_FAIL_SELFCONNECTIONS_)) {
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    if (!already_accepted && !inst_cb_allowed_locked(srv, nullptr)) { pthread_mutex_unlock(&dde_lock); return nullptr; }
    srv_cb = srv->cb;
    hsz_add_internal_ref_locked(hszService);
    hsz_add_internal_ref_locked(hszTopic);
    pthread_mutex_unlock(&dde_lock);

    bool accepted = already_accepted;
    if (!accepted) {
        tt::UnwindUndo u_svc(hszService, dde_unwind_release_hsz);
        tt::UnwindUndo u_top(hszTopic, dde_unwind_release_hsz);
        CONVCONTEXT_ cc_copy = cc;
        HANDLE ret = call_dde_cb(srv_cb, XTYP_CONNECT_, 0, nullptr, hszTopic, hszService, nullptr,
                                 (ULONG_PTR)&cc_copy, is_self ? 1u : 0u);
        accepted = (ret != nullptr && ret != cbr_block());
    }

    if (!accepted) {
        pthread_mutex_lock(&dde_lock);
        hsz_release_internal_ref_locked(hszService);
        hsz_release_internal_ref_locked(hszTopic);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }

    HANDLE hCli = nullptr, hSrv = nullptr;
    PFNCALLBACK_ confirm_cb = nullptr;
    pthread_mutex_lock(&dde_lock);
    cli = find_inst_locked(client_inst_id);
    srv = find_inst_locked(server_inst_id);
    DdeConvList *cl = hConvList ? find_list_locked(hConvList) : nullptr;
    if (!cli || !srv || (hConvList && (!cl || cl->inst_id != client_inst_id || list_has_active_conv_locked(cl, server_inst_id, hszService, hszTopic)))) {
        hsz_release_internal_ref_locked(hszService);
        hsz_release_internal_ref_locked(hszTopic);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    hCli = alloc_conv_handle_locked();
    if (!hCli || (cl && !tt::try_vec_grow(cl->convs, cl->convs.size() + 1u))) {
        hsz_release_internal_ref_locked(hszService);
        hsz_release_internal_ref_locked(hszTopic);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    std::unique_ptr<DdeConv> c_cli(new (std::nothrow) DdeConv());
    if (!c_cli || !tt::try_hash_insert_probe(convs)) {
        hsz_release_internal_ref_locked(hszService);
        hsz_release_internal_ref_locked(hszTopic);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    c_cli->handle = hCli;
    convs[(uintptr_t)hCli] = std::move(c_cli);
    hSrv = alloc_conv_handle_locked();
    std::unique_ptr<DdeConv> c_srv(hSrv ? new (std::nothrow) DdeConv() : nullptr);
    if (!c_srv || !tt::try_hash_insert_probe(convs)) {
        convs.erase((uintptr_t)hCli);
        hsz_release_internal_ref_locked(hszService);
        hsz_release_internal_ref_locked(hszTopic);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    c_srv->handle = hSrv;

    DdeConv *pc = convs[(uintptr_t)hCli].get();
    pc->partner = hSrv;
    pc->inst_id = client_inst_id;
    pc->partner_inst_id = server_inst_id;
    pc->is_client = true;
    pc->hsz_svc_partner = hszService;
    pc->hsz_service_req = hszService;
    pc->hsz_topic = hszTopic;
    pc->status = ST_CONNECTED_ | ST_ISLOCAL_ | ST_CLIENT_ | (is_self ? ST_ISSELF_ : 0u) | (hConvList ? ST_INLIST_ : 0u);
    pc->convst = XST_CONNECTED_;
    pc->conv_list = hConvList;
    pc->ctx = cc;
    hsz_add_internal_ref_locked(hszService);
    hsz_add_internal_ref_locked(hszService);
    hsz_add_internal_ref_locked(hszTopic);

    c_srv->partner = hCli;
    c_srv->inst_id = server_inst_id;
    c_srv->partner_inst_id = client_inst_id;
    c_srv->is_client = false;
    c_srv->hsz_svc_partner = hszService;
    c_srv->hsz_service_req = hszService;
    c_srv->hsz_topic = hszTopic;
    c_srv->status = ST_CONNECTED_ | ST_ISLOCAL_ | (is_self ? ST_ISSELF_ : 0u);
    c_srv->convst = XST_CONNECTED_;
    c_srv->ctx = cc;
    hsz_add_internal_ref_locked(hszService);
    hsz_add_internal_ref_locked(hszService);
    hsz_add_internal_ref_locked(hszTopic);

    DdeConv *ps = c_srv.get();
    convs[(uintptr_t)hSrv] = std::move(c_srv);

    /* Register in HCONVLIST before XTYP_CONNECT_CONFIRM_ so reentrant DdeDisconnect removes it cleanly */
    if (cl) cl->convs.push_back(hCli);

    if (!(srv->af_cmd & CBF_SKIP_CONNECT_CONFIRMS_) && inst_cb_allowed_locked(srv, ps)) {
        confirm_cb = srv->cb;
    }
    pthread_mutex_unlock(&dde_lock);

    if (confirm_cb) {
        tt::UnwindUndo u_svc(hszService, dde_unwind_release_hsz);
        tt::UnwindUndo u_top(hszTopic, dde_unwind_release_hsz);
        call_dde_cb(confirm_cb, XTYP_CONNECT_CONFIRM_, 0, hSrv, hszTopic, hszService, nullptr, 0, is_self ? 1u : 0u);
    }

    pthread_mutex_lock(&dde_lock);
    bool still_alive = (find_conv_locked(hCli) != nullptr);
    hsz_release_internal_ref_locked(hszService);
    hsz_release_internal_ref_locked(hszTopic);
    pthread_mutex_unlock(&dde_lock);
    return still_alive ? hCli : nullptr;
}

static std::vector<DWORD> collect_candidate_servers_locked(DWORD client_inst_id, HANDLE hszService)
{
    std::vector<DWORD> registered_matches;
    std::vector<DWORD> open_servers;
    for (const auto &kv : instances) {
        const DdeInstance *in = kv.second.get();
        if (!in || in->uninitializing || !in->cb) continue;
        if (in->af_cmd & (APPCMD_CLIENTONLY_ | CBF_FAIL_CONNECTIONS_)) continue;
        if (in->id == client_inst_id && (in->af_cmd & CBF_FAIL_SELFCONNECTIONS_)) continue;
        if (hszService) {
            if (inst_has_service_locked(in, hszService)) {
                if (tt::try_vec_grow(registered_matches, registered_matches.size() + 1u))
                    registered_matches.push_back(in->id);
            } else if (!in->filter_on) {
                if (tt::try_vec_grow(open_servers, open_servers.size() + 1u))
                    open_servers.push_back(in->id);
            }
        } else {
            if ((!in->filter_on || !in->services.empty()) &&
                tt::try_vec_grow(open_servers, open_servers.size() + 1u))
                open_servers.push_back(in->id);
        }
    }
    std::sort(registered_matches.begin(), registered_matches.end());
    std::sort(open_servers.begin(), open_servers.end());
    if (!open_servers.empty() &&
        tt::try_vec_grow(registered_matches, registered_matches.size() + open_servers.size()))
        registered_matches.insert(registered_matches.end(), open_servers.begin(), open_servers.end());
    return registered_matches;
}

static BOOL disconnect_conv_impl(HANDLE hConv)
{
    PFNCALLBACK_ disc_cb = nullptr;
    HANDLE disc_conv = nullptr;
    ULONG_PTR disc_d2 = 0;

    pthread_mutex_lock(&dde_lock);
    DdeConv *c = find_conv_locked(hConv);
    if (!c) {
        pthread_mutex_unlock(&dde_lock);
        return FALSE;
    }
    HANDLE partner_h = c->partner;
    DWORD partner_inst = c->partner_inst_id;
    bool is_self = (c->inst_id == partner_inst);
    bool was_connected = (c->status & ST_CONNECTED_) != 0;

    if (c->conv_list) {
        if (DdeConvList *cl = find_list_locked(c->conv_list)) {
            auto it = std::find(cl->convs.begin(), cl->convs.end(), hConv);
            if (it != cl->convs.end()) cl->convs.erase(it);
        }
    }

    if (DdeConv *p = find_conv_locked(partner_h)) {
        p->status &= ~ST_CONNECTED_;
        p->status |= ST_TERMINATED_;
        p->partner = nullptr;
        for (const auto &a : p->advises) hsz_release_internal_ref_locked(a.hszItem);
        p->advises.clear();
        if (was_connected) {
            DdeInstance *pin = find_inst_locked(partner_inst);
            if (pin && pin->cb && !(pin->af_cmd & CBF_SKIP_DISCONNECTS_) && inst_cb_allowed_locked(pin, p)) {
                disc_cb = pin->cb;
                disc_conv = partner_h;
                disc_d2 = is_self ? 1u : 0u;
            }
        }
    }

    HWND raw_cli = c->raw_client;
    HWND raw_srv = c->raw_server;
    bool was_client = c->is_client;
    conv_release_refs_locked(c);
    convs.erase((uintptr_t)hConv);
    pthread_mutex_unlock(&dde_lock);

    if (raw_srv && raw_cli) {
        typedef BOOL (WINAPI *pm_t)(HWND, UINT, WPARAM, LPARAM);
        typedef BOOL (WINAPI *dw_t)(HWND);
        if (auto pm = (pm_t)TT_BL_CACHED("user32", "PostMessageW"))
            pm(was_client ? raw_srv : raw_cli, 0x03E1 /* WM_DDE_TERMINATE */, (WPARAM)(was_client ? raw_cli : raw_srv), 0);
        if (was_client) {
            if (auto dw = (dw_t)TT_BL_CACHED("user32", "DestroyWindow")) dw(raw_cli);
        }
    }
    if (disc_cb) {
        call_dde_cb(disc_cb, XTYP_DISCONNECT_, 0, disc_conv, nullptr, nullptr, nullptr, 0, disc_d2);
    }
    return TRUE;
}

/* ------------------------------------------------------------------ Raw WM_DDE_* client bridge */

struct RawDdeState {
    bool initiating = false;
    HWND ack_server = nullptr;
    bool got_reply = false;
    UINT reply_msg = 0;
    WPARAM reply_wp = 0;
    LPARAM reply_lp = 0;
};

static bool dde_exec_w_to_a(const uint8_t *in, size_t in_len, tt::TryBuf &out)
{
    out = tt::TryBuf();
    typedef int (WINAPI *w2m_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
    auto w2m = (w2m_t)TT_BL_CACHED("kernel32", "WideCharToMultiByte");
    size_t wlen = in_len / 2;
    const WCHAR *wsrc = reinterpret_cast<const WCHAR *>(in);
    size_t slen = 0;
    while (slen < wlen && wsrc[slen] != 0) slen++;
    const uint8_t z = 0;
    if (!w2m) return out.append(&z, 1);
    if (slen > (size_t)INT_MAX) return false;
    int need = slen ? w2m(0 /* CP_ACP */, 0, wsrc, (int)slen, nullptr, 0, nullptr, nullptr) : 0;
    if (need < 0) need = 0;
    size_t out_bytes = 0;
    if (!tt::checked_add((size_t)need, (size_t)1, &out_bytes) || !tt::can_alloc_hw(out_bytes)) return false;
    char *tmp = (char *)calloc(out_bytes, 1);
    if (!tmp) return false;
    if (need > 0) w2m(0 /* CP_ACP */, 0, wsrc, (int)slen, tmp, need, nullptr, nullptr);
    bool ok = out.append(tmp, out_bytes);
    free(tmp);
    return ok;
}

static bool dde_exec_a_to_w(const uint8_t *in, size_t in_len, tt::TryBuf &out)
{
    out = tt::TryBuf();
    typedef int (WINAPI *m2w_t)(UINT, DWORD, const char *, int, WCHAR *, int);
    auto m2w = (m2w_t)TT_BL_CACHED("kernel32", "MultiByteToWideChar");
    size_t slen = 0;
    while (slen < in_len && in[slen] != 0) slen++;
    const WCHAR z = 0;
    if (!m2w) return out.append(&z, sizeof(z));
    if (slen > (size_t)INT_MAX) return false;
    int need = slen ? m2w(0 /* CP_ACP */, 0, reinterpret_cast<const char *>(in), (int)slen, nullptr, 0) : 0;
    if (need < 0) need = 0;
    size_t out_elems = 0, out_bytes = 0;
    if (!tt::checked_add((size_t)need, (size_t)1, &out_elems) ||
        !tt::checked_mul(out_elems, sizeof(WCHAR), &out_bytes) ||
        out_bytes > (size_t)UINT32_MAX ||
        !tt::can_alloc_hw(out_bytes)) return false;
    WCHAR *tmp = (WCHAR *)calloc(out_elems, sizeof(WCHAR));
    if (!tmp) return false;
    if (need > 0) m2w(0 /* CP_ACP */, 0, reinterpret_cast<const char *>(in), (int)slen, tmp, need);
    bool ok = out.append(tmp, out_bytes);
    free(tmp);
    return ok;
}

static LRESULT raw_dde_cli_proc_common(HWND h, UINT m, WPARAM wp, LPARAM lp, bool wide)
{
    typedef LONG_PTR (WINAPI *gwl_t)(HWND, int);
    typedef LRESULT (WINAPI *dwp_t)(HWND, UINT, WPARAM, LPARAM);
    auto gwl = (gwl_t)TT_BL_CACHED("user32", "GetWindowLongPtrW");
    auto dwp = (dwp_t)(wide ? TT_BL_CACHED("user32", "DefWindowProcW") : TT_BL_CACHED("user32", "DefWindowProcA"));
    RawDdeState *st = gwl ? (RawDdeState *)gwl(h, -21 /* GWLP_USERDATA */) : nullptr;
    if (st && m == 0x03E4 /* WM_DDE_ACK */ && st->initiating) {
        if (!st->ack_server) st->ack_server = (HWND)wp;
        auto gda = (WORD (WINAPI *)(WORD))TT_BL_CACHED("kernel32", "GlobalDeleteAtom");
        if (gda) {
            WORD a1 = (WORD)((UINT_PTR)lp & 0xFFFF), a2 = (WORD)(((UINT_PTR)lp >> 16) & 0xFFFF);
            if (a1) gda(a1);
            if (a2) gda(a2);
        }
        return 0;
    }
    if (st && (m == 0x03E4 /* WM_DDE_ACK */ || m == 0x03E5 /* WM_DDE_DATA */ || m == 0x03E1 /* WM_DDE_TERMINATE */)) {
        st->got_reply = true;
        st->reply_msg = m;
        st->reply_wp = wp;
        st->reply_lp = lp;
        return 0;
    }
    return dwp ? dwp(h, m, wp, lp) : 0;
}
static LRESULT WINAPI raw_dde_cli_proc_w(HWND h, UINT m, WPARAM wp, LPARAM lp) { return raw_dde_cli_proc_common(h, m, wp, lp, true); }
static LRESULT WINAPI raw_dde_cli_proc_a(HWND h, UINT m, WPARAM wp, LPARAM lp) { return raw_dde_cli_proc_common(h, m, wp, lp, false); }

static LRESULT raw_dde_srv_proc_common(HWND h, UINT m, WPARAM wp, LPARAM lp, bool wide)
{
    auto gwl = (LONG_PTR (WINAPI *)(HWND, int))TT_BL_CACHED("user32", "GetWindowLongPtrW");
    auto dwp = (LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))(wide ? TT_BL_CACHED("user32", "DefWindowProcW") : TT_BL_CACHED("user32", "DefWindowProcA"));
    DWORD inst_id = gwl ? (DWORD)(uintptr_t)gwl(h, -21 /* GWLP_USERDATA */) : 0;
    if (!inst_id) return dwp ? dwp(h, m, wp, lp) : 0;

    if (m == 0x03E0 /* WM_DDE_INITIATE */) {
        HWND cli = (HWND)wp;
        WORD aSvc = (WORD)((UINT_PTR)lp & 0xFFFF);
        WORD aTop = (WORD)(((UINT_PTR)lp >> 16) & 0xFFFF);
        auto ggn = (UINT (WINAPI *)(WORD, WCHAR *, int))TT_BL_CACHED("kernel32", "GlobalGetAtomNameW");
        auto gaa = (WORD (WINAPI *)(const WCHAR *))TT_BL_CACHED("kernel32", "GlobalAddAtomW");
        auto sm  = (LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))TT_BL_CACHED("user32", "SendMessageW");
        auto gcn = (int (WINAPI *)(HWND, WCHAR *, int))TT_BL_CACHED("user32", "GetClassNameW");
        if (!ggn || !gaa || !sm) return 0;

        bool is_ddeml_cli = false;
        if (gcn && cli) {
            WCHAR cls[64] = {};
            int cl = gcn(cli, cls, 64);
            if (cl > 0) {
                std::u16string cs((const char16_t *)cls, (size_t)cl);
                is_ddeml_cli = (cs == u"TitaniaDdeClientA" || cs == u"TitaniaDdeClientW");
            }
        }

        WCHAR svc_buf[260] = {}, top_buf[260] = {};
        if (aSvc) ggn(aSvc, svc_buf, 260);
        if (aTop) ggn(aTop, top_buf, 260);
        std::u16string svc_str((const char16_t *)svc_buf);
        std::u16string top_str((const char16_t *)top_buf);

        std::u16string svc_low = svc_str.empty() ? std::u16string() : to_lower_u16(svc_str);
        PFNCALLBACK_ cb = nullptr;
        DWORD af_cmd = 0;
        bool unicode = true;
        HANDLE hszSvc = nullptr, hszTop = nullptr;
        pthread_mutex_lock(&dde_lock);
        DdeInstance *in = find_inst_locked(inst_id);
        if (in && in->cb && !(in->af_cmd & (APPCMD_CLIENTONLY_ | CBF_FAIL_CONNECTIONS_)) && !in->services.empty()) {
            bool match = svc_str.empty() || !in->filter_on;
            if (!match) {
                for (HANDLE sh : in->services) {
                    if (DdeString *ds = find_hsz_locked(sh)) {
                        if (ds->lower == svc_low) { match = true; break; }
                    }
                }
            }
            if (match) {
                cb = in->cb;
                af_cmd = in->af_cmd;
                unicode = in->unicode;
                hszSvc = svc_str.empty() ? in->services[0] : hsz_intern_locked(0, svc_str, true);
                if (svc_str.empty() && hszSvc) {
                    hsz_add_internal_ref_locked(hszSvc);
                    if (DdeString *ds = find_hsz_locked(hszSvc)) {
                        if (tt::try_str_reserve(svc_str, ds->text.size())) svc_str = ds->text;
                    }
                }
                hszTop = top_str.empty() ? nullptr : hsz_intern_locked(0, top_str, true);
            }
        }
        pthread_mutex_unlock(&dde_lock);
        if (!cb || !hszSvc) return 0;

        {
            tt::UnwindUndo u_svc(hszSvc, dde_unwind_release_hsz);
            tt::UnwindUndo u_top(hszTop, dde_unwind_release_hsz);
            CONVCONTEXT_ cc = default_conv_context(unicode);
            HANDLE ok = call_dde_cb(cb, XTYP_CONNECT_, 0, nullptr, hszTop, hszSvc, nullptr, is_ddeml_cli ? (ULONG_PTR)&cc : 0, 0);
            if (ok) {
                HANDLE hConv = nullptr;
                pthread_mutex_lock(&dde_lock);
                if (find_inst_locked(inst_id)) {
                    std::unique_ptr<DdeConv> c(new (std::nothrow) DdeConv());
                    if (c && tt::try_hash_insert_probe(convs)) hConv = alloc_conv_handle_locked();
                    if (c && hConv) {
                        c->handle = hConv;
                        c->inst_id = inst_id;
                        c->is_client = false;
                        c->hsz_svc_partner = hszSvc;
                        c->hsz_service_req = hszSvc;
                        c->hsz_topic = hszTop;
                        c->status = ST_CONNECTED_;
                        c->convst = XST_CONNECTED_;
                        c->ctx = cc;
                        c->raw_client = cli;
                        c->raw_server = h;
                        hsz_add_internal_ref_locked(hszSvc);
                        hsz_add_internal_ref_locked(hszSvc);
                        hsz_add_internal_ref_locked(hszTop);
                        convs[(uintptr_t)hConv] = std::move(c);
                    }
                }
                pthread_mutex_unlock(&dde_lock);
                if (hConv) {
                    WORD ackSvc = svc_str.empty() ? 0 : gaa((const WCHAR *)svc_str.c_str());
                    WORD ackTop = top_str.empty() ? 0 : gaa((const WCHAR *)top_str.c_str());
                    LPARAM ack_lp = (LPARAM)(DWORD)(((DWORD)ackTop << 16) | (WORD)ackSvc);
                    sm(cli, 0x03E4 /* WM_DDE_ACK */, (WPARAM)h, ack_lp);
                    if (!(af_cmd & CBF_SKIP_CONNECT_CONFIRMS_))
                        call_dde_cb(cb, XTYP_CONNECT_CONFIRM_, 0, hConv, hszTop, hszSvc, nullptr, 0, 0);
                }
            }
        }
        pthread_mutex_lock(&dde_lock);
        hsz_release_internal_ref_locked(hszSvc);
        hsz_release_internal_ref_locked(hszTop);
        pthread_mutex_unlock(&dde_lock);
        return 0;
    }
    if (m == 0x03E6 /* WM_DDE_REQUEST */) {
        HWND cli = (HWND)wp;
        if (!cli) return 0;
        auto unpack = (BOOL (WINAPI *)(UINT, LPARAM, UINT_PTR *, UINT_PTR *))TT_BL_CACHED("user32", "UnpackDDElParam");
        auto pack = (LPARAM (WINAPI *)(UINT, UINT_PTR, UINT_PTR))TT_BL_CACHED("user32", "PackDDElParam");
        auto pm = (BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM))TT_BL_CACHED("user32", "PostMessageW");
        auto ggn = (UINT (WINAPI *)(WORD, WCHAR *, int))TT_BL_CACHED("kernel32", "GlobalGetAtomNameW");
        UINT_PTR lo = 0, hi = 0;
        if (unpack) unpack(0x03E6, lp, &lo, &hi);
        UINT wFmt = (UINT)(WORD)lo;
        WORD aItem = (WORD)hi;
        WCHAR item_buf[260] = {};
        if (aItem && ggn) ggn(aItem, item_buf, 260);
        std::u16string item_str((const char16_t *)item_buf);

        PFNCALLBACK_ cb = nullptr;
        HANDLE hConv = nullptr, hszTop = nullptr, hszItem = nullptr;
        pthread_mutex_lock(&dde_lock);
        DdeInstance *in = find_inst_locked(inst_id);
        if (in && in->cb && !(in->af_cmd & CBF_FAIL_REQUESTS_)) {
            for (const auto &kv : convs) {
                if (kv.second && kv.second->inst_id == inst_id && !kv.second->is_client && kv.second->raw_client == cli) {
                    hConv = kv.second->handle;
                    hszTop = kv.second->hsz_topic;
                    hsz_add_internal_ref_locked(hszTop);
                    hszItem = item_str.empty() ? nullptr : hsz_intern_locked(0, item_str, true);
                    cb = in->cb;
                    break;
                }
            }
        }
        pthread_mutex_unlock(&dde_lock);

        HANDLE ret = nullptr;
        if (cb && hConv) {
            tt::UnwindUndo u_top(hszTop, dde_unwind_release_hsz);
            tt::UnwindUndo u_item(hszItem, dde_unwind_release_hsz);
            ret = call_dde_cb(cb, XTYP_REQUEST_, wFmt, hConv, hszTop, hszItem, nullptr, 0, 0);
        }
        bool sent_data = false;
        if (ret && ret != cbr_block()) {
            DdeBytes dbytes;
            UINT dfmt = wFmt;
            bool found_data = false;
            pthread_mutex_lock(&dde_lock);
            if (DdeData *dd = find_data_locked(ret)) {
                bool copied = dd->bytes.empty() || dbytes.resize_zero(dd->bytes.size());
                if (copied) {
                    if (!dd->bytes.empty()) memcpy(dbytes.data(), dd->bytes.data(), dd->bytes.size());
                    if (dd->fmt) dfmt = dd->fmt;
                    found_data = true;
                }
                if (!dd->app_owned) data_handles.erase((uintptr_t)ret);
            }
            pthread_mutex_unlock(&dde_lock);
            size_t alloc_sz = 0;
            if (found_data && pack && pm && !__builtin_add_overflow((size_t)4, dbytes.size(), &alloc_sz)) {
                void *hg = tt_GlobalAlloc(0x2002 /* GMEM_DDESHARE | GMEM_MOVEABLE */, alloc_sz);
                if (hg) {
                    BYTE *p = (BYTE *)tt_GlobalLock(hg);
                    if (p) {
                        WORD flags = 0x3000; /* fResponse | fRelease */
                        SHORT fmt = (SHORT)dfmt;
                        memcpy(p, &flags, 2);
                        memcpy(p + 2, &fmt, 2);
                        if (!dbytes.empty()) memcpy(p + 4, dbytes.data(), dbytes.size());
                        tt_GlobalUnlock(hg);
                        bool foreign_cli = cli && tt_xwin_owner(cli, nullptr) != 0;
                        LPARAM data_lp = pack(0x03E5 /* WM_DDE_DATA */, (UINT_PTR)hg, aItem);
                        if (pm(cli, 0x03E5, (WPARAM)h, data_lp)) {
                            sent_data = true;
                            if (foreign_cli) tt_GlobalFree(hg);
                        } else {
                            if (auto flp = (BOOL (WINAPI *)(UINT, LPARAM))TT_BL_CACHED("user32", "FreeDDElParam"))
                                flp(0x03E5, data_lp);
                            tt_GlobalFree(hg);
                        }
                    } else tt_GlobalFree(hg);
                }
            }
        }
        if (!sent_data && pack && pm) {
            LPARAM ack_lp = pack(0x03E4 /* WM_DDE_ACK */, 0 /* DDE_FNOTPROCESSED */, aItem);
            if (!pm(cli, 0x03E4, (WPARAM)h, ack_lp)) {
                if (auto flp = (BOOL (WINAPI *)(UINT, LPARAM))TT_BL_CACHED("user32", "FreeDDElParam"))
                    flp(0x03E4, ack_lp);
            }
        }
        pthread_mutex_lock(&dde_lock);
        if (hszTop) hsz_release_internal_ref_locked(hszTop);
        if (hszItem) hsz_release_internal_ref_locked(hszItem);
        pthread_mutex_unlock(&dde_lock);
        return 0;
    }
    if (m == 0x03E7 /* WM_DDE_POKE */) {
        HWND cli = (HWND)wp;
        auto unpack = (BOOL (WINAPI *)(UINT, LPARAM, UINT_PTR *, UINT_PTR *))TT_BL_CACHED("user32", "UnpackDDElParam");
        auto reuse = (LPARAM (WINAPI *)(LPARAM, UINT, UINT, UINT_PTR, UINT_PTR))TT_BL_CACHED("user32", "ReuseDDElParam");
        auto free_lp = (BOOL (WINAPI *)(UINT, LPARAM))TT_BL_CACHED("user32", "FreeDDElParam");
        auto pm = (BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM))TT_BL_CACHED("user32", "PostMessageW");
        auto ggn = (UINT (WINAPI *)(WORD, WCHAR *, int))TT_BL_CACHED("kernel32", "GlobalGetAtomNameW");
        UINT_PTR lo = 0, hi = 0;
        if (unpack) unpack(0x03E7, lp, &lo, &hi);
        HANDLE hPoke = (HANDLE)lo;
        WORD aItem = (WORD)hi;
        bool foreign_cli = cli && tt_xwin_owner(cli, nullptr) != 0;
        if (!cli) {
            if (free_lp) free_lp(0x03E7, lp);
            return 0;
        }
        if (!hPoke) {
            if (reuse && pm) {
                LPARAM ack_lp = reuse(lp, 0x03E7, 0x03E4, 0, aItem);
                if (!pm(cli, 0x03E4, (WPARAM)h, ack_lp) && free_lp) free_lp(0x03E4, ack_lp);
            } else if (free_lp) {
                free_lp(0x03E7, lp);
            }
            return 0;
        }
        WORD pflags = 0;
        UINT wFmt = 0;
        tt::TryBuf bytes;
        bool valid_poke = false;
        SIZE_T sz = tt_GlobalSize(hPoke);
        if (sz >= 4 && (size_t)(sz - 4) <= (size_t)UINT32_MAX) {
            if (BYTE *p = (BYTE *)tt_GlobalLock(hPoke)) {
                SHORT fmt = 0;
                bool ok = tt_probe_peek_copy(&pflags, p, 2) && tt_probe_peek_copy(&fmt, p + 2, 2);
                if (ok) {
                    wFmt = (UINT)(USHORT)fmt;
                    uint8_t tmp[4096];
                    size_t off = 0, pay = (size_t)(sz - 4);
                    while (off < pay && ok) {
                        size_t take = std::min(pay - off, sizeof tmp);
                        ok = tt_probe_peek_copy(tmp, p + 4 + off, take) && bytes.append(tmp, take);
                        off += take;
                    }
                }
                tt_GlobalUnlock(hPoke);
                valid_poke = ok;
            }
        }
        WCHAR item_buf[260] = {};
        if (aItem && ggn) ggn(aItem, item_buf, 260);
        std::u16string item_str((const char16_t *)item_buf);

        PFNCALLBACK_ cb = nullptr;
        HANDLE hConv = nullptr, hszTop = nullptr, hszItem = nullptr, hData = nullptr;
        if (valid_poke) {
            pthread_mutex_lock(&dde_lock);
            DdeInstance *in = find_inst_locked(inst_id);
            if (in && in->cb && !(in->af_cmd & CBF_FAIL_POKES_)) {
                for (const auto &kv : convs) {
                    if (kv.second && kv.second->inst_id == inst_id && !kv.second->is_client && kv.second->raw_client == cli) {
                        hConv = kv.second->handle;
                        hszTop = kv.second->hsz_topic;
                        hsz_add_internal_ref_locked(hszTop);
                        hszItem = item_str.empty() ? nullptr : hsz_intern_locked(0, item_str, true);
                        cb = in->cb;
                        hData = data_alloc_locked(inst_id, bytes.size() ? (const uint8_t *)bytes.data() : nullptr, bytes.size(), 0, wFmt, false);
                        break;
                    }
                }
            }
            pthread_mutex_unlock(&dde_lock);
        }

        UINT_PTR status = 0;
        if (cb && hConv && hData) {
            tt::UnwindUndo u_top(hszTop, dde_unwind_release_hsz);
            tt::UnwindUndo u_item(hszItem, dde_unwind_release_hsz);
            tt::UnwindUndo u_data(hData, dde_unwind_erase_data);
            HANDLE ret = call_dde_cb(cb, XTYP_POKE_, wFmt, hConv, hszTop, hszItem, hData, 0, 0);
            if (ret == (HANDLE)(uintptr_t)DDE_FACK_) status = DDE_FACK_;
            else if (ret == (HANDLE)(uintptr_t)DDE_FBUSY_) status = DDE_FBUSY_;
        }
        if (foreign_cli || ((status & DDE_FACK_) && (pflags & 0x2000 /* fRelease */))) tt_GlobalFree(hPoke);
        if (reuse && pm) {
            LPARAM ack_lp = reuse(lp, 0x03E7, 0x03E4, status, aItem);
            if (!pm(cli, 0x03E4, (WPARAM)h, ack_lp) && free_lp) free_lp(0x03E4, ack_lp);
        } else if (free_lp) {
            free_lp(0x03E7, lp);
        }
        pthread_mutex_lock(&dde_lock);
        if (hData) data_handles.erase((uintptr_t)hData);
        if (hszTop) hsz_release_internal_ref_locked(hszTop);
        if (hszItem) hsz_release_internal_ref_locked(hszItem);
        pthread_mutex_unlock(&dde_lock);
        return 0;
    }
    if (m == 0x03E8 /* WM_DDE_EXECUTE */) {
        HWND cli = (HWND)wp;
        auto unpack = (BOOL (WINAPI *)(UINT, LPARAM, UINT_PTR *, UINT_PTR *))TT_BL_CACHED("user32", "UnpackDDElParam");
        auto reuse = (LPARAM (WINAPI *)(LPARAM, UINT, UINT, UINT_PTR, UINT_PTR))TT_BL_CACHED("user32", "ReuseDDElParam");
        auto pm  = (BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM))TT_BL_CACHED("user32", "PostMessageW");
        auto is_uni_win = (BOOL (WINAPI *)(HWND))TT_BL_CACHED("user32", "IsWindowUnicode");
        UINT_PTR lo = 0, hi = 0;
        if (lp && unpack) unpack(0x03E8, lp, &lo, &hi);
        HANDLE hMem = (HANDLE)hi;
        bool foreign_cli = cli && tt_xwin_owner(cli, nullptr) != 0;
        if (!cli || !hMem) {
            if (foreign_cli && hMem) tt_GlobalFree(hMem);
            return 0;
        }

        tt::TryBuf bytes;
        SIZE_T sz = tt_GlobalSize(hMem);
        bool exec_ok = (sz == 0);
        if (sz > 0 && sz <= (size_t)UINT32_MAX) {
            if (void *p = tt_GlobalLock(hMem)) {
                uint8_t tmp[4096];
                size_t off = 0;
                bool ok = true;
                while (off < sz && ok) {
                    size_t take = std::min((size_t)sz - off, sizeof tmp);
                    ok = tt_probe_peek_copy(tmp, (const uint8_t *)p + off, take) && bytes.append(tmp, take);
                    off += take;
                }
                if (!ok) bytes = tt::TryBuf();
                exec_ok = ok;
                tt_GlobalUnlock(hMem);
            }
        }

        bool srv_unicode = wide;
        bool cli_unicode = is_uni_win ? (is_uni_win(cli) != FALSE) : true;
        /* Win11 DDEML server-side WM_DDE_EXECUTE A/W heuristic (matches MaybeTranslateExecuteData):
         * ASCII-leading UTF-16LE (b[0] != 0 && b[1] == 0) is recognized as Unicode; otherwise ANSI. */
        const uint8_t *bptr = (const uint8_t *)bytes.data();
        bool looks_uni = (bytes.size() >= 2 && bptr[0] != 0 && bptr[1] == 0);
        if (exec_ok && bytes.size() > 0) {
            tt::TryBuf conv;
            if (!srv_unicode) {
                if (looks_uni && dde_exec_w_to_a(bptr, bytes.size(), conv)) bytes.swap(conv);
            } else {
                if (!looks_uni) {
                    if (dde_exec_a_to_w(bptr, bytes.size(), conv)) bytes.swap(conv);
                } else if (!cli_unicode) {
                    tt::TryBuf a;
                    if (dde_exec_w_to_a(bptr, bytes.size(), a) &&
                        dde_exec_a_to_w((const uint8_t *)a.data(), a.size(), conv))
                        bytes.swap(conv);
                }
            }
        }

        PFNCALLBACK_ cb = nullptr;
        HANDLE hConv = nullptr, hszTop = nullptr, hData = nullptr;
        if (exec_ok) {
            pthread_mutex_lock(&dde_lock);
            DdeInstance *in = find_inst_locked(inst_id);
            if (in && in->cb && !(in->af_cmd & CBF_FAIL_EXECUTES_)) {
                for (const auto &kv : convs) {
                    if (kv.second && kv.second->inst_id == inst_id && !kv.second->is_client && kv.second->raw_client == cli) {
                        hConv = kv.second->handle;
                        hszTop = kv.second->hsz_topic;
                        hsz_add_internal_ref_locked(hszTop);
                        cb = in->cb;
                        hData = data_alloc_locked(inst_id, bytes.size() ? (const uint8_t *)bytes.data() : nullptr, bytes.size(), 0, 0, false);
                        break;
                    }
                }
            }
            pthread_mutex_unlock(&dde_lock);
        }

        UINT_PTR status = 0;
        if (cb && hConv && hData) {
            tt::UnwindUndo u_top(hszTop, dde_unwind_release_hsz);
            tt::UnwindUndo u_data(hData, dde_unwind_erase_data);
            HANDLE ret = call_dde_cb(cb, XTYP_EXECUTE_, 0, hConv, hszTop, nullptr, hData, 0, 0);
            if (ret == (HANDLE)(uintptr_t)DDE_FACK_) status = DDE_FACK_;
            else if (ret == (HANDLE)(uintptr_t)DDE_FBUSY_) status = DDE_FBUSY_;
        }
        if (reuse && pm) {
            LPARAM ack_lp = reuse(lp, 0x03E8, 0x03E4, status, (UINT_PTR)hMem);
            if (!pm(cli, 0x03E4, (WPARAM)h, ack_lp)) {
                if (auto flp = (BOOL (WINAPI *)(UINT, LPARAM))TT_BL_CACHED("user32", "FreeDDElParam"))
                    flp(0x03E4, ack_lp);
            }
        }
        if (foreign_cli && hMem) tt_GlobalFree(hMem);
        pthread_mutex_lock(&dde_lock);
        if (hData) data_handles.erase((uintptr_t)hData);
        if (hszTop) hsz_release_internal_ref_locked(hszTop);
        pthread_mutex_unlock(&dde_lock);
        return 0;
    }
    if (m == 0x03E1 /* WM_DDE_TERMINATE */) {
        HWND cli = (HWND)wp;
        auto pm = (BOOL (WINAPI *)(HWND, UINT, WPARAM, LPARAM))TT_BL_CACHED("user32", "PostMessageW");
        PFNCALLBACK_ cb = nullptr;
        DWORD af_cmd = 0;
        HANDLE hConv = nullptr;
        pthread_mutex_lock(&dde_lock);
        DdeInstance *in = find_inst_locked(inst_id);
        for (auto it = convs.begin(); it != convs.end(); ++it) {
            if (it->second && it->second->inst_id == inst_id && !it->second->is_client && it->second->raw_client == cli) {
                hConv = it->second->handle;
                if (in) { cb = in->cb; af_cmd = in->af_cmd; }
                hsz_release_internal_ref_locked(it->second->hsz_svc_partner);
                hsz_release_internal_ref_locked(it->second->hsz_service_req);
                hsz_release_internal_ref_locked(it->second->hsz_topic);
                convs.erase(it);
                break;
            }
        }
        pthread_mutex_unlock(&dde_lock);
        if (cb && hConv && !(af_cmd & CBF_SKIP_DISCONNECTS_))
            call_dde_cb(cb, XTYP_DISCONNECT_, 0, hConv, nullptr, nullptr, nullptr, 0, 0);
        if (hConv && pm && cli) pm(cli, 0x03E1, (WPARAM)h, 0);
        return 0;
    }
    return dwp ? dwp(h, m, wp, lp) : 0;
}
static LRESULT WINAPI raw_dde_srv_proc_w(HWND h, UINT m, WPARAM wp, LPARAM lp) { return raw_dde_srv_proc_common(h, m, wp, lp, true); }
static LRESULT WINAPI raw_dde_srv_proc_a(HWND h, UINT m, WPARAM wp, LPARAM lp) { return raw_dde_srv_proc_common(h, m, wp, lp, false); }

static pthread_once_t raw_dde_cls_once = PTHREAD_ONCE_INIT;
static void register_raw_dde_cls(void)
{
    struct WNDCLASSW_ { UINT style; LRESULT (WINAPI *proc)(HWND, UINT, WPARAM, LPARAM); int ce, we; HINSTANCE inst; HANDLE ic, cur, br; const WCHAR *menu, *name; };
    struct WNDCLASSA_ { UINT style; LRESULT (WINAPI *proc)(HWND, UINT, WPARAM, LPARAM); int ce, we; HINSTANCE inst; HANDLE ic, cur, br; const char *menu, *name; };
    typedef WORD (WINAPI *rcw_t)(const WNDCLASSW_ *);
    typedef WORD (WINAPI *rca_t)(const WNDCLASSA_ *);
    auto rcw = (rcw_t)TT_BL_CACHED("user32", "RegisterClassW");
    auto rca = (rca_t)TT_BL_CACHED("user32", "RegisterClassA");
    if (rcw) {
        WNDCLASSW_ wc = {};
        wc.proc = raw_dde_cli_proc_w;
        wc.name = (const WCHAR *)u"TitaniaDdeClientW";
        rcw(&wc);
        wc.proc = raw_dde_srv_proc_w;
        wc.name = (const WCHAR *)u"TitaniaDdeServerW";
        rcw(&wc);
    }
    if (rca) {
        WNDCLASSA_ wc = {};
        wc.proc = raw_dde_cli_proc_a;
        wc.name = "TitaniaDdeClientA";
        rca(&wc);
        wc.proc = raw_dde_srv_proc_a;
        wc.name = "TitaniaDdeServerA";
        rca(&wc);
    }
}

struct RawInitUndo {
    HWND cli = nullptr;
    WORD aSvc = 0;
    WORD aTop = 0;
    RawDdeState st = {};
};
static void raw_init_unwind(void *p)
{
    auto *u = (RawInitUndo *)p;
    if (!u) return;
    if (u->cli) {
        if (auto swl = (LONG_PTR (WINAPI *)(HWND, int, LONG_PTR))TT_BL_CACHED("user32", "SetWindowLongPtrW"))
            swl(u->cli, -21 /* GWLP_USERDATA */, 0);
    }
    if (auto gda = (WORD (WINAPI *)(WORD))TT_BL_CACHED("kernel32", "GlobalDeleteAtom")) {
        if (u->aSvc) gda(u->aSvc);
        if (u->aTop) gda(u->aTop);
    }
    if (u->cli) {
        if (auto dw = (BOOL (WINAPI *)(HWND))TT_BL_CACHED("user32", "DestroyWindow"))
            dw(u->cli);
    }
    delete u;
}

struct RawTxUndo {
    HWND cli = nullptr;
    UINT base_type = 0;
    WORD aItem = 0;
    void *sent_hg = nullptr;
    RawDdeState st = {};
};
static void raw_tx_unwind(void *p)
{
    auto *u = (RawTxUndo *)p;
    if (!u) return;
    if (auto swl = (LONG_PTR (WINAPI *)(HWND, int, LONG_PTR))TT_BL_CACHED("user32", "SetWindowLongPtrW"))
        swl(u->cli, -21 /* GWLP_USERDATA */, 0);
    if (u->sent_hg && (!u->st.got_reply || u->base_type == XTYP_EXECUTE_)) tt_GlobalFree(u->sent_hg);
    if (u->aItem) {
        if (auto gda = (WORD (WINAPI *)(WORD))TT_BL_CACHED("kernel32", "GlobalDeleteAtom"))
            gda(u->aItem);
    }
    delete u;
}

static HANDLE establish_raw_conv(DWORD client_inst_id, HANDLE hszService, HANDLE hszTopic, const CONVCONTEXT_ &cc)
{
    typedef WORD (WINAPI *gaa_t)(const WCHAR *);
    typedef WORD (WINAPI *gda_t)(WORD);
    typedef HWND (WINAPI *cww_t)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HANDLE, HINSTANCE, void *);
    typedef HWND (WINAPI *cwa_t)(DWORD, const char *, const char *, DWORD, int, int, int, int, HWND, HANDLE, HINSTANCE, void *);
    typedef LONG_PTR (WINAPI *swl_t)(HWND, int, LONG_PTR);
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    typedef BOOL (WINAPI *dw_t)(HWND);
    auto gaa = (gaa_t)TT_BL_CACHED("kernel32", "GlobalAddAtomW");
    auto gda = (gda_t)TT_BL_CACHED("kernel32", "GlobalDeleteAtom");
    auto cww = (cww_t)TT_BL_CACHED("user32", "CreateWindowExW");
    auto cwa = (cwa_t)TT_BL_CACHED("user32", "CreateWindowExA");
    auto swl = (swl_t)TT_BL_CACHED("user32", "SetWindowLongPtrW");
    auto sm = (sm_t)TT_BL_CACHED("user32", "SendMessageW");
    auto dw = (dw_t)TT_BL_CACHED("user32", "DestroyWindow");
    if (!gaa || !gda || !cww || !cwa || !swl || !sm || !dw) return nullptr;

    WORD aSvc = 0, aTop = 0;
    bool cli_unicode = (cc.iCodePage == (int)CP_WINUNICODE_);
    {
        std::u16string svc, top;
        pthread_mutex_lock(&dde_lock);
        if (DdeInstance *in = find_inst_locked(client_inst_id)) cli_unicode = in->unicode;
        if (DdeString *s = find_hsz_locked(hszService)) svc = s->text;
        if (DdeString *t = find_hsz_locked(hszTopic)) top = t->text;
        pthread_mutex_unlock(&dde_lock);
        if (!svc.empty()) aSvc = gaa(reinterpret_cast<const WCHAR *>(svc.c_str()));
        if (!top.empty()) aTop = gaa(reinterpret_cast<const WCHAR *>(top.c_str()));
    }

    RawInitUndo *iu = new (std::nothrow) RawInitUndo{ nullptr, aSvc, aTop, {} };
    if (!iu) {
        if (aSvc) gda(aSvc);
        if (aTop) gda(aTop);
        return nullptr;
    }

    pthread_once(&raw_dde_cls_once, register_raw_dde_cls);
    HWND cli = nullptr;
    {
        tt::UnwindUndo init_undo(iu, raw_init_unwind);
        cli = cli_unicode
            ? cww(0, (const WCHAR *)u"TitaniaDdeClientW", (const WCHAR *)u"", 0, 0, 0, 0, 0, nullptr, nullptr, nullptr, nullptr)
            : cwa(0, "TitaniaDdeClientA", "", 0, 0, 0, 0, 0, nullptr, nullptr, nullptr, nullptr);
        if (!cli) {
            init_undo.end();
            raw_init_unwind(iu);
            return nullptr;
        }
        iu->cli = cli;
        iu->st.initiating = true;
        swl(cli, -21 /* GWLP_USERDATA */, (LONG_PTR)&iu->st);
        LPARAM lp = (LPARAM)(DWORD)(((DWORD)aTop << 16) | (WORD)aSvc);
        sm((HWND)(LONG_PTR)0xFFFF /* HWND_BROADCAST */, 0x03E0 /* WM_DDE_INITIATE */, (WPARAM)cli, lp);
        init_undo.end();
    }
    swl(cli, -21 /* GWLP_USERDATA */, 0);

    HWND ack_server = iu->st.ack_server;
    delete iu;

    if (aSvc) gda(aSvc);
    if (aTop) gda(aTop);

    if (!ack_server) {
        dw(cli);
        return nullptr;
    }

    pthread_mutex_lock(&dde_lock);
    DdeInstance *in = find_inst_locked(client_inst_id);
    HANDLE hCli = in ? alloc_conv_handle_locked() : nullptr;
    if (!hCli) {
        pthread_mutex_unlock(&dde_lock);
        dw(cli);
        return nullptr;
    }
    std::unique_ptr<DdeConv> c(new (std::nothrow) DdeConv());
    if (!c || !tt::try_hash_insert_probe(convs)) {
        pthread_mutex_unlock(&dde_lock);
        dw(cli);
        return nullptr;
    }
    c->handle = hCli;
    c->inst_id = client_inst_id;
    c->is_client = true;
    c->hsz_svc_partner = hszService;
    c->hsz_service_req = hszService;
    c->hsz_topic = hszTopic;
    c->status = ST_CONNECTED_ | ST_CLIENT_ | DDE_FACK_;
    c->convst = XST_CONNECTED_;
    c->ctx = cc;
    c->raw_client = cli;
    c->raw_server = ack_server;
    hsz_add_internal_ref_locked(hszService);
    hsz_add_internal_ref_locked(hszService);
    hsz_add_internal_ref_locked(hszTopic);
    convs[(uintptr_t)hCli] = std::move(c);
    pthread_mutex_unlock(&dde_lock);
    return hCli;
}

static HANDLE raw_client_transaction(DWORD cli_inst_id, HWND cli_hwnd, HWND srv_hwnd, bool conv_unicode,
                                     UINT base_type, HANDLE hszItem, UINT wFmt,
                                     DdeBytes &&in_payload,
                                     DWORD dwTimeout, DWORD *pdwResult)
{
    const uint8_t *in_bytes = in_payload.empty() ? nullptr : in_payload.data();
    size_t in_len = in_payload.size();
    std::u16string item_str;
    if (hszItem) {
        pthread_mutex_lock(&dde_lock);
        if (DdeString *s = find_hsz_locked(hszItem)) item_str = s->text;
        pthread_mutex_unlock(&dde_lock);
    }

    typedef WORD (WINAPI *gaa_t)(const WCHAR *);
    typedef WORD (WINAPI *gda_t)(WORD);
    typedef LPARAM (WINAPI *pack_t)(UINT, UINT_PTR, UINT_PTR);
    typedef BOOL (WINAPI *unpack_t)(UINT, LPARAM, UINT_PTR *, UINT_PTR *);
    typedef BOOL (WINAPI *free_lp_t)(UINT, LPARAM);
    typedef BOOL (WINAPI *pm_t)(HWND, UINT, WPARAM, LPARAM);
    typedef LONG_PTR (WINAPI *swl_t)(HWND, int, LONG_PTR);
    typedef LRESULT (WINAPI *disp_t)(const MSG *);
    typedef DWORD (WINAPI *mwmo_t)(DWORD, const HANDLE *, BOOL, DWORD, DWORD);
    typedef BOOL (WINAPI *iwu_t)(HWND);
    auto gaa = (gaa_t)TT_BL_CACHED("kernel32", "GlobalAddAtomW");
    auto gda = (gda_t)TT_BL_CACHED("kernel32", "GlobalDeleteAtom");
    auto pack = (pack_t)TT_BL_CACHED("user32", "PackDDElParam");
    auto unpack = (unpack_t)TT_BL_CACHED("user32", "UnpackDDElParam");
    auto free_lp = (free_lp_t)TT_BL_CACHED("user32", "FreeDDElParam");
    auto pm = (pm_t)TT_BL_CACHED("user32", "PostMessageW");
    auto swl = (swl_t)TT_BL_CACHED("user32", "SetWindowLongPtrW");
    auto disp = (disp_t)TT_BL_CACHED("user32", "DispatchMessageW");
    auto mwmo = (mwmo_t)TT_BL_CACHED("user32", "MsgWaitForMultipleObjects");
    auto iwu = (iwu_t)TT_BL_CACHED("user32", "IsWindowUnicode");
    if (!gaa || !gda || !pack || !unpack || !free_lp || !pm || !swl || !disp || !mwmo) {
        pthread_mutex_lock(&dde_lock); set_inst_err_locked(cli_inst_id, DMLERR_SYS_ERROR_); pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }

    RawTxUndo *tu = new (std::nothrow) RawTxUndo{ cli_hwnd, base_type, 0, nullptr, {} };
    if (!tu) {
        pthread_mutex_lock(&dde_lock); set_inst_err_locked(cli_inst_id, DMLERR_MEMORY_ERROR_); pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    RawDdeState st = {};
    WORD aItem = 0;
    void *sent_hg = nullptr;
    BOOL posted = FALSE;
    {
        tt::UnwindUndo tx_undo(tu, raw_tx_unwind);
        swl(cli_hwnd, -21 /* GWLP_USERDATA */, (LONG_PTR)&tu->st);
        if (base_type == XTYP_REQUEST_) {
            tu->aItem = gaa(reinterpret_cast<const WCHAR *>(item_str.c_str()));
            LPARAM lp = (LPARAM)(DWORD)(((DWORD)tu->aItem << 16) | (WORD)wFmt);
            posted = pm(srv_hwnd, 0x03E6 /* WM_DDE_REQUEST */, (WPARAM)cli_hwnd, lp);
        } else if (base_type == XTYP_POKE_) {
            tu->aItem = gaa(reinterpret_cast<const WCHAR *>(item_str.c_str()));
            void *hg = tt_GlobalAlloc(0x0002 /* GMEM_MOVEABLE */, 4 + in_len);
            if (hg) {
                BYTE *p = (BYTE *)tt_GlobalLock(hg);
                if (p) {
                    WORD flags = 0x2000; /* fRelease = TRUE */
                    SHORT fmt = (SHORT)wFmt;
                    memcpy(p, &flags, 2);
                    memcpy(p + 2, &fmt, 2);
                    if (in_len) memcpy(p + 4, in_bytes, in_len);
                    tt_GlobalUnlock(hg);
                    LPARAM lp = pack(0x03E7 /* WM_DDE_POKE */, (UINT_PTR)hg, tu->aItem);
                    posted = pm(srv_hwnd, 0x03E7 /* WM_DDE_POKE */, (WPARAM)cli_hwnd, lp);
                    if (posted) tu->sent_hg = hg;
                    else { free_lp(0x03E7, lp); tt_GlobalFree(hg); }
                } else tt_GlobalFree(hg);
            }
        } else if (base_type == XTYP_EXECUTE_) {
            tt::TryBuf conv_buf;
            const uint8_t *send_ptr = in_bytes;
            size_t send_len = in_len;
            if (in_bytes && in_len && iwu) {
                bool cli_uni = iwu(cli_hwnd) != FALSE;
                bool srv_uni = iwu(srv_hwnd) != FALSE;
                if (conv_unicode && (!cli_uni || !srv_uni)) {
                    if (dde_exec_w_to_a(in_bytes, in_len, conv_buf)) {
                        send_ptr = (const uint8_t *)conv_buf.data(); send_len = conv_buf.size();
                    }
                } else if (!conv_unicode && cli_uni && srv_uni) {
                    if (dde_exec_a_to_w(in_bytes, in_len, conv_buf)) {
                        send_ptr = (const uint8_t *)conv_buf.data(); send_len = conv_buf.size();
                    }
                }
            }
            void *hg = tt_GlobalAlloc(0x0002 /* GMEM_MOVEABLE */, send_len ? send_len : 1);
            if (hg) {
                BYTE *p = (BYTE *)tt_GlobalLock(hg);
                if (p) {
                    if (send_len) memcpy(p, send_ptr, send_len);
                    else p[0] = 0;
                    tt_GlobalUnlock(hg);
                    posted = pm(srv_hwnd, 0x03E8 /* WM_DDE_EXECUTE */, (WPARAM)cli_hwnd, (LPARAM)hg);
                    if (posted) tu->sent_hg = hg;
                    else tt_GlobalFree(hg);
                } else tt_GlobalFree(hg);
            }
        }
        std::u16string().swap(item_str);
        in_payload = DdeBytes{};
        if (posted) {
            uint64_t t0 = tt_monotonic_100ns() / 10000;
            uint64_t limit = (dwTimeout == 0xFFFFFFFFu) ? 5000 : dwTimeout;
            tt::GuestScratch<MSG> msg;
            if (msg) {
                tt::UnwindUndo msg_undo(msg.heap ? (void *)msg.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
                while (!tu->st.got_reply) {
                    while (tt_user_take_msg(msg.get(), nullptr, 0x03E0 /* WM_DDE_FIRST */, 0x03E8 /* WM_DDE_LAST */) ||
                           tt_user_take_msg(msg.get(), cli_hwnd, 0, 0)) {
                        disp(msg.get());
                        if (tu->st.got_reply) break;
                    }
                    if (tu->st.got_reply) break;
                    uint64_t elapsed = (tt_monotonic_100ns() / 10000) - t0;
                    if (elapsed >= limit) break;
                    DWORD rem = (DWORD)(limit - elapsed);
                    mwmo(0, nullptr, FALSE, rem > 50 ? 50 : rem, 0x04FF /* QS_ALLINPUT */);
                }
            }
        }
        tx_undo.end();
    }
    swl(cli_hwnd, -21 /* GWLP_USERDATA */, 0);
    st = tu->st;
    aItem = tu->aItem;
    sent_hg = tu->sent_hg;
    delete tu;

    if (!posted) {
        if (aItem) gda(aItem);
        pthread_mutex_lock(&dde_lock); set_inst_err_locked(cli_inst_id, 0x400Cu /* DMLERR_POSTMSG_FAILED */); pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }

    if (!st.got_reply) {
        if (sent_hg) tt_GlobalFree(sent_hg);
        if (aItem) gda(aItem);
        pthread_mutex_lock(&dde_lock);
        DWORD err = base_type == XTYP_POKE_ ? DMLERR_POKEACKTIMEOUT_ : base_type == XTYP_EXECUTE_ ? DMLERR_EXECACKTIMEOUT_ : DMLERR_DATAACKTIMEOUT_;
        set_inst_err_locked(cli_inst_id, err);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    if (st.reply_msg == 0x03E5 /* WM_DDE_DATA */ && base_type == XTYP_REQUEST_) {
        UINT_PTR lo = 0, hi = 0;
        unpack(0x03E5, st.reply_lp, &lo, &hi);
        free_lp(0x03E5, st.reply_lp);
        HANDLE res_h = nullptr;
        bool ack_req = false;
        if (lo) {
            SIZE_T sz = tt_GlobalSize((void *)lo);
            BYTE *p = (BYTE *)tt_GlobalLock((void *)lo);
            if (p && sz >= 4) {
                WORD flags = 0; SHORT fmt = 0;
                size_t pay_len = (size_t)(sz - 4);
                std::unique_ptr<uint8_t[]> bounce;
                bool read_ok = tt_peek_copy(&flags, p, 2) && tt_peek_copy(&fmt, p + 2, 2);
                if (read_ok && pay_len > 0) {
                    if (pay_len > (size_t)UINT32_MAX) read_ok = false;
                    else {
                        bounce.reset(new (std::nothrow) uint8_t[pay_len]);
                        read_ok = bounce && tt_peek_copy(bounce.get(), p + 4, pay_len);
                    }
                }
                tt_GlobalUnlock((void *)lo);
                if (read_ok) {
                    ack_req = (flags & 0x8000 /* fAckReq */) != 0;
                    pthread_mutex_lock(&dde_lock);
                    res_h = data_alloc_locked(cli_inst_id, bounce ? bounce.get() : nullptr, pay_len, 0, (UINT)(USHORT)fmt, false);
                    pthread_mutex_unlock(&dde_lock);
                    if (flags & 0x2000 /* fRelease */) tt_GlobalFree((void *)lo);
                }
            } else if (p) tt_GlobalUnlock((void *)lo);
        }
        if (aItem) gda(aItem);
        DWORD zero_res = 0 /* DDE_FNOTPROCESSED */;
        if (pdwResult && !tt_poke_copy(pdwResult, &zero_res, sizeof zero_res)) {
            if (res_h) { pthread_mutex_lock(&dde_lock); data_handles.erase((uintptr_t)res_h); pthread_mutex_unlock(&dde_lock); }
            pthread_mutex_lock(&dde_lock); set_inst_err_locked(cli_inst_id, DMLERR_INVALIDPARAMETER_); pthread_mutex_unlock(&dde_lock);
            return nullptr;
        }
        /* Win11: fAckReq on a WM_DDE_DATA response to XTYP_REQUEST sets DMLERR_MEMORY_ERROR without posting WM_DDE_ACK. */
        if (!res_h || ack_req) {
            pthread_mutex_lock(&dde_lock); set_inst_err_locked(cli_inst_id, DMLERR_MEMORY_ERROR_); pthread_mutex_unlock(&dde_lock);
        }
        return res_h;
    }
    if (aItem) gda(aItem);
    if (st.reply_msg == 0x03E4 /* WM_DDE_ACK */) {
        UINT_PTR lo = 0, hi = 0;
        unpack(0x03E4, st.reply_lp, &lo, &hi);
        free_lp(0x03E4, st.reply_lp);
        DWORD status = (DWORD)(WORD)lo;
        if (sent_hg && (base_type == XTYP_EXECUTE_ || (base_type == XTYP_POKE_ && !(status & 0x8000 /* DDE_FACK */))))
            tt_GlobalFree(sent_hg);
        if (pdwResult && !tt_poke_copy(pdwResult, &status, sizeof status)) {
            pthread_mutex_lock(&dde_lock); set_inst_err_locked(cli_inst_id, DMLERR_INVALIDPARAMETER_); pthread_mutex_unlock(&dde_lock);
            return nullptr;
        }
        if (base_type == XTYP_REQUEST_) {
            pthread_mutex_lock(&dde_lock); set_inst_err_locked(cli_inst_id, DMLERR_NOTPROCESSED_); pthread_mutex_unlock(&dde_lock);
            return nullptr;
        }
        if (status & 0x8000 /* DDE_FACK */) return (HANDLE)(ULONG_PTR)1;
        pthread_mutex_lock(&dde_lock); set_inst_err_locked(cli_inst_id, DMLERR_NOTPROCESSED_); pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    if (sent_hg) tt_GlobalFree(sent_hg);
    pthread_mutex_lock(&dde_lock); set_inst_err_locked(cli_inst_id, DMLERR_SERVER_DIED_); pthread_mutex_unlock(&dde_lock);
    return nullptr;
}

} /* namespace */

/* ------------------------------------------------------------------ Instance lifecycle */

static UINT dde_init_common(DWORD *pidInst, PFNCALLBACK_ pfnCallback, DWORD afCmd, DWORD ulRes, bool unicode)
{
    if (ulRes != 0) return DMLERR_INVALIDPARAMETER_;
    if (!pidInst || !tt_mem_writable(pidInst, sizeof(DWORD))) return DMLERR_INVALIDPARAMETER_;

    DWORD existing = 0;
    if (!tt_probe_peek_copy(&existing, pidInst, sizeof existing)) return DMLERR_INVALIDPARAMETER_;

    pthread_mutex_lock(&dde_lock);
    if (existing != 0) {
        DdeInstance *in = find_inst_locked(existing);
        if (!in) {
            pthread_mutex_unlock(&dde_lock);
            return DMLERR_INVALIDPARAMETER_;
        }
        in->af_cmd = afCmd;
        in->filter_on = (afCmd & APPCMD_FILTERINITS_) != 0;
        pthread_mutex_unlock(&dde_lock);
        return DMLERR_NO_ERROR_;
    }

    /* pfnCallback may be NULL (e.g. APPCMD_CLIENTONLY synchronous clients) */

    DWORD id = 0;
    for (uint32_t tries = 0; tries < 0x100000u; tries++) {
        DWORD cand = next_inst_id++;
        if (cand == 0) cand = next_inst_id++;
        if (instances.find(cand) == instances.end()) { id = cand; break; }
    }
    if (!id) {
        pthread_mutex_unlock(&dde_lock);
        return DMLERR_MEMORY_ERROR_;
    }

    std::unique_ptr<DdeInstance> in(new (std::nothrow) DdeInstance());
    if (!in) {
        pthread_mutex_unlock(&dde_lock);
        return DMLERR_MEMORY_ERROR_;
    }
    in->id = id;
    in->cb = pfnCallback;
    in->af_cmd = afCmd;
    in->unicode = unicode;
    in->filter_on = (afCmd & APPCMD_FILTERINITS_) != 0;
    in->cb_state = EC_ENABLEALL_;
    in->last_error = DMLERR_NO_ERROR_;
    in->tid = gettid();
    if (!tt::try_hash_insert_probe(instances)) {
        pthread_mutex_unlock(&dde_lock);
        return DMLERR_MEMORY_ERROR_;
    }
    instances.emplace(id, std::move(in));
    pthread_mutex_unlock(&dde_lock);

    if (!tt_probe_poke_copy(pidInst, &id, sizeof id)) {
        pthread_mutex_lock(&dde_lock);
        instances.erase(id);
        pthread_mutex_unlock(&dde_lock);
        return DMLERR_INVALIDPARAMETER_;
    }
    return DMLERR_NO_ERROR_;
}

static WINAPI UINT tt_DdeInitializeW(DWORD *pidInst, PFNCALLBACK_ pfnCallback, DWORD afCmd, DWORD ulRes)
{
    return dde_init_common(pidInst, pfnCallback, afCmd, ulRes, true);
}

static WINAPI UINT tt_DdeInitializeA(DWORD *pidInst, PFNCALLBACK_ pfnCallback, DWORD afCmd, DWORD ulRes)
{
    return dde_init_common(pidInst, pfnCallback, afCmd, ulRes, false);
}

static WINAPI BOOL tt_DdeUninitialize(DWORD idInst)
{
    std::vector<HANDLE> to_disconnect;
    std::vector<PendingNotify> unreg_notes;
    auto *uc = new (std::nothrow) DdeUninitCleanup();
    if (!uc) return FALSE;
    uc->idInst = idInst;

    pthread_mutex_lock(&dde_lock);
    DdeInstance *in = find_inst_or_err_locked(idInst);
    if (!in) {
        pthread_mutex_unlock(&dde_lock);
        delete uc;
        return FALSE;
    }
    in->uninitializing = true;

    /* Collect all conversations owned by this instance */
    for (const auto &kv : convs) {
        if (kv.second && kv.second->inst_id == idInst &&
            tt::try_vec_grow(to_disconnect, to_disconnect.size() + 1u))
            to_disconnect.push_back(kv.second->handle);
    }

    /* Collect service unregistration notifications for other instances (validated per-target on dispatch) */
    for (HANDLE svc : in->services) {
        for (const auto &kv : instances) {
            DdeInstance *other = kv.second.get();
            if (!other || other->uninitializing || other->id == idInst || !other->cb) continue;
            if (other->af_cmd & CBF_SKIP_UNREGISTRATIONS_) continue;
            if (!tt::try_vec_grow(uc->held_hszs, uc->held_hszs.size() + 1u) ||
                !tt::try_vec_grow(unreg_notes, unreg_notes.size() + 1u))
                continue;
            hsz_add_internal_ref_locked(svc);
            uc->held_hszs.push_back(svc);
            PendingNotify n;
            n.target_inst = other->id;
            n.type = XTYP_UNREGISTER_;
            n.hsz1 = svc;
            n.hsz2 = svc;
            unreg_notes.push_back(n);
        }
        hsz_release_internal_ref_locked(svc);
    }
    std::sort(unreg_notes.begin(), unreg_notes.end(), [](const PendingNotify &a, const PendingNotify &b) {
        return a.target_inst < b.target_inst;
    });
    in->services.clear();
    HWND old_srv_hwnd = in->srv_hwnd;
    in->srv_hwnd = nullptr;

    /* Free conversation lists owned by this instance */
    for (auto it = conv_lists.begin(); it != conv_lists.end(); ) {
        if (it->second && it->second->inst_id == idInst) it = conv_lists.erase(it);
        else ++it;
    }

    /* Free data handles owned by this instance */
    for (auto it = data_handles.begin(); it != data_handles.end(); ) {
        if (it->second && it->second->owner_inst == idInst) it = data_handles.erase(it);
        else ++it;
    }

    pthread_mutex_unlock(&dde_lock);

    {
        tt::UnwindUndo u_uninit(uc, dde_unwind_uninit);
        for (HANDLE h : to_disconnect) disconnect_conv_impl(h);
        if (old_srv_hwnd) {
            auto swl = (LONG_PTR (WINAPI *)(HWND, int, LONG_PTR))TT_BL_CACHED("user32", "SetWindowLongPtrW");
            auto dw  = (BOOL (WINAPI *)(HWND))TT_BL_CACHED("user32", "DestroyWindow");
            if (swl) swl(old_srv_hwnd, -21, 0);
            if (dw) dw(old_srv_hwnd);
        }
        dispatch_notifications_unlocked(unreg_notes);
        u_uninit.end();
    }
    dde_unwind_uninit(uc);
    return TRUE;
}

static WINAPI UINT tt_DdeGetLastError(DWORD idInst)
{
    pthread_mutex_lock(&dde_lock);
    DdeInstance *in = find_inst_locked(idInst);
    if (!in) {
        UINT err = instances.empty() ? DMLERR_DLL_NOT_INITIALIZED_ : DMLERR_INVALIDPARAMETER_;
        pthread_mutex_unlock(&dde_lock);
        return err;
    }
    UINT err = in->last_error;
    in->last_error = DMLERR_NO_ERROR_;
    pthread_mutex_unlock(&dde_lock);
    return err;
}

static WINAPI BOOL tt_DdeEnableCallback(DWORD idInst, HANDLE hConv, UINT wCmd)
{
    if (wCmd != EC_ENABLEALL_ && wCmd != EC_ENABLEONE_ && wCmd != EC_DISABLE_ && wCmd != EC_QUERYWAITING_) {
        pthread_mutex_lock(&dde_lock);
        set_entry_err_locked(idInst, DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return FALSE;
    }

    pthread_mutex_lock(&dde_lock);
    DdeInstance *in = find_inst_or_err_locked(idInst);
    if (!in) {
        pthread_mutex_unlock(&dde_lock);
        return FALSE;
    }

    if (wCmd == EC_QUERYWAITING_) {
        if (hConv) {
            DdeConv *c = find_conv_locked(hConv);
            if (!c || c->inst_id != idInst) {
                in->last_error = DMLERR_INVALIDPARAMETER_;
                pthread_mutex_unlock(&dde_lock);
                return FALSE;
            }
        }
        pthread_mutex_unlock(&dde_lock);
        return FALSE; /* synchronous in-process engine has no queued waiting callbacks */
    }

    auto apply = [&](DdeConv *c) {
        if (wCmd == EC_ENABLEALL_) c->status &= ~(ST_BLOCKED_ | ST_BLOCKNEXT_);
        else if (wCmd == EC_DISABLE_) { c->status &= ~ST_BLOCKNEXT_; c->status |= ST_BLOCKED_; }
        else if (wCmd == EC_ENABLEONE_) { c->status &= ~ST_BLOCKED_; c->status |= ST_BLOCKNEXT_; }
    };

    if (hConv) {
        DdeConv *c = find_conv_locked(hConv);
        if (!c || c->inst_id != idInst) {
            in->last_error = DMLERR_INVALIDPARAMETER_;
            pthread_mutex_unlock(&dde_lock);
            return FALSE;
        }
        apply(c);
    } else {
        in->cb_state = wCmd;
        for (auto &kv : convs) {
            if (kv.second && kv.second->inst_id == idInst) apply(kv.second.get());
        }
    }
    pthread_mutex_unlock(&dde_lock);
    return TRUE;
}

/* ------------------------------------------------------------------ String handles (HSZ) */

static HANDLE dde_intern_string_u16(DWORD idInst, const std::u16string &str)
{
    pthread_mutex_lock(&dde_lock);
    DdeInstance *in = find_inst_or_err_locked(idInst);
    if (!in) {
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    HANDLE h = hsz_intern_locked(idInst, str);
    if (!h) in->last_error = DMLERR_MEMORY_ERROR_;
    pthread_mutex_unlock(&dde_lock);
    return h;
}

static WINAPI HANDLE tt_DdeCreateStringHandleA(DWORD idInst, LPCSTR psz, int iCodePage);
static WINAPI HANDLE tt_DdeCreateStringHandleW(DWORD idInst, LPCWSTR psz, int iCodePage)
{
    if (iCodePage == (int)CP_WINANSI_) return tt_DdeCreateStringHandleA(idInst, reinterpret_cast<LPCSTR>(psz), iCodePage);
    if (iCodePage != 0 && iCodePage != (int)CP_WINUNICODE_) {
        pthread_mutex_lock(&dde_lock);
        set_entry_err_locked(idInst, DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    size_t len = 0;
    if (!psz || !tt_safe_wcsnlen(psz, MAX_DDE_STRING_CHARS + 1, &len)) {
        pthread_mutex_lock(&dde_lock);
        set_entry_err_locked(idInst, DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    if (len == 0) return nullptr;
    if (len > MAX_DDE_STRING_CHARS) len = MAX_DDE_STRING_CHARS;

    std::u16string str;
    if (!tt::try_str_reset_resize(str, len)) {
        pthread_mutex_lock(&dde_lock);
        set_entry_err_locked(idInst, DMLERR_MEMORY_ERROR_);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    if (!tt_probe_peek_copy(str.data(), psz, len * sizeof(WCHAR))) {
        pthread_mutex_lock(&dde_lock);
        set_entry_err_locked(idInst, DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    return dde_intern_string_u16(idInst, str);
}

static WINAPI HANDLE tt_DdeCreateStringHandleA(DWORD idInst, LPCSTR psz, int iCodePage)
{
    if (iCodePage == (int)CP_WINUNICODE_) return tt_DdeCreateStringHandleW(idInst, reinterpret_cast<LPCWSTR>(psz), iCodePage);
    if (iCodePage != 0 && iCodePage != (int)CP_WINANSI_) {
        pthread_mutex_lock(&dde_lock);
        set_entry_err_locked(idInst, DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    size_t len = 0;
    if (!psz || !tt_safe_strnlen(psz, 1, MAX_DDE_STRING_CHARS + 1, &len)) {
        pthread_mutex_lock(&dde_lock);
        set_entry_err_locked(idInst, DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    if (len == 0) return nullptr;
    if (len > MAX_DDE_STRING_CHARS) len = MAX_DDE_STRING_CHARS;

    std::string astr;
    if (!tt::try_str_reset_resize(astr, len)) {
        pthread_mutex_lock(&dde_lock);
        set_entry_err_locked(idInst, DMLERR_MEMORY_ERROR_);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    if (!tt_probe_peek_copy(astr.data(), psz, len)) {
        pthread_mutex_lock(&dde_lock);
        set_entry_err_locked(idInst, DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    size_t actual_len = strnlen(astr.data(), len);
    if (actual_len == 0) return nullptr;
    astr.resize(actual_len);

    WCHAR *w = tt_acp2w(astr.c_str(), -1);
    if (!w) {
        pthread_mutex_lock(&dde_lock);
        set_entry_err_locked(idInst, DMLERR_MEMORY_ERROR_);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    size_t wlen = tt_wcslen(w);
    if (wlen > MAX_DDE_STRING_CHARS) wlen = MAX_DDE_STRING_CHARS;
    std::u16string str;
    if (!tt::try_str_reserve(str, wlen)) {
        free(w);
        pthread_mutex_lock(&dde_lock);
        set_entry_err_locked(idInst, DMLERR_MEMORY_ERROR_);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    str.assign(reinterpret_cast<const char16_t *>(w), wlen);
    free(w);
    if (str.empty()) return nullptr;
    return dde_intern_string_u16(idInst, str);
}

static WINAPI BOOL tt_DdeKeepStringHandle(DWORD idInst, HANDLE hsz)
{
    if (!hsz) return TRUE;
    pthread_mutex_lock(&dde_lock);
    DdeInstance *in = find_inst_or_err_locked(idInst);
    if (!in) {
        pthread_mutex_unlock(&dde_lock);
        return FALSE;
    }
    DdeString *s = find_hsz_locked(hsz);
    if (!s) {
        in->last_error = DMLERR_INVALIDPARAMETER_;
        pthread_mutex_unlock(&dde_lock);
        return FALSE;
    }
    uint32_t &rc = s->inst_refs[idInst];
    if (rc < UINT32_MAX) rc++;
    pthread_mutex_unlock(&dde_lock);
    return TRUE;
}

static WINAPI BOOL tt_DdeFreeStringHandle(DWORD idInst, HANDLE hsz)
{
    if (!hsz) return TRUE;
    pthread_mutex_lock(&dde_lock);
    DdeInstance *in = find_inst_or_err_locked(idInst);
    if (!in) {
        pthread_mutex_unlock(&dde_lock);
        return FALSE;
    }
    DdeString *s = find_hsz_locked(hsz);
    if (!s) {
        in->last_error = DMLERR_INVALIDPARAMETER_;
        pthread_mutex_unlock(&dde_lock);
        return FALSE;
    }
    auto rit = s->inst_refs.find(idInst);
    if (rit != s->inst_refs.end()) {
        if (rit->second > 1) rit->second--;
        else s->inst_refs.erase(rit);
    }
    if (s->total_refs() == 0) {
        strings_by_lower.erase(s->lower);
        strings_by_handle.erase((uintptr_t)hsz);
    }
    pthread_mutex_unlock(&dde_lock);
    return TRUE;
}

static WINAPI DWORD tt_DdeQueryStringA(DWORD idInst, HANDLE hsz, LPSTR psz, DWORD cchMax, int iCodePage);
static WINAPI DWORD tt_DdeQueryStringW(DWORD idInst, HANDLE hsz, LPWSTR psz, DWORD cchMax, int iCodePage)
{
    if (iCodePage == (int)CP_WINANSI_) return tt_DdeQueryStringA(idInst, hsz, reinterpret_cast<LPSTR>(psz), cchMax, iCodePage);
    if (iCodePage != 0 && iCodePage != (int)CP_WINUNICODE_) {
        pthread_mutex_lock(&dde_lock);
        set_entry_err_locked(idInst, DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return 0;
    }

    std::u16string text;
    pthread_mutex_lock(&dde_lock);
    DdeInstance *in = find_inst_or_err_locked(idInst);
    if (!in) {
        pthread_mutex_unlock(&dde_lock);
        return 0;
    }
    if (!hsz) {
        /* Windows reads the NULL HSZ as an empty string and returns its size in bytes (Win11 26100). */
        pthread_mutex_unlock(&dde_lock);
        WCHAR nul = 0;
        if (psz && cchMax && tt_mem_writable(psz, sizeof nul)) tt_probe_poke_copy(psz, &nul, sizeof nul);
        return sizeof(WCHAR);
    }
    DdeString *s = find_hsz_locked(hsz);
    if (!s) {
        in->last_error = DMLERR_INVALIDPARAMETER_;
        pthread_mutex_unlock(&dde_lock);
        return 0;
    }
    text = s->text;
    pthread_mutex_unlock(&dde_lock);

    if (!psz) return (DWORD)text.size();
    if (cchMax == 0) return 0;

    size_t copy_chars = std::min<size_t>(text.size(), (size_t)cchMax - 1);
    size_t write_bytes = 0;
    if (__builtin_mul_overflow(copy_chars + 1, sizeof(WCHAR), &write_bytes) || !tt_mem_writable(psz, write_bytes)) {
        pthread_mutex_lock(&dde_lock);
        set_entry_err_locked(idInst, DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return 0;
    }
    WCHAR nul = 0;
    if ((copy_chars > 0 && !tt_probe_poke_copy(psz, text.data(), copy_chars * sizeof(WCHAR))) ||
        !tt_probe_poke_copy(psz + copy_chars, &nul, sizeof nul)) {
        pthread_mutex_lock(&dde_lock);
        set_entry_err_locked(idInst, DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return 0;
    }
    return (DWORD)copy_chars;
}

static WINAPI DWORD tt_DdeQueryStringA(DWORD idInst, HANDLE hsz, LPSTR psz, DWORD cchMax, int iCodePage)
{
    if (iCodePage == (int)CP_WINUNICODE_) return tt_DdeQueryStringW(idInst, hsz, reinterpret_cast<LPWSTR>(psz), cchMax, iCodePage);
    if (iCodePage != 0 && iCodePage != (int)CP_WINANSI_) {
        pthread_mutex_lock(&dde_lock);
        set_entry_err_locked(idInst, DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return 0;
    }

    std::u16string text;
    pthread_mutex_lock(&dde_lock);
    DdeInstance *in = find_inst_or_err_locked(idInst);
    if (!in) {
        pthread_mutex_unlock(&dde_lock);
        return 0;
    }
    if (!hsz) {
        /* Same as DdeQueryStringW: an empty string, size in bytes. */
        pthread_mutex_unlock(&dde_lock);
        char nul = 0;
        if (psz && cchMax && tt_mem_writable(psz, 1)) tt_probe_poke_copy(psz, &nul, 1);
        return 1;
    }
    DdeString *s = find_hsz_locked(hsz);
    if (!s) {
        in->last_error = DMLERR_INVALIDPARAMETER_;
        pthread_mutex_unlock(&dde_lock);
        return 0;
    }
    text = s->text;
    pthread_mutex_unlock(&dde_lock);

    int need = tt_utf16_to_acp(reinterpret_cast<const WCHAR *>(text.data()), (int)text.size(), nullptr, 0);
    if (need < 0) need = 0;
    if (!psz) return (DWORD)need;
    if (cchMax == 0) return 0;

    std::vector<char> tmp((size_t)need + 1, 0);
    if (need > 0) tt_utf16_to_acp(reinterpret_cast<const WCHAR *>(text.data()), (int)text.size(), tmp.data(), need);

    size_t copy_chars = std::min<size_t>((size_t)need, (size_t)cchMax - 1);
    if (!tt_mem_writable(psz, copy_chars + 1)) {
        pthread_mutex_lock(&dde_lock);
        set_entry_err_locked(idInst, DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return 0;
    }
    char nul = 0;
    if ((copy_chars > 0 && !tt_probe_poke_copy(psz, tmp.data(), copy_chars)) ||
        !tt_probe_poke_copy(psz + copy_chars, &nul, 1)) {
        pthread_mutex_lock(&dde_lock);
        set_entry_err_locked(idInst, DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return 0;
    }
    return (DWORD)copy_chars;
}

static WINAPI int tt_DdeCmpStringHandles(HANDLE hsz1, HANDLE hsz2)
{
    if (hsz1 == hsz2) return 0;
    if (!hsz1) return -1;
    if (!hsz2) return 1;

    pthread_mutex_lock(&dde_lock);
    DdeString *s1 = find_hsz_locked(hsz1);
    DdeString *s2 = find_hsz_locked(hsz2);
    int r = 0;
    if (!s1 && !s2) r = ((uintptr_t)hsz1 < (uintptr_t)hsz2) ? -1 : 1;
    else if (!s1) r = -1;
    else if (!s2) r = 1;
    else if (s1->lower < s2->lower) r = -1;
    else if (s1->lower > s2->lower) r = 1;
    else r = 0;
    pthread_mutex_unlock(&dde_lock);
    return r;
}

/* ------------------------------------------------------------------ Data handles (HDDEDATA) */

static WINAPI HANDLE tt_DdeCreateDataHandle(DWORD idInst, BYTE *pSrc, DWORD cb, DWORD cbOff,
                                             HANDLE hszItem, UINT wFmt, UINT afCmd)
{
    (void)hszItem;
    size_t total = 0;
    if (__builtin_add_overflow((size_t)cb, (size_t)cbOff, &total) || total > (size_t)UINT32_MAX) {
        pthread_mutex_lock(&dde_lock);
        set_entry_err_locked(idInst, DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    std::unique_ptr<uint8_t[]> bounce;
    if (pSrc && cb > 0) {
        if (!tt_mem_readable(pSrc, cb)) {
            pthread_mutex_lock(&dde_lock);
            set_entry_err_locked(idInst, DMLERR_INVALIDPARAMETER_);
            pthread_mutex_unlock(&dde_lock);
            return nullptr;
        }
        bounce.reset(new (std::nothrow) uint8_t[cb]);
        if (!bounce) {
            pthread_mutex_lock(&dde_lock);
            set_entry_err_locked(idInst, DMLERR_MEMORY_ERROR_);
            pthread_mutex_unlock(&dde_lock);
            return nullptr;
        }
        if (!tt_peek_copy(bounce.get(), pSrc, cb)) {
            pthread_mutex_lock(&dde_lock);
            set_entry_err_locked(idInst, DMLERR_INVALIDPARAMETER_);
            pthread_mutex_unlock(&dde_lock);
            return nullptr;
        }
    }

    pthread_mutex_lock(&dde_lock);
    DdeInstance *in = find_inst_or_err_locked(idInst);
    if (!in) {
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    HANDLE h = data_alloc_locked(idInst, bounce ? bounce.get() : nullptr, cb, cbOff, wFmt, (afCmd & HDATA_APPOWNED_) != 0);
    if (!h) in->last_error = DMLERR_MEMORY_ERROR_;
    pthread_mutex_unlock(&dde_lock);
    return h;
}

static WINAPI HANDLE tt_DdeAddData(HANDLE hData, BYTE *pSrc, DWORD cb, DWORD cbOff)
{
    size_t total = 0;
    if (__builtin_add_overflow((size_t)cb, (size_t)cbOff, &total) || total > (size_t)UINT32_MAX) {
        return nullptr;
    }
    std::unique_ptr<uint8_t[]> bounce;
    if (pSrc && cb > 0) {
        if (!tt_mem_readable(pSrc, cb)) return nullptr;
        bounce.reset(new (std::nothrow) uint8_t[cb]);
        if (!bounce) {
            pthread_mutex_lock(&dde_lock);
            if (DdeData *d = find_data_locked(hData)) set_inst_err_locked(d->owner_inst, DMLERR_MEMORY_ERROR_);
            else set_thread_err_locked(DMLERR_MEMORY_ERROR_);
            pthread_mutex_unlock(&dde_lock);
            return nullptr;
        }
        if (!tt_peek_copy(bounce.get(), pSrc, cb)) return nullptr;
    }

    pthread_mutex_lock(&dde_lock);
    DdeData *d = find_data_locked(hData);
    if (!d) {
        set_thread_err_locked(DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    if (d->access_count > 0) {
        set_inst_err_locked(d->owner_inst, DMLERR_DLL_USAGE_);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    if (total > d->bytes.size() && !d->bytes.resize_zero(total)) {
        set_inst_err_locked(d->owner_inst, DMLERR_MEMORY_ERROR_);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    if (bounce && cb > 0) memcpy(d->bytes.data() + cbOff, bounce.get(), cb);
    pthread_mutex_unlock(&dde_lock);
    return hData;
}

static WINAPI DWORD tt_DdeGetData(HANDLE hData, BYTE *pDst, DWORD cbMax, DWORD cbOff)
{
    pthread_mutex_lock(&dde_lock);
    DdeData *d = find_data_locked(hData);
    if (!d) {
        set_thread_err_locked(DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return 0;
    }
    size_t avail = (cbOff < d->bytes.size()) ? (d->bytes.size() - cbOff) : 0;
    if (!pDst) {
        pthread_mutex_unlock(&dde_lock);
        return (DWORD)avail;
    }
    size_t n = std::min<size_t>(avail, cbMax);
    if (n == 0) {
        pthread_mutex_unlock(&dde_lock);
        return 0;
    }
    std::unique_ptr<uint8_t[]> copy(new (std::nothrow) uint8_t[n]);
    DWORD owner = d->owner_inst;
    if (!copy) {
        set_inst_err_locked(owner, DMLERR_MEMORY_ERROR_);
        pthread_mutex_unlock(&dde_lock);
        return 0;
    }
    memcpy(copy.get(), d->bytes.data() + cbOff, n);
    pthread_mutex_unlock(&dde_lock);

    if (!tt_poke_copy(pDst, copy.get(), n)) {
        pthread_mutex_lock(&dde_lock);
        set_inst_err_locked(owner, DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return 0;
    }
    return (DWORD)n;
}

static WINAPI BYTE *tt_DdeAccessData(HANDLE hData, DWORD *pcbDataSize)
{
    if (pcbDataSize && !tt_mem_writable(pcbDataSize, sizeof(DWORD))) return nullptr;

    pthread_mutex_lock(&dde_lock);
    DdeData *d = find_data_locked(hData);
    if (!d) {
        set_thread_err_locked(DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    d->access_count++;
    DWORD sz = (DWORD)d->bytes.size();
    BYTE *ptr = d->bytes.empty() ? empty_data_sentinel : d->bytes.data();
    pthread_mutex_unlock(&dde_lock);

    if (pcbDataSize && !tt_probe_poke_copy(pcbDataSize, &sz, sizeof sz)) {
        pthread_mutex_lock(&dde_lock);
        if (DdeData *d = find_data_locked(hData)) { if (d->access_count > 0) d->access_count--; }
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    return ptr;
}

static WINAPI BOOL tt_DdeUnaccessData(HANDLE hData)
{
    pthread_mutex_lock(&dde_lock);
    DdeData *d = find_data_locked(hData);
    if (!d) {
        set_thread_err_locked(DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return FALSE;
    }
    if (d->access_count > 0) d->access_count--;
    pthread_mutex_unlock(&dde_lock);
    return TRUE;
}

static WINAPI BOOL tt_DdeFreeDataHandle(HANDLE hData)
{
    pthread_mutex_lock(&dde_lock);
    DdeData *d = find_data_locked(hData);
    if (!d) {
        set_thread_err_locked(DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return FALSE;
    }
    data_handles.erase((uintptr_t)hData);
    pthread_mutex_unlock(&dde_lock);
    return TRUE;
}

/* ------------------------------------------------------------------ Service registration & Conversations */

static WINAPI HANDLE tt_DdeNameService(DWORD idInst, HANDLE hsz1, HANDLE hsz2, UINT afCmd)
{
    if (hsz2 != nullptr) {
        pthread_mutex_lock(&dde_lock);
        set_entry_err_locked(idInst, DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    if ((afCmd & (DNS_REGISTER_ | DNS_UNREGISTER_ | DNS_FILTERON_ | DNS_FILTEROFF_)) == 0) {
        pthread_mutex_lock(&dde_lock);
        set_entry_err_locked(idInst, DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }

    std::vector<PendingNotify> notes;
    std::vector<HANDLE> held_hszs;

    bool need_srv_hwnd = false;
    bool srv_unicode = true;
    pthread_mutex_lock(&dde_lock);
    DdeInstance *in = find_inst_or_err_locked(idInst);
    if (!in) {
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    if (in->af_cmd & APPCMD_CLIENTONLY_) {
        in->last_error = DMLERR_DLL_USAGE_;
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }

    if ((afCmd & DNS_REGISTER_) && (!hsz1 || !find_hsz_locked(hsz1))) {
        in->last_error = DMLERR_INVALIDPARAMETER_;
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }

    if (afCmd & DNS_FILTERON_) in->filter_on = true;
    if (afCmd & DNS_FILTEROFF_) in->filter_on = false;

    if ((afCmd & DNS_REGISTER_) && !in->srv_hwnd) {
        need_srv_hwnd = true;
        srv_unicode = in->unicode;
    }
    pthread_mutex_unlock(&dde_lock);

    if (need_srv_hwnd) {
        pthread_once(&raw_dde_cls_once, register_raw_dde_cls);
        typedef HWND (WINAPI *cww_t)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HANDLE, HINSTANCE, void *);
        typedef HWND (WINAPI *cwa_t)(DWORD, const char *, const char *, DWORD, int, int, int, int, HWND, HANDLE, HINSTANCE, void *);
        auto cww = (cww_t)TT_BL_CACHED("user32", "CreateWindowExW");
        auto cwa = (cwa_t)TT_BL_CACHED("user32", "CreateWindowExA");
        auto swl = (LONG_PTR (WINAPI *)(HWND, int, LONG_PTR))TT_BL_CACHED("user32", "SetWindowLongPtrW");
        auto dw  = (BOOL (WINAPI *)(HWND))TT_BL_CACHED("user32", "DestroyWindow");
        HWND hw = srv_unicode
            ? (cww ? cww(0, (const WCHAR *)u"TitaniaDdeServerW", (const WCHAR *)u"", 0, 0, 0, 0, 0, nullptr, nullptr, nullptr, nullptr) : nullptr)
            : (cwa ? cwa(0, "TitaniaDdeServerA", "", 0, 0, 0, 0, 0, nullptr, nullptr, nullptr, nullptr) : nullptr);
        if (hw) {
            if (swl) swl(hw, -21 /* GWLP_USERDATA */, (LONG_PTR)(uintptr_t)idInst);
            bool keep = false;
            pthread_mutex_lock(&dde_lock);
            if (DdeInstance *in2 = find_inst_locked(idInst)) {
                if (!in2->srv_hwnd) { in2->srv_hwnd = hw; keep = true; }
            }
            pthread_mutex_unlock(&dde_lock);
            if (!keep) {
                if (swl) swl(hw, -21, 0);
                if (dw) dw(hw);
            }
        }
    }

    auto make_inst_svc_hsz_locked = [](HANDLE svc, HWND srv_hwnd) -> HANDLE {
        DdeString *ds = find_hsz_locked(svc);
        if (!ds) return svc;
        char suf[32];
        int slen = snprintf(suf, sizeof suf, "(0x%0*llx)", (int)(2 * sizeof(ULONG_PTR)), (unsigned long long)(uintptr_t)srv_hwnd);
        if (slen < 0) return svc;
        size_t need = 0;
        std::u16string inst_name;
        if (!tt::checked_add(ds->text.size(), (size_t)slen, &need) ||
            !tt::try_str_reserve(inst_name, need))
            return svc;
        inst_name.assign(ds->text.data(), ds->text.size());
        for (const char *p = suf; *p; p++) inst_name.push_back((char16_t)(unsigned char)*p);
        HANDLE h = hsz_intern_locked(0, inst_name, true);
        return h ? h : svc;
    };

    pthread_mutex_lock(&dde_lock);
    in = find_inst_or_err_locked(idInst);
    if (!in) {
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }

    if (afCmd & DNS_REGISTER_) {
        if (!hsz1 || !find_hsz_locked(hsz1)) {
            in->last_error = DMLERR_INVALIDPARAMETER_;
            pthread_mutex_unlock(&dde_lock);
            return nullptr;
        }
        if (!inst_has_service_locked(in, hsz1)) {
            if (!tt::try_vec_grow(in->services, in->services.size() + 1u)) {
                in->last_error = DMLERR_MEMORY_ERROR_;
                pthread_mutex_unlock(&dde_lock);
                return nullptr;
            }
            hsz_add_internal_ref_locked(hsz1);
            in->services.push_back(hsz1);
            HANDLE inst_hsz = make_inst_svc_hsz_locked(hsz1, in->srv_hwnd);
            if (inst_hsz != hsz1) {
                if (tt::try_vec_grow(held_hszs, held_hszs.size() + 1u)) held_hszs.push_back(inst_hsz);
                else { hsz_release_internal_ref_locked(inst_hsz); inst_hsz = hsz1; }
            }
            for (const auto &kv : instances) {
                DdeInstance *other = kv.second.get();
                if (!other || other->uninitializing || !other->cb) continue;
                if (other->af_cmd & CBF_SKIP_REGISTRATIONS_) continue;
                if (!tt::try_vec_grow(held_hszs, held_hszs.size() + 2u) ||
                    !tt::try_vec_grow(notes, notes.size() + 1u))
                    continue;
                hsz_add_internal_ref_locked(hsz1);
                held_hszs.push_back(hsz1);
                hsz_add_internal_ref_locked(inst_hsz);
                held_hszs.push_back(inst_hsz);
                PendingNotify n;
                n.target_inst = other->id;
                n.type = XTYP_REGISTER_;
                n.hsz1 = hsz1;
                n.hsz2 = inst_hsz;
                notes.push_back(n);
            }
        }
    }

    if (afCmd & DNS_UNREGISTER_) {
        std::vector<HANDLE> removed;
        if (!hsz1) {
            removed = std::move(in->services);
            in->services.clear();
        } else {
            auto it = std::find(in->services.begin(), in->services.end(), hsz1);
            if (it != in->services.end()) {
                if (!tt::try_vec_grow(removed, 1u)) {
                    in->last_error = DMLERR_MEMORY_ERROR_;
                    pthread_mutex_unlock(&dde_lock);
                    return nullptr;
                }
                removed.push_back(*it);
                in->services.erase(it);
            }
        }
        for (HANDLE svc : removed) {
            HANDLE inst_hsz = make_inst_svc_hsz_locked(svc, in->srv_hwnd);
            if (inst_hsz != svc) {
                if (tt::try_vec_grow(held_hszs, held_hszs.size() + 1u)) held_hszs.push_back(inst_hsz);
                else { hsz_release_internal_ref_locked(inst_hsz); inst_hsz = svc; }
            }
            for (const auto &kv : instances) {
                DdeInstance *other = kv.second.get();
                if (!other || other->uninitializing || other->id == idInst || !other->cb) continue;
                if (other->af_cmd & CBF_SKIP_UNREGISTRATIONS_) continue;
                if (!tt::try_vec_grow(held_hszs, held_hszs.size() + 2u) ||
                    !tt::try_vec_grow(notes, notes.size() + 1u))
                    continue;
                hsz_add_internal_ref_locked(svc);
                held_hszs.push_back(svc);
                hsz_add_internal_ref_locked(inst_hsz);
                held_hszs.push_back(inst_hsz);
                PendingNotify n;
                n.target_inst = other->id;
                n.type = XTYP_UNREGISTER_;
                n.hsz1 = svc;
                n.hsz2 = inst_hsz;
                notes.push_back(n);
            }
            hsz_release_internal_ref_locked(svc);
        }
    }
    std::sort(notes.begin(), notes.end(), [](const PendingNotify &a, const PendingNotify &b) {
        return a.target_inst < b.target_inst;
    });
    pthread_mutex_unlock(&dde_lock);

    auto *held_heap = held_hszs.empty() ? nullptr : new (std::nothrow) std::vector<HANDLE>(std::move(held_hszs));
    if (held_heap) {
        tt::UnwindUndo u_held(held_heap, dde_unwind_hsz_vec);
        dispatch_notifications_unlocked(notes);
        u_held.end();
        dde_unwind_hsz_vec(held_heap);
    } else {
        dispatch_notifications_unlocked(notes);
        if (!held_hszs.empty()) {
            pthread_mutex_lock(&dde_lock);
            for (HANDLE h : held_hszs) hsz_release_internal_ref_locked(h);
            pthread_mutex_unlock(&dde_lock);
        }
    }
    return dde_true_handle();
}

static WINAPI HANDLE tt_DdeConnect(DWORD idInst, HANDLE hszService, HANDLE hszTopic, CONVCONTEXT_ *pCC)
{
    bool unicode = true;
    std::vector<DWORD> candidates;

    pthread_mutex_lock(&dde_lock);
    DdeInstance *in = find_inst_or_err_locked(idInst);
    if (!in) {
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    unicode = in->unicode;
    if ((hszService && !find_hsz_locked(hszService)) || (hszTopic && !find_hsz_locked(hszTopic))) {
        in->last_error = DMLERR_INVALIDPARAMETER_;
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    candidates = collect_candidate_servers_locked(idInst, hszService);
    hsz_add_internal_ref_locked(hszService);
    hsz_add_internal_ref_locked(hszTopic);
    pthread_mutex_unlock(&dde_lock);

    CONVCONTEXT_ cc;
    if (!read_conv_context(pCC, unicode, cc)) {
        pthread_mutex_lock(&dde_lock);
        hsz_release_internal_ref_locked(hszService);
        hsz_release_internal_ref_locked(hszTopic);
        set_entry_err_locked(idInst, DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }

    HANDLE hConv = nullptr;
    {
        tt::UnwindUndo u_svc(hszService, dde_unwind_release_hsz);
        tt::UnwindUndo u_top(hszTopic, dde_unwind_release_hsz);
        for (DWORD srv_id : candidates) {
            hConv = establish_single_conv(idInst, srv_id, hszService, hszTopic, cc, nullptr, false);
            if (hConv) break;
        }
        if (!hConv) hConv = establish_raw_conv(idInst, hszService, hszTopic, cc);
    }

    pthread_mutex_lock(&dde_lock);
    hsz_release_internal_ref_locked(hszService);
    hsz_release_internal_ref_locked(hszTopic);
    if (!hConv) set_entry_err_locked(idInst, DMLERR_NO_CONV_ESTABLISHED_);
    pthread_mutex_unlock(&dde_lock);
    return hConv;
}

static WINAPI HANDLE tt_DdeConnectList(DWORD idInst, HANDLE hszService, HANDLE hszTopic,
                                        HANDLE hConvList, CONVCONTEXT_ *pCC)
{
    bool unicode = true;
    std::vector<DWORD> candidates;

    pthread_mutex_lock(&dde_lock);
    DdeInstance *in = find_inst_or_err_locked(idInst);
    if (!in) {
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    unicode = in->unicode;
    if ((hszService && !find_hsz_locked(hszService)) || (hszTopic && !find_hsz_locked(hszTopic))) {
        in->last_error = DMLERR_INVALIDPARAMETER_;
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    if (hConvList) {
        DdeConvList *old_cl = find_list_locked(hConvList);
        if (!old_cl || old_cl->inst_id != idInst) {
            in->last_error = DMLERR_INVALIDPARAMETER_;
            pthread_mutex_unlock(&dde_lock);
            return nullptr;
        }
        /* Prune terminated/dead conversations from existing list before adding new ones */
        for (auto it = old_cl->convs.begin(); it != old_cl->convs.end(); ) {
            DdeConv *oc = find_conv_locked(*it);
            if (!oc || !(oc->status & ST_CONNECTED_) || (oc->status & ST_TERMINATED_)) {
                if (oc) {
                    conv_release_refs_locked(oc);
                    convs.erase((uintptr_t)*it);
                }
                it = old_cl->convs.erase(it);
            } else {
                ++it;
            }
        }
    }
    candidates = collect_candidate_servers_locked(idInst, hszService);
    hsz_add_internal_ref_locked(hszService);
    hsz_add_internal_ref_locked(hszTopic);
    pthread_mutex_unlock(&dde_lock);

    CONVCONTEXT_ cc;
    if (!read_conv_context(pCC, unicode, cc)) {
        pthread_mutex_lock(&dde_lock);
        hsz_release_internal_ref_locked(hszService);
        hsz_release_internal_ref_locked(hszTopic);
        set_entry_err_locked(idInst, DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }

    HANDLE list_h = hConvList;
    if (!list_h) {
        pthread_mutex_lock(&dde_lock);
        std::unique_ptr<DdeConvList> cl(new (std::nothrow) DdeConvList());
        if (cl) list_h = alloc_list_handle_locked();
        if (cl && list_h && tt::try_hash_insert_probe(conv_lists)) {
            cl->handle = list_h;
            cl->inst_id = idInst;
            conv_lists.emplace((uintptr_t)list_h, std::move(cl));
        } else {
            list_h = nullptr;
        }
        pthread_mutex_unlock(&dde_lock);
        if (!list_h) {
            pthread_mutex_lock(&dde_lock);
            hsz_release_internal_ref_locked(hszService);
            hsz_release_internal_ref_locked(hszTopic);
            set_entry_err_locked(idInst, DMLERR_MEMORY_ERROR_);
            pthread_mutex_unlock(&dde_lock);
            return nullptr;
        }
    }

    {
        tt::UnwindUndo u_svc(hszService, dde_unwind_release_hsz);
        tt::UnwindUndo u_top(hszTopic, dde_unwind_release_hsz);
        for (DWORD srv_id : candidates) {
            pthread_mutex_lock(&dde_lock);
            DdeConvList *cur_cl = find_list_locked(list_h);
            bool list_dead = (!cur_cl || cur_cl->inst_id != idInst);
            bool already_in_list = (!list_dead && hszService && hszTopic &&
                                    list_has_active_conv_locked(cur_cl, srv_id, hszService, hszTopic));
            pthread_mutex_unlock(&dde_lock);
            if (list_dead) break;
            if (already_in_list) continue;

            if (!hszService || !hszTopic) {
                /* Wildcard connect: ask server via XTYP_WILDCONNECT */
                PFNCALLBACK_ srv_cb = nullptr;
                bool is_self = (srv_id == idInst);
                pthread_mutex_lock(&dde_lock);
                DdeInstance *srv = find_inst_locked(srv_id);
                if (srv && srv->cb && inst_cb_allowed_locked(srv, nullptr)) srv_cb = srv->cb;
                pthread_mutex_unlock(&dde_lock);
                if (!srv_cb) continue;

                CONVCONTEXT_ cc_copy = cc;
                HANDLE hPairs = call_dde_cb(srv_cb, XTYP_WILDCONNECT_, 0, nullptr, hszTopic, hszService, nullptr,
                                            (ULONG_PTR)&cc_copy, is_self ? 1u : 0u);
                if (!hPairs || hPairs == cbr_block()) continue;

                auto *pairs = new (std::nothrow) std::vector<HSZPAIR_>();
                pthread_mutex_lock(&dde_lock);
                if (DdeData *pd = find_data_locked(hPairs)) {
                    size_t count = pd->bytes.size() / sizeof(HSZPAIR_);
                    for (size_t i = 0; pairs && i < count; i++) {
                        HSZPAIR_ hp;
                        memcpy(&hp, pd->bytes.data() + i * sizeof(HSZPAIR_), sizeof hp);
                        if (!hp.hszSvc && !hp.hszTopic) break;
                        if ((!hp.hszSvc || find_hsz_locked(hp.hszSvc)) && (!hp.hszTopic || find_hsz_locked(hp.hszTopic))) {
                            if (!tt::try_vec_grow(*pairs, pairs->size() + 1u)) break;
                            hsz_add_internal_ref_locked(hp.hszSvc);
                            hsz_add_internal_ref_locked(hp.hszTopic);
                            pairs->push_back(hp);
                        }
                    }
                    if (!pd->app_owned) data_handles.erase((uintptr_t)hPairs);
                }
                pthread_mutex_unlock(&dde_lock);

                if (pairs) {
                    tt::UnwindUndo u_pairs(pairs, dde_unwind_hsz_pairs);
                    for (const auto &hp : *pairs) {
                        establish_single_conv(idInst, srv_id, hp.hszSvc, hp.hszTopic, cc, list_h, true);
                    }
                    u_pairs.end();
                    dde_unwind_hsz_pairs(pairs);
                }
            } else {
                establish_single_conv(idInst, srv_id, hszService, hszTopic, cc, list_h, false);
            }
        }
    }

    pthread_mutex_lock(&dde_lock);
    hsz_release_internal_ref_locked(hszService);
    hsz_release_internal_ref_locked(hszTopic);
    DdeConvList *cl = find_list_locked(list_h);
    bool empty_list = (!cl || cl->convs.empty());
    if (empty_list) {
        if (!hConvList && cl) conv_lists.erase((uintptr_t)list_h);
        set_entry_err_locked(idInst, DMLERR_NO_CONV_ESTABLISHED_);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    pthread_mutex_unlock(&dde_lock);
    return list_h;
}

static WINAPI HANDLE tt_DdeQueryNextServer(HANDLE hConvList, HANDLE hConvPrev)
{
    pthread_mutex_lock(&dde_lock);
    DdeConvList *cl = find_list_locked(hConvList);
    if (!cl || cl->convs.empty()) {
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    HANDLE res = nullptr;
    if (!hConvPrev) {
        res = cl->convs.front();
    } else {
        for (size_t i = 0; i < cl->convs.size(); i++) {
            if (cl->convs[i] == hConvPrev) {
                if (i + 1 < cl->convs.size()) res = cl->convs[i + 1];
                break;
            }
        }
    }
    pthread_mutex_unlock(&dde_lock);
    return res;
}

static WINAPI BOOL tt_DdeDisconnect(HANDLE hConv)
{
    return disconnect_conv_impl(hConv);
}

static WINAPI BOOL tt_DdeDisconnectList(HANDLE hConvList)
{
    std::vector<HANDLE> to_disc;
    pthread_mutex_lock(&dde_lock);
    DdeConvList *cl = find_list_locked(hConvList);
    if (!cl) {
        pthread_mutex_unlock(&dde_lock);
        return FALSE;
    }
    to_disc = std::move(cl->convs);
    conv_lists.erase((uintptr_t)hConvList);
    pthread_mutex_unlock(&dde_lock);

    for (HANDLE c : to_disc) disconnect_conv_impl(c);
    return TRUE;
}

static WINAPI HANDLE tt_DdeReconnect(HANDLE hConv)
{
    DWORD inst_id = 0;
    HANDLE svc = nullptr, topic = nullptr;
    CONVCONTEXT_ cc = {};

    pthread_mutex_lock(&dde_lock);
    DdeConv *c = find_conv_locked(hConv);
    if (!c || !c->is_client) {
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    inst_id = c->inst_id;
    svc = c->hsz_service_req;
    topic = c->hsz_topic;
    cc = c->ctx;
    hsz_add_internal_ref_locked(svc);
    hsz_add_internal_ref_locked(topic);
    pthread_mutex_unlock(&dde_lock);

    HANDLE new_conv = nullptr;
    {
        tt::UnwindUndo u_svc(svc, dde_unwind_release_hsz);
        tt::UnwindUndo u_top(topic, dde_unwind_release_hsz);
        new_conv = tt_DdeConnect(inst_id, svc, topic, &cc);
    }

    pthread_mutex_lock(&dde_lock);
    hsz_release_internal_ref_locked(svc);
    hsz_release_internal_ref_locked(topic);
    pthread_mutex_unlock(&dde_lock);
    return new_conv;
}

static WINAPI HANDLE tt_DdeClientTransaction(BYTE *pData, DWORD cbData, HANDLE hConv, HANDLE hszItem,
                                             UINT wFmt, UINT wType, DWORD dwTimeout, DWORD *pdwResult)
{
    if (pdwResult && !tt_mem_writable(pdwResult, sizeof(DWORD))) return nullptr;

    UINT base_type = wType & ~(XTYPF_NODATA_ | XTYPF_ACKREQ_ | XTYPF_NOBLOCK_);
    bool valid_type = (base_type == XTYP_REQUEST_ || base_type == XTYP_POKE_ || base_type == XTYP_EXECUTE_ ||
                       base_type == XTYP_ADVSTART_ || base_type == XTYP_ADVSTOP_);

    /* Probe raw input buffer BEFORE locking or consuming EC_ENABLEONE_ */
    bool raw_in_data = (base_type == XTYP_POKE_ || base_type == XTYP_EXECUTE_) && (cbData != 0xFFFFFFFFu);
    DdeBytes raw_in_copy;
    if (raw_in_data) {
        if ((base_type == XTYP_EXECUTE_ && !pData && cbData == 0) ||
            (cbData > 0 && (!pData || !tt_mem_readable(pData, cbData)))) {
            DWORD err = (base_type == XTYP_EXECUTE_ && !pData && cbData == 0) ? DMLERR_MEMORY_ERROR_ : DMLERR_INVALIDPARAMETER_;
            pthread_mutex_lock(&dde_lock);
            if (DdeConv *c = find_conv_locked(hConv)) set_inst_err_locked(c->inst_id, err);
            else set_thread_err_locked(err);
            pthread_mutex_unlock(&dde_lock);
            return nullptr;
        }
        if (cbData > 0) {
            if (!raw_in_copy.resize_zero(cbData)) {
                pthread_mutex_lock(&dde_lock);
                if (DdeConv *c = find_conv_locked(hConv)) set_inst_err_locked(c->inst_id, DMLERR_MEMORY_ERROR_);
                else set_thread_err_locked(DMLERR_MEMORY_ERROR_);
                pthread_mutex_unlock(&dde_lock);
                return nullptr;
            }
            if (!tt_peek_copy(raw_in_copy.data(), pData, cbData)) {
                pthread_mutex_lock(&dde_lock);
                if (DdeConv *c = find_conv_locked(hConv)) set_inst_err_locked(c->inst_id, DMLERR_INVALIDPARAMETER_);
                else set_thread_err_locked(DMLERR_INVALIDPARAMETER_);
                pthread_mutex_unlock(&dde_lock);
                return nullptr;
            }
        }
    }

    DWORD cli_inst_id = 0, srv_inst_id = 0;
    HANDLE hSrvConv = nullptr, hTopic = nullptr;
    PFNCALLBACK_ srv_cb = nullptr, cli_cb = nullptr;
    HANDLE hInData = nullptr;
    bool free_in_data = false;

    pthread_mutex_lock(&dde_lock);
    DdeConv *c = find_conv_locked(hConv);
    if (!c || !c->is_client) {
        set_thread_err_locked(DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    cli_inst_id = c->inst_id;
    DdeInstance *cli = find_inst_locked(cli_inst_id);
    if (!cli) {
        set_thread_err_locked(DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    if (!valid_type || (base_type == XTYP_POKE_ && !hszItem) ||
        (base_type != XTYP_EXECUTE_ && hszItem && !find_hsz_locked(hszItem))) {
        cli->last_error = DMLERR_INVALIDPARAMETER_;
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    if (!(c->status & ST_CONNECTED_) || (c->status & ST_TERMINATED_)) {
        cli->last_error = DMLERR_SERVER_DIED_;
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }

    if (c->raw_server && c->raw_client) {
        HWND raw_cli = c->raw_client, raw_srv = c->raw_server;
        bool conv_unicode = (c->ctx.iCodePage == (int)CP_WINUNICODE_);
        if (base_type == XTYP_REQUEST_ && !hszItem) {
            cli->last_error = DMLERR_INVALIDPARAMETER_;
            pthread_mutex_unlock(&dde_lock);
            return nullptr;
        }
        DdeBytes raw_payload;
        if (base_type == XTYP_POKE_ || base_type == XTYP_EXECUTE_) {
            if (cbData == 0xFFFFFFFFu) {
                DdeData *pd = find_data_locked((HANDLE)pData);
                if (!pd) {
                    cli->last_error = DMLERR_INVALIDPARAMETER_;
                    pthread_mutex_unlock(&dde_lock);
                    return nullptr;
                }
                if (!pd->bytes.empty()) {
                    if (!raw_payload.resize_zero(pd->bytes.size())) {
                        cli->last_error = DMLERR_MEMORY_ERROR_;
                        pthread_mutex_unlock(&dde_lock);
                        return nullptr;
                    }
                    memcpy(raw_payload.data(), pd->bytes.data(), pd->bytes.size());
                }
            } else {
                raw_payload = std::move(raw_in_copy);
            }
        }
        pthread_mutex_unlock(&dde_lock);
        return raw_client_transaction(cli_inst_id, raw_cli, raw_srv, conv_unicode, base_type, hszItem, wFmt,
                                      std::move(raw_payload),
                                      dwTimeout, pdwResult);
    }

    DdeConv *sc = find_conv_locked(c->partner);
    DdeInstance *srv = sc ? find_inst_locked(sc->inst_id) : nullptr;
    if (!sc || !srv || !srv->cb) {
        cli->last_error = DMLERR_SERVER_DIED_;
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }

    /* Check server callback filter flags */
    bool filtered = (base_type == XTYP_REQUEST_ && (srv->af_cmd & CBF_FAIL_REQUESTS_)) ||
                    (base_type == XTYP_POKE_ && (srv->af_cmd & CBF_FAIL_POKES_)) ||
                    (base_type == XTYP_EXECUTE_ && (srv->af_cmd & CBF_FAIL_EXECUTES_)) ||
                    ((base_type == XTYP_ADVSTART_ || base_type == XTYP_ADVSTOP_) && (srv->af_cmd & CBF_FAIL_ADVISES_));
    if (filtered) {
        cli->last_error = DMLERR_NOTPROCESSED_;
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    /* Prepare input data handle for POKE / EXECUTE before consuming EC_ENABLEONE_ / ST_BLOCKNEXT_ */
    bool allocated_in_data = false;
    if (base_type == XTYP_POKE_ || base_type == XTYP_EXECUTE_) {
        if (cbData == 0xFFFFFFFFu) {
            HANDLE provided = (HANDLE)pData;
            DdeData *pd = find_data_locked(provided);
            if (!pd) {
                cli->last_error = DMLERR_INVALIDPARAMETER_;
                pthread_mutex_unlock(&dde_lock);
                return nullptr;
            }
            hInData = provided;
            free_in_data = !pd->app_owned;
        } else {
            hInData = data_alloc_locked(srv->id, raw_in_copy.empty() ? nullptr : raw_in_copy.data(),
                                        raw_in_copy.size(), 0, wFmt, false);
            if (!hInData) {
                cli->last_error = DMLERR_MEMORY_ERROR_;
                pthread_mutex_unlock(&dde_lock);
                return nullptr;
            }
            free_in_data = true;
            allocated_in_data = true;
        }
    }

    if (!inst_cb_allowed_locked(srv, sc)) {
        if (allocated_in_data && hInData) data_handles.erase((uintptr_t)hInData);
        cli->last_error = DMLERR_BUSY_;
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }

    srv_inst_id = srv->id;
    hSrvConv = sc->handle;
    hTopic = c->hsz_topic;
    srv_cb = srv->cb;
    c->last_type = base_type;
    c->fmt = wFmt;
    hsz_release_internal_ref_locked(c->hsz_item);
    c->hsz_item = hszItem;
    hsz_add_internal_ref_locked(hszItem);
    hsz_add_internal_ref_locked(hTopic);
    hsz_add_internal_ref_locked(hszItem);
    pthread_mutex_unlock(&dde_lock);

    HANDLE srv_ret = nullptr;
    {
        tt::UnwindUndo u_top(hTopic, dde_unwind_release_hsz);
        tt::UnwindUndo u_item(hszItem, dde_unwind_release_hsz);
        tt::UnwindUndo u_in(free_in_data ? hInData : nullptr, dde_unwind_erase_data);
        srv_ret = call_dde_cb(srv_cb, base_type, wFmt, hSrvConv, hTopic, hszItem, hInData, 0, 0);
    }

    HANDLE result_handle = nullptr;
    DWORD out_flags = 0;
    bool is_async = (dwTimeout == TIMEOUT_ASYNC_);
    DWORD async_tx_id = 0;

    pthread_mutex_lock(&dde_lock);
    if (free_in_data && hInData) {
        if (DdeData *ind = find_data_locked(hInData)) {
            if (!ind->app_owned) data_handles.erase((uintptr_t)hInData);
        }
    }

    c = find_conv_locked(hConv);
    sc = c ? find_conv_locked(c->partner) : nullptr;
    cli = find_inst_locked(cli_inst_id);

    if (base_type == XTYP_REQUEST_) {
        if (srv_ret == cbr_block()) {
            if (cli) cli->last_error = DMLERR_DATAACKTIMEOUT_;
        } else if (srv_ret != nullptr) {
            DdeData *rd = find_data_locked(srv_ret);
            if (rd) {
                if (rd->app_owned) {
                    /* Return a client-owned copy so client's DdeFreeDataHandle doesn't free server's HDATA_APPOWNED */
                    result_handle = data_alloc_locked(cli_inst_id, rd->bytes.data(), rd->bytes.size(), 0, wFmt, false);
                } else {
                    rd->owner_inst = cli_inst_id;
                    result_handle = srv_ret;
                }
            } else {
                result_handle = srv_ret;
            }
            if (result_handle) {
                out_flags = DDE_FACK_;
                if (c) c->convst = XST_DATARCVD_;
            } else if (cli) {
                cli->last_error = DMLERR_MEMORY_ERROR_;
            }
        } else {
            if (cli) cli->last_error = DMLERR_NOTPROCESSED_;
        }
    } else if (base_type == XTYP_POKE_ || base_type == XTYP_EXECUTE_) {
        uintptr_t fl = (uintptr_t)srv_ret;
        if (srv_ret == cbr_block()) {
            out_flags = DDE_FBUSY_;
            if (cli) cli->last_error = (base_type == XTYP_POKE_) ? DMLERR_POKEACKTIMEOUT_ : DMLERR_EXECACKTIMEOUT_;
        } else if (fl & DDE_FACK_) {
            out_flags = (DWORD)fl;
            result_handle = dde_true_handle();
            if (c) c->convst = (base_type == XTYP_POKE_) ? XST_POKEACKRCVD_ : XST_EXECACKRCVD_;
        } else if (fl & DDE_FBUSY_) {
            out_flags = (DWORD)fl;
            if (cli) cli->last_error = DMLERR_BUSY_;
        } else {
            out_flags = (DWORD)fl;
            if (cli) cli->last_error = DMLERR_NOTPROCESSED_;
        }
    } else if (base_type == XTYP_ADVSTART_) {
        if (srv_ret == cbr_block()) {
            if (cli) cli->last_error = DMLERR_ADVACKTIMEOUT_;
        } else if (srv_ret != nullptr) {
            result_handle = dde_true_handle();
            out_flags = DDE_FACK_;
            if (c) {
                c->status |= ST_ADVISE_;
                c->convst = XST_ADVACKRCVD_;
            }
            if (sc) {
                sc->status |= ST_ADVISE_;
                bool exists = false;
                for (auto &a : sc->advises) {
                    if (a.hszItem == hszItem && a.fmt == wFmt) {
                        a.nodata = (wType & XTYPF_NODATA_) != 0;
                        a.ackreq = (wType & XTYPF_ACKREQ_) != 0;
                        exists = true;
                        break;
                    }
                }
                if (!exists) {
                    if (!tt::try_vec_grow(sc->advises, sc->advises.size() + 1u)) {
                        if (cli) cli->last_error = DMLERR_MEMORY_ERROR_;
                        result_handle = nullptr;
                        out_flags = 0;
                    } else {
                        hsz_add_internal_ref_locked(hszItem);
                        sc->advises.push_back({ hszItem, wFmt, (wType & XTYPF_NODATA_) != 0, (wType & XTYPF_ACKREQ_) != 0 });
                    }
                }
            }
        } else {
            if (cli) cli->last_error = DMLERR_NOTPROCESSED_;
        }
    } else if (base_type == XTYP_ADVSTOP_) {
        result_handle = dde_true_handle();
        out_flags = DDE_FACK_;
        if (c) c->convst = XST_UNADVACKRCVD_;
        if (sc) {
            for (auto it = sc->advises.begin(); it != sc->advises.end(); ) {
                bool match_item = (!hszItem || it->hszItem == hszItem);
                bool match_fmt = (!wFmt || it->fmt == wFmt);
                if (match_item && match_fmt) {
                    hsz_release_internal_ref_locked(it->hszItem);
                    it = sc->advises.erase(it);
                } else {
                    ++it;
                }
            }
            if (sc->advises.empty()) {
                sc->status &= ~ST_ADVISE_;
                if (c) c->status &= ~ST_ADVISE_;
            }
        }
    }

    cli_cb = nullptr;
    if (is_async && result_handle) {
        async_tx_id = next_tx_id++;
        while (async_tx_id == 0 || async_tx_id == QID_SYNC_) async_tx_id = next_tx_id++;
        if (cli && inst_cb_allowed_locked(cli, c)) cli_cb = cli->cb;
    }
    if (!is_async) {
        hsz_release_internal_ref_locked(hTopic);
        hsz_release_internal_ref_locked(hszItem);
    }
    (void)srv_inst_id;
    pthread_mutex_unlock(&dde_lock);

    if (is_async) {
        bool res_ok = !pdwResult || tt_poke_copy(pdwResult, &async_tx_id, sizeof async_tx_id);
        HANDLE xact_data = result_handle;
        if (res_ok && result_handle && cli_cb) {
            tt::UnwindUndo u_top(hTopic, dde_unwind_release_hsz);
            tt::UnwindUndo u_item(hszItem, dde_unwind_release_hsz);
            tt::UnwindUndo u_xd(xact_data, dde_unwind_erase_data);
            call_dde_cb(cli_cb, XTYP_XACT_COMPLETE_, wFmt, hConv, hTopic, hszItem, xact_data, (ULONG_PTR)async_tx_id, (ULONG_PTR)out_flags);
        }
        pthread_mutex_lock(&dde_lock);
        if (xact_data) {
            if (DdeData *xd = find_data_locked(xact_data)) {
                if (!xd->app_owned || !res_ok) data_handles.erase((uintptr_t)xact_data);
            }
        }
        if (!res_ok) set_inst_err_locked(cli_inst_id, DMLERR_INVALIDPARAMETER_);
        hsz_release_internal_ref_locked(hTopic);
        hsz_release_internal_ref_locked(hszItem);
        pthread_mutex_unlock(&dde_lock);
        return (res_ok && result_handle) ? dde_true_handle() : nullptr;
    }

    if (pdwResult && !tt_poke_copy(pdwResult, &out_flags, sizeof out_flags)) {
        pthread_mutex_lock(&dde_lock);
        if (result_handle && result_handle != dde_true_handle()) {
            if (DdeData *rd = find_data_locked(result_handle)) {
                if (!rd->app_owned) data_handles.erase((uintptr_t)result_handle);
            }
        }
        set_inst_err_locked(cli_inst_id, DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return nullptr;
    }
    return result_handle;
}

static WINAPI BOOL tt_DdePostAdvise(DWORD idInst, HANDLE hszTopic, HANDLE hszItem)
{
    struct AdvJob {
        HANDLE srv_conv;
        HANDLE cli_conv;
        HANDLE topic;
        HANDLE item;
        UINT fmt;
        bool nodata;
    };
    struct AdvBatch {
        std::vector<AdvJob> jobs;
        size_t idx = 0;
        HANDLE active_data = nullptr;
    };
    auto unwind_adv = [](void *p) {
        auto *b = (AdvBatch *)p;
        if (!b) return;
        pthread_mutex_lock(&dde_lock);
        if (b->active_data) {
            if (DdeData *ad = find_data_locked(b->active_data)) {
                if (!ad->app_owned) data_handles.erase((uintptr_t)b->active_data);
            }
        }
        for (size_t i = b->idx; i < b->jobs.size(); i++) {
            hsz_release_internal_ref_locked(b->jobs[i].topic);
            hsz_release_internal_ref_locked(b->jobs[i].item);
        }
        pthread_mutex_unlock(&dde_lock);
        delete b;
    };
    auto *batch = new (std::nothrow) AdvBatch();
    if (!batch) return FALSE;

    pthread_mutex_lock(&dde_lock);
    DdeInstance *srv = find_inst_or_err_locked(idInst);
    if (!srv) {
        pthread_mutex_unlock(&dde_lock);
        delete batch;
        return FALSE;
    }
    if ((hszTopic && !find_hsz_locked(hszTopic)) || (hszItem && !find_hsz_locked(hszItem))) {
        srv->last_error = DMLERR_INVALIDPARAMETER_;
        pthread_mutex_unlock(&dde_lock);
        delete batch;
        return FALSE;
    }

    bool adv_oom = false;
    for (const auto &kv : convs) {
        if (adv_oom) break;
        DdeConv *sc = kv.second.get();
        if (!sc || sc->is_client || sc->inst_id != idInst) continue;
        if (!(sc->status & ST_CONNECTED_)) continue;
        if (hszTopic && sc->hsz_topic != hszTopic) continue;
        DdeConv *cc = find_conv_locked(sc->partner);
        DdeInstance *cli = cc ? find_inst_locked(cc->inst_id) : nullptr;
        if (!cc || !cli || !cli->cb) continue;
        for (const auto &a : sc->advises) {
            if (hszItem && a.hszItem != hszItem) continue;
            if (!tt::try_vec_grow(batch->jobs, batch->jobs.size() + 1u)) { adv_oom = true; break; }
            hsz_add_internal_ref_locked(sc->hsz_topic);
            hsz_add_internal_ref_locked(a.hszItem);
            batch->jobs.push_back({ sc->handle, cc->handle, sc->hsz_topic, a.hszItem, a.fmt, a.nodata });
        }
    }
    if (adv_oom) {
        for (const auto &j : batch->jobs) {
            hsz_release_internal_ref_locked(j.topic);
            hsz_release_internal_ref_locked(j.item);
        }
        srv->last_error = DMLERR_MEMORY_ERROR_;
        pthread_mutex_unlock(&dde_lock);
        delete batch;
        return FALSE;
    }
    pthread_mutex_unlock(&dde_lock);

    tt::UnwindUndo u_adv(batch, unwind_adv);
    size_t remaining = batch->jobs.size();
    for (; batch->idx < batch->jobs.size(); batch->idx++) {
        const auto &j = batch->jobs[batch->idx];
        remaining--;
        HANDLE hAdvData = nullptr;
        bool send_adv = true;

        if (!j.nodata) {
            PFNCALLBACK_ srv_cb = nullptr;
            pthread_mutex_lock(&dde_lock);
            DdeConv *sc = find_conv_locked(j.srv_conv);
            DdeInstance *s_in = (sc && (sc->status & ST_CONNECTED_)) ? find_inst_locked(sc->inst_id) : nullptr;
            if (s_in && s_in->cb && inst_cb_allowed_locked(s_in, sc)) srv_cb = s_in->cb;
            pthread_mutex_unlock(&dde_lock);
            if (!srv_cb) {
                send_adv = false;
            } else {
                hAdvData = call_dde_cb(srv_cb, XTYP_ADVREQ_, j.fmt, j.srv_conv, j.topic, j.item, nullptr, (ULONG_PTR)remaining, 0);
                if (!hAdvData || hAdvData == cbr_block()) {
                    hAdvData = nullptr;
                    send_adv = false;
                }
            }
        }

        batch->active_data = hAdvData;
        if (send_adv) {
            PFNCALLBACK_ cli_cb = nullptr;
            pthread_mutex_lock(&dde_lock);
            DdeConv *cc = find_conv_locked(j.cli_conv);
            DdeInstance *c_in = (cc && (cc->status & ST_CONNECTED_)) ? find_inst_locked(cc->inst_id) : nullptr;
            if (c_in && c_in->cb && inst_cb_allowed_locked(c_in, cc)) cli_cb = c_in->cb;
            pthread_mutex_unlock(&dde_lock);
            if (cli_cb) {
                call_dde_cb(cli_cb, XTYP_ADVDATA_, j.fmt, j.cli_conv, j.topic, j.item, hAdvData, 0, 0);
            }
        }
        batch->active_data = nullptr;

        pthread_mutex_lock(&dde_lock);
        if (hAdvData) {
            if (DdeData *ad = find_data_locked(hAdvData)) {
                if (!ad->app_owned) data_handles.erase((uintptr_t)hAdvData);
            }
        }
        hsz_release_internal_ref_locked(j.topic);
        hsz_release_internal_ref_locked(j.item);
        pthread_mutex_unlock(&dde_lock);
    }
    u_adv.end();
    delete batch;
    return TRUE;
}

static WINAPI UINT tt_DdeQueryConvInfo(HANDLE hConv, DWORD idTransaction, CONVINFO_ *pConvInfo)
{
    (void)idTransaction;
    if (!pConvInfo || !tt_mem_readable(pConvInfo, sizeof(DWORD))) return 0;
    DWORD req_cb = 0;
    if (!tt_probe_peek_copy(&req_cb, pConvInfo, sizeof req_cb)) return 0;
    if (req_cb < sizeof(DWORD)) return 0;

    size_t copy_len = std::min<size_t>(req_cb, sizeof(CONVINFO_));
    if (!tt_mem_writable(pConvInfo, copy_len)) return 0;

    CONVINFO_ ci = {};
    pthread_mutex_lock(&dde_lock);
    DdeConv *c = find_conv_locked(hConv);
    if (!c) {
        set_thread_err_locked(DMLERR_INVALIDPARAMETER_);
        pthread_mutex_unlock(&dde_lock);
        return 0;
    }
    ci.cb = (DWORD)copy_len;
    ci.hUser = c->user_handle;
    ci.hConvPartner = c->partner;
    ci.hszSvcPartner = c->hsz_svc_partner;
    ci.hszServiceReq = c->hsz_service_req;
    ci.hszTopic = c->hsz_topic;
    ci.hszItem = c->hsz_item;
    ci.wFmt = c->fmt;
    ci.wType = c->last_type;
    ci.wStatus = c->status;
    ci.wConvst = c->convst;
    ci.wLastError = c->last_error;
    ci.hConvList = c->conv_list;
    ci.ConvCtxt = c->ctx;
    ci.hwnd = c->is_client ? c->raw_client : c->raw_server;
    ci.hwndPartner = c->is_client ? c->raw_server : c->raw_client;
    pthread_mutex_unlock(&dde_lock);

    if (!tt_probe_poke_copy(pConvInfo, &ci, copy_len)) return 0;
    return (UINT)copy_len;
}

static WINAPI BOOL tt_DdeSetUserHandle(HANDLE hConv, DWORD id, DWORD_PTR hUser)
{
    (void)id;
    pthread_mutex_lock(&dde_lock);
    DdeConv *c = find_conv_locked(hConv);
    if (!c) {
        pthread_mutex_unlock(&dde_lock);
        return FALSE;
    }
    c->user_handle = hUser;
    pthread_mutex_unlock(&dde_lock);
    return TRUE;
}

static WINAPI BOOL tt_DdeAbandonTransaction(DWORD idInst, HANDLE hConv, DWORD idTransaction)
{
    (void)idTransaction;
    pthread_mutex_lock(&dde_lock);
    DdeInstance *in = find_inst_or_err_locked(idInst);
    if (!in) {
        pthread_mutex_unlock(&dde_lock);
        return FALSE;
    }
    if (hConv) {
        DdeConv *c = find_conv_locked(hConv);
        if (!c || c->inst_id != idInst) {
            in->last_error = DMLERR_INVALIDPARAMETER_;
            pthread_mutex_unlock(&dde_lock);
            return FALSE;
        }
    }
    pthread_mutex_unlock(&dde_lock);
    return TRUE;
}

static WINAPI BOOL tt_DdeImpersonateClient(HANDLE hConv)
{
    pthread_mutex_lock(&dde_lock);
    DdeConv *c = find_conv_locked(hConv);
    bool ok = (c != nullptr);
    DWORD inst_id = c ? c->inst_id : 0;
    pthread_mutex_unlock(&dde_lock);

    if (!ok) {
        return FALSE;
    }
    auto imp = (BOOL (WINAPI *)(DWORD))TT_BL_CACHED("advapi32", "ImpersonateSelf");
    if (!imp || !imp(2 /* SecurityImpersonation */)) {
        pthread_mutex_lock(&dde_lock);
        set_inst_err_locked(inst_id, DMLERR_SYS_ERROR_);
        pthread_mutex_unlock(&dde_lock);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_DdeSetQualityOfService(HWND hwndClient, const SQOS_ *pqosNew, SQOS_ *pqosPrev)
{
    if (!tt_window_get(hwndClient)) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (!pqosNew || !tt_mem_readable(pqosNew, sizeof(SQOS_))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    SQOS_ next = {};
    if (!tt_probe_peek_copy(&next, pqosNew, sizeof next)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (next.Length < sizeof(SQOS_)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pqosPrev && !tt_mem_writable(pqosPrev, sizeof(SQOS_))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    SQOS_ prev = { sizeof(SQOS_), 2 /* SecurityImpersonation */, 1 /* SECURITY_DYNAMIC_TRACKING */, 1 };
    pthread_mutex_lock(&dde_lock);
    if (hwnd_qos.size() > hwnd_qos_prune_at) {
        for (auto it = hwnd_qos.begin(); it != hwnd_qos.end(); ) {
            if (!tt_window_get(it->first)) it = hwnd_qos.erase(it);
            else ++it;
        }
        size_t sz = hwnd_qos.size();
        size_t next_at = (sz > SIZE_MAX / 2) ? SIZE_MAX : sz * 2;
        hwnd_qos_prune_at = next_at > 256 ? next_at : 256;
    }
    auto it = hwnd_qos.find(hwndClient);
    if (it != hwnd_qos.end()) {
        prev = it->second;
        it->second = next;
    } else {
        if (!tt::try_hash_insert_probe(hwnd_qos)) {
            pthread_mutex_unlock(&dde_lock);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        hwnd_qos.emplace(hwndClient, next);
    }
    __atomic_store_n(&hwnd_qos_live, 1u, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&dde_lock);

    if (pqosPrev && !tt_probe_poke_copy(pqosPrev, &prev, sizeof prev)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

bool tt_dde_query_qos(HWND hwndClient, void *out_qos)
{
    if (!out_qos) return false;
    SQOS_ qos{};
    qos.Length = sizeof(SQOS_);
    qos.ImpersonationLevel = 2; /* SecurityImpersonation */
    qos.ContextTrackingMode = 1; /* SECURITY_DYNAMIC_TRACKING */
    qos.EffectiveOnly = 1;
    pthread_mutex_lock(&dde_lock);
    auto it = hwnd_qos.find(hwndClient);
    if (it != hwnd_qos.end()) qos = it->second;
    pthread_mutex_unlock(&dde_lock);
    memcpy(out_qos, &qos, sizeof qos);
    return true;
}

static WINAPI BOOL tt_ImpersonateDdeClientWindow(HWND hWndClient, HWND hWndServer)
{
    if (!tt_window_get(hWndClient) || !tt_window_get(hWndServer)) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    auto imp = (BOOL (WINAPI *)(DWORD))TT_BL_CACHED("advapi32", "ImpersonateSelf");
    return imp ? imp(2 /* SecurityImpersonation */) : FALSE;
}

TT_IMAGE_PROCS("user32", wndproc_raw_dde, (void *)raw_dde_cli_proc_a, (void *)raw_dde_cli_proc_w, (void *)raw_dde_srv_proc_a, (void *)raw_dde_srv_proc_w)

TT_EXPORTS("user32", user32_dde,
    TT_X(DdeInitializeA), TT_X(DdeInitializeW), TT_X(DdeUninitialize),
    TT_X(DdeGetLastError), TT_X(DdeEnableCallback),
    TT_X(DdeCreateStringHandleA), TT_X(DdeCreateStringHandleW),
    TT_X(DdeFreeStringHandle), TT_X(DdeKeepStringHandle),
    TT_X(DdeQueryStringA), TT_X(DdeQueryStringW), TT_X(DdeCmpStringHandles),
    TT_X(DdeCreateDataHandle), TT_X(DdeAddData), TT_X(DdeGetData),
    TT_X(DdeAccessData), TT_X(DdeUnaccessData), TT_X(DdeFreeDataHandle),
    TT_X(DdeNameService), TT_X(DdeConnect), TT_X(DdeConnectList),
    TT_X(DdeQueryNextServer), TT_X(DdeDisconnect), TT_X(DdeDisconnectList),
    TT_X(DdeReconnect), TT_X(DdeClientTransaction), TT_X(DdePostAdvise),
    TT_X(DdeQueryConvInfo), TT_X(DdeSetUserHandle), TT_X(DdeImpersonateClient),
    TT_X(DdeAbandonTransaction), TT_X(DdeSetQualityOfService),
    TT_X(ImpersonateDdeClientWindow))
