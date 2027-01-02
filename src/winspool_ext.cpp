/*
 * Print spooler closure:
 *   - winspool.drv (102 exports): printers, forms, monitors, ports, print processors,
 *     print providors, printer drivers, jobs, printer data/keys, change notifications,
 *     XcvDataW, StartDocDlg, ExtDeviceMode, PrinterProperties, PerfOpen/Collect/Close.
 *   - spoolss (20 exports): spooler memory/string helpers, router/init, driver/monitor/port
 *     forwarding, SplInitializeWinSpoolDrv.
 *   - localspl (2 exports): InitializePrintMonitor (MONITOREX), InitializePrintProvidor (PRINTPROVIDOR).
 *   - winprint (5 exports): print processor lifecycle & datatype enumeration.
 *   - localui (1 export): InitializePrintMonitorUI (MONITORUI).
 *   - printui (1 export): PrintUIEntryW command-line printer administration.
 */
#include "print_internal.h"
#include "util/sysv_lock.h"
#define WS_API(dll, name) ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })
extern bool tt_printer_merge_devmode(const WCHAR *name, const tt_devmodew *in, tt_devmodew *out);
#include "com.h"
#include "fingerprint.h"
#include "nls.h"
#include "ui.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/copy_over.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include <algorithm>
#include <atomic>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <wctype.h>
#include <new>

/* External-linkage COM interfaces for Print Async Notifications (never anonymous namespace!) */
namespace tt_winspool_com {
static constexpr GUID IID_IPrintAsyncNotifyChannel_    = { 0x4a5031b1, 0x1f3f, 0x4db0, { 0xa4, 0x62, 0x45, 0x30, 0xed, 0x8b, 0x04, 0x51 } };
static constexpr GUID IID_IPrintAsyncNotifyCallback_   = { 0x7def34c1, 0x9d92, 0x4c99, { 0xb3, 0xb3, 0xdb, 0x94, 0xa9, 0xd4, 0x19, 0x1b } };
static constexpr GUID IID_IPrintAsyncNotifyDataObject_ = { 0x77cf513e, 0x5d49, 0x4789, { 0x9f, 0x30, 0xd0, 0x82, 0x2b, 0x33, 0x5c, 0x0d } };

struct IPrintAsyncNotifyDataObject_ : tt::IUnknown {
    virtual HRESULT WINAPI AcquireData(BYTE **ppData, ULONG *pSize, GUID **ppType) = 0;
    virtual HRESULT WINAPI ReleaseData() = 0;
};
struct IPrintAsyncNotifyChannel_ : tt::IUnknown {
    virtual HRESULT WINAPI SendNotification(IPrintAsyncNotifyDataObject_ *pData) = 0;
    virtual HRESULT WINAPI CloseChannel(IPrintAsyncNotifyDataObject_ *pData) = 0;
};
struct IPrintAsyncNotifyCallback_ : tt::IUnknown {
    virtual HRESULT WINAPI OnEventNotify(IPrintAsyncNotifyChannel_ *pChannel, IPrintAsyncNotifyDataObject_ *pData) = 0;
    virtual HRESULT WINAPI ChannelClosed(IPrintAsyncNotifyChannel_ *pChannel, IPrintAsyncNotifyDataObject_ *pData) = 0;
};
} // namespace tt_winspool_com

namespace {

constexpr DWORD ERR_SUCCESS_ = 0;
constexpr DWORD ERR_FILE_NOT_FOUND_ = 2;
constexpr DWORD ERR_PATH_NOT_FOUND_ = 3;
constexpr DWORD ERR_ACCESS_DENIED_ = 5;
constexpr DWORD ERR_INVALID_HANDLE_ = 6;
constexpr DWORD ERR_NOT_ENOUGH_MEM_ = 8;
constexpr DWORD ERR_NOT_SUPPORTED_ = 50;
constexpr DWORD ERR_FILE_EXISTS_ = 80;
constexpr DWORD ERR_INVALID_PARAM_ = 87;
constexpr DWORD ERR_INSUFF_BUF_ = 122;
constexpr DWORD ERR_INVALID_LEVEL_ = 124;
constexpr DWORD ERR_ALREADY_EXISTS_ = 183;
constexpr DWORD ERR_MORE_DATA_ = 234;
constexpr DWORD ERR_NO_MORE_ITEMS_ = 259;
constexpr DWORD ERR_CANCELLED_ = 1223;
constexpr DWORD ERR_RPC_NULL_PTR_ = 1780;
constexpr DWORD ERR_INVALID_USER_BUF_ = 1784;
constexpr DWORD ERR_UNKNOWN_PORT_ = 1796;
constexpr DWORD ERR_UNKNOWN_DRIVER_ = 1797;
constexpr DWORD ERR_UNKNOWN_PROC_ = 1798;
constexpr DWORD ERR_INVALID_PRN_NAME_ = 1801;
constexpr DWORD ERR_PRN_ALREADY_EXISTS_ = 1802;
constexpr DWORD ERR_INVALID_DATATYPE_ = 1804;
constexpr DWORD ERR_INVALID_ENV_ = 1805;
constexpr DWORD ERR_INVALID_FORM_NAME_ = 1902;
constexpr DWORD ERR_INVALID_FORM_SIZE_ = 1903;
constexpr DWORD ERR_UNKNOWN_MONITOR_ = 3000;
constexpr DWORD ERR_DRIVER_IN_USE_ = 3001;
constexpr DWORD ERR_SPL_NO_STARTDOC_ = 3003;
constexpr DWORD ERR_MONITOR_EXISTS_ = 3006;
constexpr DWORD ERR_PROC_EXISTS_ = 3007;

static size_t wstr_alloc_bytes(const tt_wstr &s) noexcept
{
    size_t b = 0;
    return tt::checked_mul(s.size() + 1u, sizeof(WCHAR), &b) ? b : (size_t)PTRDIFF_MAX;
}
template <typename C>
static bool try_tree_insert_probe(const C &, size_t extra = 0) noexcept
{
    size_t need = sizeof(typename C::value_type) + 64u;
    if (need < 64u) need = 64u;
    if (extra && !tt::checked_add(need, extra, &need)) return false;
    return tt::try_alloc_probe(need);
}

static tt_wstr w_of(const char16_t *s) { return tt_wstr((const WCHAR *)s); }
static tt_wstr lower_w(const tt_wstr &s)
{
    tt_wstr r = s;
    for (WCHAR &c : r) c = (WCHAR)tt_downcase16_hot(c);
    return r;
}
static bool non_empty_wstr(const WCHAR *s)
{
    uint16_t ch = 0;
    return s && tt_peek_u16(s, &ch) && ch != 0;
}
static bool read_wstr_opt(const WCHAR *p, tt_wstr &out)
{
    out.clear();
    std::u16string tmp;
    if (!tt_peek_guest_wstr(p, tmp, /*allow_null=*/true)) return false;
    if (!tmp.empty()) {
        if (!tt::try_str_reset_resize(out, tmp.size())) return false;
        memcpy(&out[0], tmp.data(), tmp.size() * sizeof(WCHAR));
    }
    return true;
}
static bool is_local_server(const WCHAR *name)
{
    if (!name) return true;
    tt_wstr ws;
    if (!read_wstr_opt(name, ws)) return false;
    if (ws.empty()) return true;
    if (ws.size() < 3) return false;
    if (ws[0] == '\\' && ws[1] == '\\' && ws[2]) {
        /* Accept local machine name or localhost / 127.0.0.1 */
        UI("kernel32", GetComputerNameW, BOOL (WINAPI *)(WCHAR *, DWORD *));
        WCHAR comp[256] = {};
        DWORD cn = 256;
        if (GetComputerNameW_ && GetComputerNameW_(comp, &cn) && tt_ws_same_name(comp, ws.c_str() + 2))
            return true;
        if (tt_ws_same_name(w_of(u"localhost"), ws.c_str() + 2) || tt_ws_same_name(w_of(u"127.0.0.1"), ws.c_str() + 2))
            return true;
        return false;
    }
    return false;
}
static tt_wstr read_str_arg(const void *p, bool wide)
{
    if (!p) return tt_wstr();
    if (wide) {
        tt_wstr out;
        if (!read_wstr_opt((const WCHAR *)p, out)) return tt_wstr();
        return out;
    }
    std::string a;
    if (!tt_peek_guest_astr((const char *)p, a) || a.empty()) return tt_wstr();
    return tt_ws_from_acp(a.c_str());
}
static bool read_wstr_nonempty(const WCHAR *p, tt_wstr &out)
{
    return p && read_wstr_opt(p, out) && !out.empty();
}

/* Buffer packer matching winspool.cpp layout (structs at front, strings/DEVMODEs trailing) */
struct ext_packer {
    uint8_t *buf;
    DWORD cb;
    size_t need;
    bool wide;
    bool overflow = false;
    bool fault = false;
    ext_packer(void *b, DWORD n, size_t structs, bool w)
        : buf((uint8_t *)b), cb(n), need(structs), wide(w), overflow(structs > (size_t)UINT32_MAX) {}
    bool fits() const { return !overflow && !fault && buf && need <= cb; }
    bool align_add(size_t align_mask, size_t add, size_t *off_out)
    {
        size_t off = 0, next = 0;
        if (overflow || !tt::checked_add(need, align_mask, &off)) { overflow = true; return false; }
        off &= ~align_mask;
        if (!tt::checked_add(off, add, &next) || next > (size_t)UINT32_MAX) { overflow = true; return false; }
        need = next;
        *off_out = off;
        return true;
    }
    /* the A functions report and need the W layout's size, as winspool.cpp's packer */
    void *str(const tt_wstr &s)
    {
        size_t n = 0;
        if (s.size() == SIZE_MAX || !tt::checked_mul<size_t>(s.size() + 1, 2, &n)) { overflow = true; return nullptr; }
        std::string a;
        if (!wide) a = tt_ws_to_acp(s);
        size_t add = (a.size() + 1 > n) ? (a.size() + 1) : n;
        size_t off = 0;
        if (!align_add(1, add, &off) || !fits()) return nullptr;
        bool ok = wide ? tt_probe_poke_copy(buf + off, s.c_str(), n)
                       : tt_probe_poke_copy(buf + off, a.c_str(), a.size() + 1);
        if (!ok) { fault = true; return nullptr; }
        return buf + off;
    }
    void *str_opt(const tt_wstr &s) { return s.empty() ? nullptr : str(s); }
    void *blob(const void *data, size_t len)
    {
        size_t off = 0;
        if (!align_add(sizeof(void *) - 1, len, &off) || !fits()) return nullptr;
        if (len && data && !tt_probe_poke_copy(buf + off, data, len)) { fault = true; return nullptr; }
        return buf + off;
    }
    void *devmode(const tt_devmodew *dm)
    {
        if (!dm) return nullptr;
        size_t off = 0;
        size_t n = wide ? sizeof(tt_devmodew) : sizeof(tt_devmodea);
        if (!align_add(sizeof(void *) - 1, sizeof(tt_devmodew), &off) || !fits()) return nullptr;
        bool ok = false;
        if (wide) ok = tt_probe_poke_copy(buf + off, dm, n);
        else { tt_devmodea a; tt_devmode_w_to_a(dm, &a); ok = tt_probe_poke_copy(buf + off, &a, n); }
        if (!ok) { fault = true; return nullptr; }
        return buf + off;
    }
    bool write_at(void *at, const void *src, size_t n)
    {
        if (!tt_probe_poke_copy(at, src, n)) { fault = true; return false; }
        return true;
    }
};

/* ---- Shared thread-safe spooler state (heap-allocated once to avoid exit destructor races) */
struct monitor_entry {
    tt_wstr name;
    tt_wstr env;
    tt_wstr dll;
    bool builtin = false;
};
struct port_entry {
    tt_wstr name;
    tt_wstr monitor;
    tt_wstr desc;
    DWORD type = 1; /* PORT_TYPE_WRITE */
    bool builtin = false;
};
struct proc_entry {
    tt_wstr name;
    tt_wstr env;
    tt_wstr dll;
    bool builtin = false;
};
struct prov_entry {
    tt_wstr name;
    tt_wstr env;
    tt_wstr dll;
    bool builtin = false;
};
using driver_entry = tt_driver_entry;
struct RegBuf {
    LONG refs = 1;
    tt::TryBuf buf;
    void pin() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void unpin() { if (!__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL)) delete this; }
};
struct reg_value {
    DWORD type = 1;
    RegBuf *data = nullptr;
    reg_value() = default;
    reg_value(const reg_value &o) : type(o.type), data(o.data) { if (data) data->pin(); }
    reg_value(reg_value &&o) noexcept : type(o.type), data(o.data) { o.data = nullptr; }
    reg_value &operator=(const reg_value &o)
    {
        if (this != &o) {
            if (o.data) o.data->pin();
            if (data) data->unpin();
            type = o.type; data = o.data;
        }
        return *this;
    }
    reg_value &operator=(reg_value &&o) noexcept
    {
        if (this != &o) {
            if (data) data->unpin();
            type = o.type; data = o.data; o.data = nullptr;
        }
        return *this;
    }
    ~reg_value() { if (data) data->unpin(); }
    const uint8_t *bytes() const { return (data && data->buf.size()) ? (const uint8_t *)data->buf.data() : nullptr; }
    size_t size() const { return data ? data->buf.size() : 0; }
    bool set_bytes(const void *p, size_t n)
    {
        RegBuf *nb = new (std::nothrow) RegBuf();
        if (!nb) return false;
        if (n && !nb->buf.append(p, n)) { nb->unpin(); return false; }
        if (data) data->unpin();
        data = nb;
        return true;
    }
};
struct notify_entry {
    HANDLE event = nullptr;
    tt::Ref ev_obj;
    tt_wstr printer;
    bool is_server = false;
    DWORD watch_flags = 0;
    DWORD pending_changes = 0;
};

struct stored_job_prop {
    tt_wstr orig_name;
    DWORD type = 0;
    int64_t num_val = 0;
    tt_wstr str_val;
    tt::TryBuf blob_val;
};

struct async_notify_reg {
    LONG refs = 1;
    HANDLE handle = nullptr;
    tt_wstr printer_lower;
    GUID schema{};
    DWORD user_filter = 0;
    DWORD conv_style = 0;
    tt_winspool_com::IPrintAsyncNotifyCallback_ *cb = nullptr;
    ~async_notify_reg() = default;
    void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *r = static_cast<async_notify_reg *>(p);
        if (!r || tt_unwind_ending) return;
        auto *c = r->cb;
        r->cb = nullptr;
        delete r;
        if (c) tt::com_release_safe(c);
    }
    void release()
    {
        if (!__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL)) destroy(this);
    }
};

struct spooler_state {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    bool initialized = false;

    std::vector<tt_printer_desc> dynamic_printers;
    std::map<tt_wstr, tt_printer_desc> printer_overrides; /* key: lower_w(name) */
    /* key: lower_w(name); SetPrinter 2/8/9, AddPrinter, PrinterProperties.
     * shortcut: per process (Windows keeps it in the registry, so other processes see it); persist it there
     * when a launcher's DOCUMENTDEFAULTS must reach the game. */
    std::map<tt_wstr, tt_devmodew> default_devmodes;
    std::map<tt_wstr, tt_devmodew> user_devmodes;          /* bSetDevModePerUser / bGetDevModePerUser */
    std::set<tt_wstr> unloaded_drivers;                    /* SplDriverUnloadComplete */
    DWORD pnp_generation = 0;
    DWORD logged_events = 0;
    std::set<tt_wstr> deleted_printers;                   /* key: lower_w(name) */
    std::set<tt_wstr> connected_printers;                 /* key: lower_w(name) */

    std::vector<tt_custom_form> custom_forms;
    std::vector<monitor_entry> monitors;
    std::vector<port_entry> ports;
    std::vector<proc_entry> procs;
    std::vector<prov_entry> provs;
    std::vector<driver_entry> drivers;
    std::vector<tt_job_record> jobs;
    std::map<std::pair<tt_wstr, DWORD>, std::map<tt_wstr, std::shared_ptr<stored_job_prop>>> job_props;
    std::vector<async_notify_reg *> async_regs;
    uintptr_t next_async_reg_id = 0x50414E01u;

    /* printer_key ("" for server, lower_w(printer) for printer) -> subkey (lower) -> valname (lower) -> (orig_name, val) */
    struct key_bag {
        tt_wstr orig_subkey;
        std::map<tt_wstr, std::pair<tt_wstr, reg_value>> values;
    };
    std::map<tt_wstr, std::map<tt_wstr, key_bag>> reg;
    std::vector<notify_entry> notifies;
    std::map<void *, DWORD> notify_info_caps;

    void init_defaults_locked()
    {
        if (initialized) return;
        initialized = true;
        auto try_wstr = [](const char16_t *s, tt_wstr &out) noexcept -> bool {
            size_t len = 0;
            while (s[len]) len++;
            if (!tt::try_str_reserve(out, len)) return false;
            out.assign((const WCHAR *)s, len);
            return true;
        };
        auto try_lower = [](const tt_wstr &s, tt_wstr &out) noexcept -> bool {
            if (!tt::try_str_reserve(out, s.size())) return false;
            out.assign(s);
            for (WCHAR &c : out) c = (WCHAR)tt_downcase16_hot(c);
            return true;
        };
        const char16_t *def_env_s = TT_64 ? u"Windows x64" : u"Windows NT x86";
        auto add_mon = [&](const char16_t *n, const char16_t *dll) {
            monitor_entry m{};
            if (!try_wstr(n, m.name) || !try_wstr(def_env_s, m.env) || !try_wstr(dll, m.dll)) return;
            m.builtin = true;
            if (!tt::try_vec_grow(monitors, monitors.size() + 1)) return;
            monitors.push_back(std::move(m));
        };
        add_mon(u"Local Port", u"localspl.dll");
        add_mon(u"Standard TCP/IP Port", u"tcpmon.dll");

        auto add_port = [&](const char16_t *n, DWORD type) {
            port_entry p{};
            if (!try_wstr(n, p.name) || !try_wstr(u"Local Port", p.monitor) || !try_wstr(u"Local Port", p.desc)) return;
            p.type = type;
            p.builtin = true;
            if (!tt::try_vec_grow(ports, ports.size() + 1)) return;
            ports.push_back(std::move(p));
        };
        add_port(u"PORTPROMPT:", 1);
        add_port(u"FILE:", 1);
        add_port(u"LPT1:", 3);
        add_port(u"COM1:", 3);
        add_port(u"NUL:", 1);

        {
            proc_entry pr{};
            if (try_wstr(u"winprint", pr.name) && try_wstr(def_env_s, pr.env) && try_wstr(u"winprint.dll", pr.dll) &&
                tt::try_vec_grow(procs, procs.size() + 1)) {
                pr.builtin = true;
                procs.push_back(std::move(pr));
            }
        }
        {
            prov_entry pv{};
            if (try_wstr(u"Local Print Provider", pv.name) && try_wstr(def_env_s, pv.env) && try_wstr(u"localspl.dll", pv.dll) &&
                tt::try_vec_grow(provs, provs.size() + 1)) {
                pv.builtin = true;
                provs.push_back(std::move(pv));
            }
        }
        {
            driver_entry pdf_drv;
            if (try_wstr(u"Microsoft Print To PDF", pdf_drv.name) &&
                try_wstr(def_env_s, pdf_drv.env) &&
                try_wstr(u"C:\\Windows\\system32\\winspool.drv", pdf_drv.driver_path) &&
                try_wstr(u"C:\\Windows\\system32\\winspool.drv", pdf_drv.data_file) &&
                try_wstr(u"C:\\Windows\\system32\\winspool.drv", pdf_drv.config_file) &&
                try_wstr(u"RAW", pdf_drv.default_datatype) &&
                try_wstr(u"Microsoft", pdf_drv.mfg) &&
                try_wstr(u"Microsoft", pdf_drv.provider) &&
                try_wstr(u"winprint", pdf_drv.print_processor) &&
                tt::try_vec_grow(drivers, drivers.size() + 1)) {
                pdf_drv.builtin = true;
                drivers.push_back(std::move(pdf_drv));
            }
        }

        /* Standard Windows server PrinterData defaults */
        auto ensure_srv_bag = [&]() -> key_bag * {
            tt_wstr empty_w;
            auto rit = reg.find(empty_w);
            if (rit == reg.end()) {
                if (!try_tree_insert_probe(reg)) return nullptr;
                rit = reg.emplace(tt_wstr(), std::map<tt_wstr, key_bag>{}).first;
            }
            auto kit = rit->second.find(empty_w);
            if (kit == rit->second.end()) {
                if (!try_tree_insert_probe(rit->second)) return nullptr;
                kit = rit->second.emplace(tt_wstr(), key_bag{}).first;
            }
            return &kit->second;
        };
        auto set_srv_val = [&](const char16_t *vname, reg_value &&rv) {
            key_bag *bag = ensure_srv_bag();
            if (!bag) return;
            tt_wstr vn, lvn;
            if (!try_wstr(vname, vn) || !try_lower(vn, lvn)) return;
            auto vit = bag->values.find(lvn);
            if (vit != bag->values.end()) {
                vit->second = { std::move(vn), std::move(rv) };
                return;
            }
            if (!try_tree_insert_probe(bag->values)) return;
            bag->values.emplace(std::move(lvn), std::make_pair(std::move(vn), std::move(rv)));
        };
        auto set_srv_str = [&](const char16_t *vname, const char16_t *val) {
            tt_wstr vv;
            if (!try_wstr(val, vv)) return;
            reg_value rv; rv.type = 1 /* REG_SZ */;
            if (!rv.set_bytes(vv.c_str(), (vv.size() + 1) * 2)) return;
            set_srv_val(vname, std::move(rv));
        };
        auto set_srv_dw = [&](const char16_t *vname, DWORD val) {
            reg_value rv; rv.type = 4 /* REG_DWORD */;
            if (!rv.set_bytes(&val, 4)) return;
            set_srv_val(vname, std::move(rv));
        };
        set_srv_str(u"DefaultSpoolDirectory", u"C:\\Windows\\system32\\spool\\PRINTERS");
        set_srv_str(u"Architecture", def_env_s);
        set_srv_dw(u"MajorVersion", 3);
        set_srv_dw(u"MinorVersion", 0);
        set_srv_dw(u"PortThreadPriority", 0);
        set_srv_dw(u"SchedulerThreadPriority", 0);
    }
};

spooler_state &S()
{
    alignas(spooler_state) static unsigned char storage[sizeof(spooler_state)];
    static spooler_state *st = new (storage) spooler_state();
    return *st;
}

static bool reg_set_locked(spooler_state &s, const tt_wstr &root, const tt_wstr &sub,
                           const tt_wstr &orig_sub, const tt_wstr &lval,
                           tt_wstr &&vname, reg_value &&rv)
{
    auto rit = s.reg.find(root);
    size_t need = 0;
    auto add_need = [&](size_t x) noexcept -> bool { return tt::checked_add(need, x, &need); };
    if (rit == s.reg.end() && !add_need(sizeof(decltype(s.reg)::value_type) + 64u + wstr_alloc_bytes(root)))
        return false;
    bool need_sub = (rit == s.reg.end());
    decltype(rit->second.end()) kit{};
    if (!need_sub) {
        kit = rit->second.find(sub);
        need_sub = (kit == rit->second.end());
    }
    if (need_sub && !add_need(sizeof(decltype(rit->second)::value_type) + 64u + wstr_alloc_bytes(sub)))
        return false;
    if ((need_sub || kit->second.orig_subkey.empty()) && !orig_sub.empty() && !add_need(wstr_alloc_bytes(orig_sub)))
        return false;
    bool need_val = need_sub || kit->second.values.find(lval) == kit->second.values.end();
    if (need_val && !add_need(sizeof(decltype(kit->second.values)::value_type) + 64u + wstr_alloc_bytes(lval)))
        return false;
    if (need && !tt::try_alloc_probe(need)) return false;
    auto &bag = s.reg[root][sub];
    if (bag.orig_subkey.empty() && !orig_sub.empty()) bag.orig_subkey = orig_sub;
    bag.values[lval] = { std::move(vname), std::move(rv) };
    return true;
}
static bool add_str_bytes(size_t &sum, const tt_wstr &s) noexcept
{
    return tt::checked_add(sum, wstr_alloc_bytes(s), &sum);
}
static bool add_str_bytes(size_t &sum, const std::string &s) noexcept
{
    size_t b = 0;
    return tt::checked_add(s.size(), (size_t)1u, &b) && tt::checked_add(sum, b, &sum);
}
static bool add_elem_str_bytes(size_t &sum, const tt_printer_desc &d) noexcept
{
    return add_str_bytes(sum, d.name) && add_str_bytes(sum, d.port) &&
           add_str_bytes(sum, d.driver) && add_str_bytes(sum, d.comment) &&
           add_str_bytes(sum, d.location);
}
static bool add_elem_str_bytes(size_t &sum, const tt_custom_form &f) noexcept
{
    return add_str_bytes(sum, f.name);
}
static bool add_elem_str_bytes(size_t &sum, const monitor_entry &m) noexcept
{
    return add_str_bytes(sum, m.name) && add_str_bytes(sum, m.env) && add_str_bytes(sum, m.dll);
}
static bool add_elem_str_bytes(size_t &sum, const port_entry &p) noexcept
{
    return add_str_bytes(sum, p.name) && add_str_bytes(sum, p.monitor) && add_str_bytes(sum, p.desc);
}
static bool add_elem_str_bytes(size_t &sum, const proc_entry &p) noexcept
{
    return add_str_bytes(sum, p.name) && add_str_bytes(sum, p.env) && add_str_bytes(sum, p.dll);
}
static bool add_elem_str_bytes(size_t &sum, const driver_entry &d) noexcept
{
    return add_str_bytes(sum, d.name) && add_str_bytes(sum, d.env) &&
           add_str_bytes(sum, d.driver_path) && add_str_bytes(sum, d.data_file) &&
           add_str_bytes(sum, d.config_file) && add_str_bytes(sum, d.help_file) &&
           add_str_bytes(sum, d.monitor_name) && add_str_bytes(sum, d.default_datatype) &&
           add_str_bytes(sum, d.mfg) && add_str_bytes(sum, d.provider) &&
           add_str_bytes(sum, d.print_processor);
}
static bool add_elem_str_bytes(size_t &sum, const tt_job_record &j) noexcept
{
    return add_str_bytes(sum, j.printer) && add_str_bytes(sum, j.machine) &&
           add_str_bytes(sum, j.user) && add_str_bytes(sum, j.document) &&
           add_str_bytes(sum, j.datatype) && add_str_bytes(sum, j.print_processor) &&
           add_str_bytes(sum, j.parameters) && add_str_bytes(sum, j.driver) &&
           add_str_bytes(sum, j.status_str) && add_str_bytes(sum, j.spool_path);
}
static bool add_elem_str_bytes(size_t &sum, const std::pair<tt_wstr, reg_value> &kv) noexcept
{
    return add_str_bytes(sum, kv.first);
}
template <typename T>
static bool try_copy_vec_locked(std::vector<T> &out, const std::vector<T> &src)
{
    if (src.empty()) return true;
    size_t sb = 0, total = 0;
    for (const auto &e : src) if (!add_elem_str_bytes(sb, e)) return false;
    if (!tt::checked_add(out.size(), src.size(), &total) || !tt::try_vec_grow(out, total) ||
        (sb && !tt::try_alloc_probe(sb)))
        return false;
    for (const auto &e : src) out.push_back(e);
    return true;
}

/* ---- ABI structs (verified on both x64 and i386) */
struct form_info_1_ { DWORD Flags; void *pName; SIZE Size; RECT ImageableArea; };
struct monitor_info_1_ { void *pName; };
struct monitor_info_2_ { void *pName, *pEnvironment, *pDLLName; };
struct port_info_1_ { void *pName; };
struct port_info_2_ { void *pPortName, *pMonitorName, *pDescription; DWORD fPortType, Reserved; };
struct proc_info_1_ { void *pName; };
struct datatype_info_1_ { void *pName; };
struct prov_info_1_ { void *pName, *pEnvironment, *pDLLName; };
struct prov_info_2_ { void *pOrder; };
static_assert(sizeof(prov_info_2_) == sizeof(void *), "PROVIDOR_INFO_2 ABI");

struct printer_info_2_ {
    void *pServerName, *pPrinterName, *pShareName, *pPortName, *pDriverName, *pComment, *pLocation, *pDevMode,
         *pSepFile, *pPrintProcessor, *pDatatype, *pParameters, *pSecurityDescriptor;
    DWORD Attributes, Priority, DefaultPriority, StartTime, UntilTime, Status, cJobs, AveragePPM;
};
struct printer_info_4_ { void *pPrinterName, *pServerName; DWORD Attributes; };
struct printer_info_5_ { void *pPrinterName, *pPortName; DWORD Attributes, DeviceNotSelectedTimeout, TransmissionRetryTimeout; };
struct printer_info_8_ { void *pDevMode; };

struct job_info_1_ {
    DWORD JobId; void *pPrinterName, *pMachineName, *pUserName, *pDocument, *pDatatype, *pStatus;
    DWORD Status, Priority, Position, TotalPages, PagesPrinted;
    tt_systemtime Submitted;
};
struct job_info_2_ {
    DWORD JobId; void *pPrinterName, *pMachineName, *pUserName, *pDocument, *pNotifyName, *pDatatype,
         *pPrintProcessor, *pParameters, *pDriverName, *pDevMode, *pStatus, *pSecurityDescriptor;
    DWORD Status, Priority, Position, StartTime, UntilTime, TotalPages, Size;
    tt_systemtime Submitted;
    DWORD Time, PagesPrinted;
};
struct job_info_3_ { DWORD JobId, NextJobId, Reserved; };
struct job_info_4_ {
    DWORD JobId; void *pPrinterName, *pMachineName, *pUserName, *pDocument, *pNotifyName, *pDatatype,
         *pPrintProcessor, *pParameters, *pDriverName, *pDevMode, *pStatus, *pSecurityDescriptor;
    DWORD Status, Priority, Position, StartTime, UntilTime, TotalPages, Size;
    tt_systemtime Submitted;
    DWORD Time, PagesPrinted;
    LONG SizeHigh;
};
using driver_info_2_ = tt_driver_info_2;
using driver_info_3_ = tt_driver_info_3;
using driver_info_6_ = tt_driver_info_6;
using driver_info_8_ = tt_driver_info_8;
struct printer_enum_values_ { void *pValueName; DWORD cbValueName, dwType; void *pData; DWORD cbData; };
struct printer_notify_info_data_ {
    WORD Type, Field; DWORD Reserved, Id;
    union { DWORD adwData[2]; struct { DWORD cbBuf; void *pBuf; } Data; };
};
struct printer_notify_info_ { DWORD Version, Flags, Count; printer_notify_info_data_ aData[1]; };
struct printer_defaults_ext_ { void *pDatatype, *pDevMode; DWORD DesiredAccess; };
struct doc_info_dlg_ { int cbSize; const void *lpszDocName, *lpszOutput, *lpszDatatype; DWORD fwType; };

static_assert(sizeof(job_info_1_) == (TT_64 ? 96 : 64), "JOB_INFO_1 ABI");
static_assert(sizeof(job_info_2_) == (TT_64 ? 160 : 104), "JOB_INFO_2 ABI");
static_assert(sizeof(job_info_3_) == 12, "JOB_INFO_3 ABI");
static_assert(sizeof(printer_enum_values_) == (TT_64 ? 32 : 20), "PRINTER_ENUM_VALUES ABI");
static_assert(sizeof(port_info_2_) == (TT_64 ? 32 : 20), "PORT_INFO_2 ABI");
static_assert(sizeof(monitor_info_2_) == (TT_64 ? 24 : 12), "MONITOR_INFO_2 ABI");

void pack_job(ext_packer &pk, uint8_t *at, DWORD level, const tt_job_record &j)
{
    bool w = pk.fits();
    switch (level) {
    case 1: {
        job_info_1_ i = {};
        i.JobId = j.id;
        i.pPrinterName = pk.str(j.printer);
        i.pMachineName = pk.str(j.machine);
        i.pUserName = pk.str(j.user);
        i.pDocument = pk.str(j.document);
        i.pDatatype = pk.str(j.datatype);
        i.pStatus = pk.str_opt(j.status_str);
        i.Status = j.status; i.Priority = j.priority; i.Position = j.position;
        i.TotalPages = j.total_pages; i.PagesPrinted = j.pages_printed;
        i.Submitted = j.submitted;
        if (w && pk.fits()) pk.write_at(at, &i, sizeof i);
        break;
    }
    case 2: {
        job_info_2_ i = {};
        i.JobId = j.id;
        i.pPrinterName = pk.str(j.printer);
        i.pMachineName = pk.str(j.machine);
        i.pUserName = pk.str(j.user);
        i.pDocument = pk.str(j.document);
        i.pNotifyName = pk.str(j.user);
        i.pDatatype = pk.str(j.datatype);
        i.pPrintProcessor = pk.str(j.print_processor);
        i.pParameters = pk.str(j.parameters);
        i.pDriverName = pk.str(j.driver);
        i.pDevMode = pk.devmode(&j.dm);
        i.pStatus = pk.str_opt(j.status_str);
        i.Status = j.status; i.Priority = j.priority; i.Position = j.position;
        i.TotalPages = j.total_pages; i.Size = j.size; i.Submitted = j.submitted; i.PagesPrinted = j.pages_printed;
        if (w && pk.fits()) pk.write_at(at, &i, sizeof i);
        break;
    }
    case 3: {
        job_info_3_ i = { j.id, 0, 0 };
        if (w && pk.fits()) pk.write_at(at, &i, sizeof i);
        break;
    }
    case 4: {
        job_info_4_ i = {};
        i.JobId = j.id;
        i.pPrinterName = pk.str(j.printer);
        i.pMachineName = pk.str(j.machine);
        i.pUserName = pk.str(j.user);
        i.pDocument = pk.str(j.document);
        i.pNotifyName = pk.str(j.user);
        i.pDatatype = pk.str(j.datatype);
        i.pPrintProcessor = pk.str(j.print_processor);
        i.pParameters = pk.str(j.parameters);
        i.pDriverName = pk.str(j.driver);
        i.pDevMode = pk.devmode(&j.dm);
        i.pStatus = pk.str_opt(j.status_str);
        i.Status = j.status; i.Priority = j.priority; i.Position = j.position;
        i.TotalPages = j.total_pages; i.Size = j.size; i.Submitted = j.submitted; i.PagesPrinted = j.pages_printed;
        if (w && pk.fits()) pk.write_at(at, &i, sizeof i);
        break;
    }
    }
}

size_t job_info_sz(DWORD lv)
{
    switch (lv) {
    case 1: return sizeof(job_info_1_); case 2: return sizeof(job_info_2_);
    case 3: return sizeof(job_info_3_); case 4: return sizeof(job_info_4_);
    }
    return 0;
}

} /* anonymous namespace */

/* ================================================================== Hooks called by src/winspool.cpp */

std::vector<tt_printer_desc> tt_ext_dynamic_printers(void)
{
    std::vector<tt_printer_desc> out;
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    s.init_defaults_locked();
    (void)try_copy_vec_locked(out, s.dynamic_printers);
    return out;
}
void tt_ext_apply_printer_overrides(tt_printer_desc &d)
{
    tt_wstr key = lower_w(d.name);
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    auto it = s.printer_overrides.find(key);
    if (it != s.printer_overrides.end()) {
        const tt_printer_desc &o = it->second;
        if ((!o.port.empty() && !tt::try_str_reserve(d.port, o.port.size())) ||
            (!o.driver.empty() && !tt::try_str_reserve(d.driver, o.driver.size())) ||
            !tt::try_str_reserve(d.comment, o.comment.size()) ||
            !tt::try_str_reserve(d.location, o.location.size()))
            return;
        if (!o.port.empty()) d.port.assign(o.port);
        if (!o.driver.empty()) d.driver.assign(o.driver);
        d.comment.assign(o.comment);
        d.location.assign(o.location);
        d.status = o.status;
        if (o.attributes) d.attributes = o.attributes;
    }
}
/* the printer's default DEVMODE as SetPrinter (levels 2, 8, 9: one user here) or PrinterProperties left it */
bool tt_ext_default_devmode(const tt_wstr &name, tt_devmodew *out)
{
    tt_wstr key = lower_w(name);
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    auto it = s.default_devmodes.find(key);
    if (it == s.default_devmodes.end()) return false;
    *out = it->second;
    return true;
}
static void set_default_devmode(const tt_wstr &name, const tt_devmodew &dm)
{
    tt_wstr key = lower_w(name);
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    auto it = s.default_devmodes.find(key);
    if (it != s.default_devmodes.end()) {
        it->second = dm;
    } else if (try_tree_insert_probe(s.default_devmodes, wstr_alloc_bytes(key))) {
        s.default_devmodes.emplace(std::move(key), dm);
    }
}
bool tt_ext_is_printer_deleted(const WCHAR *name)
{
    if (!name) return false;
    tt_wstr key = lower_w(name);
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    return s.deleted_printers.count(key) != 0;
}
std::vector<tt_custom_form> tt_ext_custom_forms(void)
{
    std::vector<tt_custom_form> out;
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    (void)try_copy_vec_locked(out, s.custom_forms);
    return out;
}
bool tt_ext_find_custom_form(const WCHAR *name, tt_custom_form *out)
{
    if (!name) return false;
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    for (const auto &f : s.custom_forms) {
        if (tt_ws_same_name(f.name, name)) {
            if (out) {
                if (!tt::try_str_reserve(out->name, f.name.size())) return false;
                out->name.assign(f.name);
                out->flags = f.flags;
                out->w = f.w;
                out->h = f.h;
                out->area = f.area;
            }
            return true;
        }
    }
    return false;
}
void tt_ext_job_register(const tt_job_record &rec)
{
    tt_job_record r = rec;
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    if (!tt::try_vec_grow(s.jobs, s.jobs.size() + 1)) return;
    r.position = (DWORD)s.jobs.size() + 1;
    s.jobs.push_back(std::move(r));
}
void tt_ext_job_update_size(DWORD job_id, DWORD add_bytes)
{
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    for (auto &j : s.jobs) if (j.id == job_id) { j.size += add_bytes; break; }
}
void tt_ext_job_update_pages(DWORD job_id, DWORD delta_pages)
{
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    for (auto &j : s.jobs) if (j.id == job_id) { j.total_pages += delta_pages; j.pages_printed += delta_pages; break; }
}
void tt_ext_job_remove(DWORD job_id)
{
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    for (size_t i = 0; i < s.jobs.size(); i++) {
        if (s.jobs[i].id == job_id) { s.jobs.erase(s.jobs.begin() + (long)i); break; }
    }
}
void tt_ext_notify_printer_change(const WCHAR *printer, DWORD change_bits)
{
    UI("kernel32", SetEvent, BOOL (WINAPI *)(HANDLE));
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    for (auto &n : s.notifies) {
        if (!(n.watch_flags & change_bits)) continue;
        if (n.is_server || !printer || tt_ws_same_name(n.printer, printer)) {
            n.pending_changes |= (n.watch_flags & change_bits);
            if (n.event && SetEvent_) SetEvent_(n.event);
        }
    }
}

/* ================================================================== Forms (AddForm / SetForm / DeleteForm) */

static BOOL add_form_impl(HANDLE hp, DWORD level, const void *pForm, bool wide)
{
    if (level != 1 && level != 2) { tt_set_last_error(ERR_INVALID_LEVEL_); return FALSE; }   /* before the handle (Win11 26100) */
    if (!tt_ws_is_valid_handle(hp, nullptr, nullptr, nullptr)) return FALSE;
    NTSTATUS st = 0;
    form_info_1_ f = {};
    if (!pForm || !tt_probe_read_range(pForm, sizeof(form_info_1_), &st) || !tt_peek_copy(&f, pForm, sizeof f)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    tt_wstr name = read_str_arg(f.pName, wide);
    if (name.empty()) { tt_set_last_error(ERR_INVALID_FORM_NAME_); return FALSE; }
    if (f.Size.cx <= 0 || f.Size.cy <= 0) { tt_set_last_error(ERR_INVALID_FORM_SIZE_); return FALSE; }
    if (tt_ws_is_builtin_form(name.c_str())) { tt_set_last_error(ERR_FILE_EXISTS_); return FALSE; }
    tt_custom_form cf;
    cf.name = name;
    cf.flags = f.Flags & ~1u; /* never FORM_BUILTIN */
    cf.w = f.Size.cx; cf.h = f.Size.cy;
    cf.area = f.ImageableArea;
    spooler_state &s = S();
    {
        tt::SysvScopedLock g(s.mu);
        for (const auto &ef : s.custom_forms)
            if (tt_ws_same_name(ef.name, name.c_str())) { tt_set_last_error(ERR_FILE_EXISTS_); return FALSE; }
        if (!tt::try_vec_grow(s.custom_forms, s.custom_forms.size() + 1)) {
            tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE;
        }
        s.custom_forms.push_back(std::move(cf));
    }
    tt_ext_notify_printer_change(nullptr, 0x10000 /* PRINTER_CHANGE_ADD_FORM */);
    return TRUE;
}
static WINAPI BOOL tt_AddFormW(HANDLE h, DWORD lv, BYTE *p) { return add_form_impl(h, lv, p, true); }
static WINAPI BOOL tt_AddFormA(HANDLE h, DWORD lv, BYTE *p) { return add_form_impl(h, lv, p, false); }

static BOOL set_form_impl(HANDLE hp, const WCHAR *name, DWORD level, const void *pForm, bool wide)
{
    if (!tt_ws_is_valid_handle(hp, nullptr, nullptr, nullptr)) return FALSE;
    if (level != 1 && level != 2) { tt_set_last_error(ERR_INVALID_LEVEL_); return FALSE; }
    tt_wstr fname = read_str_arg(name, true);
    if (fname.empty()) { tt_set_last_error(ERR_INVALID_FORM_NAME_); return FALSE; }
    NTSTATUS st = 0;
    form_info_1_ f = {};
    if (!pForm || !tt_probe_read_range(pForm, sizeof(form_info_1_), &st) || !tt_peek_copy(&f, pForm, sizeof f)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    if (tt_ws_is_builtin_form(fname.c_str())) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    if (f.Size.cx <= 0 || f.Size.cy <= 0) { tt_set_last_error(ERR_INVALID_FORM_SIZE_); return FALSE; }
    tt_wstr new_name = read_str_arg(f.pName, wide);
    spooler_state &s = S();
    bool found = false;
    {
        tt::SysvScopedLock g(s.mu);
        for (auto &cf : s.custom_forms) {
            if (tt_ws_same_name(cf.name, fname.c_str())) {
                if (!new_name.empty()) cf.name = std::move(new_name);
                cf.flags = f.Flags & ~1u;
                cf.w = f.Size.cx; cf.h = f.Size.cy;
                cf.area = f.ImageableArea;
                found = true;
                break;
            }
        }
    }
    if (!found) { tt_set_last_error(ERR_INVALID_FORM_NAME_); return FALSE; }
    tt_ext_notify_printer_change(nullptr, 0x20000 /* PRINTER_CHANGE_SET_FORM */);
    return TRUE;
}
static WINAPI BOOL tt_SetFormW(HANDLE h, LPWSTR name, DWORD lv, BYTE *p) { return set_form_impl(h, name, lv, p, true); }
static WINAPI BOOL tt_SetFormA(HANDLE h, LPSTR name, DWORD lv, BYTE *p)
{
    tt_wstr w = read_str_arg(name, false);
    return set_form_impl(h, name ? w.c_str() : nullptr, lv, p, false);
}

static BOOL delete_form_impl(HANDLE hp, const WCHAR *name)
{
    if (!tt_ws_is_valid_handle(hp, nullptr, nullptr, nullptr)) return FALSE;
    tt_wstr fname = read_str_arg(name, true);
    if (fname.empty()) { tt_set_last_error(ERR_INVALID_FORM_NAME_); return FALSE; }
    if (tt_ws_is_builtin_form(fname.c_str())) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    spooler_state &s = S();
    bool found = false;
    {
        tt::SysvScopedLock g(s.mu);
        for (size_t i = 0; i < s.custom_forms.size(); i++) {
            if (tt_ws_same_name(s.custom_forms[i].name, fname.c_str())) {
                s.custom_forms.erase(s.custom_forms.begin() + (long)i);
                found = true;
                break;
            }
        }
    }
    if (!found) { tt_set_last_error(ERR_INVALID_FORM_NAME_); return FALSE; }
    tt_ext_notify_printer_change(nullptr, 0x40000 /* PRINTER_CHANGE_DELETE_FORM */);
    return TRUE;
}
static WINAPI BOOL tt_DeleteFormW(HANDLE h, LPWSTR name) { return delete_form_impl(h, name); }
static WINAPI BOOL tt_DeleteFormA(HANDLE h, LPSTR name)
{
    tt_wstr w = read_str_arg(name, false);
    return delete_form_impl(h, name ? w.c_str() : nullptr);
}

/* ================================================================== Monitors */

static BOOL enum_monitors_impl(const WCHAR *server, DWORD level, void *buf, DWORD cb, DWORD *needed, DWORD *returned, bool wide)
{
    if (!needed || !returned) { tt_set_last_error(ERR_RPC_NULL_PTR_); return FALSE; }
    NTSTATUS st = 0;
    if (!tt_probe_write_range(needed, sizeof(DWORD), &st) || !tt_probe_write_range(returned, sizeof(DWORD), &st)) {
        tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE;
    }
    if (level != 1 && level != 2) { tt_set_last_error(ERR_INVALID_LEVEL_); return FALSE; }
    if ((!buf && cb) || (buf && cb && !tt_probe_write_range(buf, cb, &st))) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    if (!is_local_server(server)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    if (!tt_poke(returned, (DWORD)0)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    std::vector<monitor_entry> list;
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        s.init_defaults_locked();
        if (!try_copy_vec_locked(list, s.monitors)) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE; }
    }
    size_t sz = level == 1 ? sizeof(monitor_info_1_) : sizeof(monitor_info_2_);
    ext_packer pk(buf, cb, sz * list.size(), wide);
    for (size_t idx = 0; idx < list.size(); idx++) {
        bool w = pk.fits();
        if (level == 1) {
            monitor_info_1_ mi = {};
            mi.pName = pk.str(list[idx].name);
            if (w && pk.fits()) pk.write_at(pk.buf + idx * sz, &mi, sz);
        } else {
            monitor_info_2_ mi = {};
            mi.pName = pk.str(list[idx].name);
            mi.pEnvironment = pk.str(list[idx].env);
            mi.pDLLName = pk.str(list[idx].dll);
            if (w && pk.fits()) pk.write_at(pk.buf + idx * sz, &mi, sz);
        }
    }
    if (pk.fault || !tt_poke(needed, (DWORD)pk.need)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    if (!pk.fits() && pk.need) {
        if (buf && cb >= sz * list.size()) (void)tt_poke_zero(buf, sz * list.size());
        tt_set_last_error(ERR_INSUFF_BUF_);
        return FALSE;
    }
    if (!tt_poke(returned, (DWORD)list.size())) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_EnumMonitorsW(LPWSTR srv, DWORD lv, BYTE *buf, DWORD cb, DWORD *need, DWORD *ret)
{
    return enum_monitors_impl(srv, lv, buf, cb, need, ret, true);
}
static WINAPI BOOL tt_EnumMonitorsA(LPSTR srv, DWORD lv, BYTE *buf, DWORD cb, DWORD *need, DWORD *ret)
{
    tt_wstr w = read_str_arg(srv, false);
    return enum_monitors_impl(srv ? w.c_str() : nullptr, lv, buf, cb, need, ret, false);
}

bool tt_ext_has_monitor(const WCHAR *name)
{
    if (!name || !*name) return false;
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    s.init_defaults_locked();
    for (const auto &m : s.monitors)
        if (tt_ws_same_name(m.name, name)) return true;
    return false;
}

static BOOL add_monitor_impl(const WCHAR *server, DWORD level, const void *pMon, bool wide)
{
    if (level != 2) { tt_set_last_error(ERR_INVALID_LEVEL_); return FALSE; }
    if (!is_local_server(server)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    if (!pMon) return FALSE; /* Win11: NULL pMonitors on level 2 leaves LastError unchanged */
    NTSTATUS st = 0;
    monitor_info_2_ mi = {};
    if (!tt_probe_read_range(pMon, sizeof(monitor_info_2_), &st) || !tt_peek_copy(&mi, pMon, sizeof mi)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    tt_wstr name = read_str_arg(mi.pName, wide);
    tt_wstr env = read_str_arg(mi.pEnvironment, wide);
    tt_wstr dll = read_str_arg(mi.pDLLName, wide);
    if (name.empty() || dll.empty()) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    const char16_t *valid_env = tt_ws_validate_env(env.empty() ? nullptr : env.c_str(), false);
    if (!valid_env) return FALSE;
    /* Validate monitor DLL exists and exports InitializePrintMonitor[2] off-lock (Win11 parity) */
    UI("kernel32", LoadLibraryW, HMODULE (WINAPI *)(const WCHAR *));
    UI("kernel32", GetProcAddress, void *(WINAPI *)(HMODULE, const char *));
    UI("kernel32", FreeLibrary, BOOL (WINAPI *)(HMODULE));
    if (LoadLibraryW_ && GetProcAddress_ && FreeLibrary_) {
        HMODULE hm = LoadLibraryW_(dll.c_str());
        if (!hm) { tt_set_last_error(126 /* ERROR_MOD_NOT_FOUND */); return FALSE; }
        void *fn = GetProcAddress_(hm, "InitializePrintMonitor2");
        if (!fn) fn = GetProcAddress_(hm, "InitializePrintMonitor");
        FreeLibrary_(hm);
        if (!fn) { tt_set_last_error(127 /* ERROR_PROC_NOT_FOUND */); return FALSE; }
    }
    monitor_entry me{ name, w_of(valid_env), dll, false };
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    s.init_defaults_locked();
    for (const auto &m : s.monitors)
        if (tt_ws_same_name(m.name, name.c_str())) { tt_set_last_error(ERR_MONITOR_EXISTS_); return FALSE; }
    if (!tt::try_vec_grow(s.monitors, s.monitors.size() + 1)) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE; }
    s.monitors.push_back(std::move(me));
    tt_set_last_error(ERR_SUCCESS_);
    return TRUE;
}
static WINAPI BOOL tt_AddMonitorW(LPWSTR srv, DWORD lv, BYTE *p) { return add_monitor_impl(srv, lv, p, true); }
static WINAPI BOOL tt_AddMonitorA(LPSTR srv, DWORD lv, BYTE *p)
{
    tt_wstr w = read_str_arg(srv, false);
    return add_monitor_impl(srv ? w.c_str() : nullptr, lv, p, false);
}

static BOOL delete_monitor_impl(const WCHAR *server, const WCHAR *env, const WCHAR *name)
{
    if (!is_local_server(server)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    tt_wstr wname;
    if (!read_wstr_nonempty(name, wname)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    if (!tt_ws_validate_env(env, false)) return FALSE;
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    s.init_defaults_locked();
    for (size_t i = 0; i < s.monitors.size(); i++) {
        if (tt_ws_same_name(s.monitors[i].name, wname.c_str())) {
            if (s.monitors[i].builtin) { tt_set_last_error(ERR_ACCESS_DENIED_); return FALSE; }
            s.monitors.erase(s.monitors.begin() + (long)i);
            return TRUE;
        }
    }
    tt_set_last_error(ERR_UNKNOWN_MONITOR_);
    return FALSE;
}
static WINAPI BOOL tt_DeleteMonitorW(LPWSTR srv, LPWSTR env, LPWSTR name) { return delete_monitor_impl(srv, env, name); }
static WINAPI BOOL tt_DeleteMonitorA(LPSTR srv, LPSTR env, LPSTR name)
{
    tt_wstr ws = read_str_arg(srv, false), we = read_str_arg(env, false), wn = read_str_arg(name, false);
    return delete_monitor_impl(srv ? ws.c_str() : nullptr, env ? we.c_str() : nullptr, name ? wn.c_str() : nullptr);
}

/* ================================================================== Ports */

static BOOL enum_ports_impl(const WCHAR *server, DWORD level, void *buf, DWORD cb, DWORD *needed, DWORD *returned, bool wide)
{
    if (!needed || !returned) { tt_set_last_error(ERR_RPC_NULL_PTR_); return FALSE; }
    NTSTATUS st = 0;
    if (!tt_probe_write_range(needed, sizeof(DWORD), &st) || !tt_probe_write_range(returned, sizeof(DWORD), &st)) {
        tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE;
    }
    if (level != 1 && level != 2) { tt_set_last_error(ERR_INVALID_LEVEL_); return FALSE; }
    if ((!buf && cb) || (buf && cb && !tt_probe_write_range(buf, cb, &st))) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    if (!is_local_server(server)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    if (!tt_poke(returned, (DWORD)0)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    std::vector<port_entry> list;
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        s.init_defaults_locked();
        if (!try_copy_vec_locked(list, s.ports)) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE; }
    }
    /* Include any dynamic/CUPS printer ports not already in the list */
    for (const auto &p : tt_printers()) {
        if (p.port.empty()) continue;
        bool exists = false;
        for (const auto &pe : list) if (tt_ws_same_name(pe.name, p.port.c_str())) { exists = true; break; }
        if (!exists) list.push_back({ p.port, w_of(u"Local Port"), w_of(u"Local Port"), 1, true });
    }
    size_t sz = level == 1 ? sizeof(port_info_1_) : sizeof(port_info_2_);
    ext_packer pk(buf, cb, sz * list.size(), wide);
    for (size_t idx = 0; idx < list.size(); idx++) {
        bool w = pk.fits();
        if (level == 1) {
            port_info_1_ pi = {};
            pi.pName = pk.str(list[idx].name);
            if (w && pk.fits()) pk.write_at(pk.buf + idx * sz, &pi, sz);
        } else {
            port_info_2_ pi = {};
            pi.pPortName = pk.str(list[idx].name);
            pi.pMonitorName = pk.str(list[idx].monitor);
            pi.pDescription = pk.str(list[idx].desc);
            pi.fPortType = list[idx].type;
            if (w && pk.fits()) pk.write_at(pk.buf + idx * sz, &pi, sz);
        }
    }
    if (pk.fault || !tt_poke(needed, (DWORD)pk.need)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    if (!pk.fits() && pk.need) {
        if (buf && cb >= sz * list.size()) (void)tt_poke_zero(buf, sz * list.size());
        tt_set_last_error(ERR_INSUFF_BUF_);
        return FALSE;
    }
    if (!tt_poke(returned, (DWORD)list.size())) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_EnumPortsW(LPWSTR srv, DWORD lv, BYTE *buf, DWORD cb, DWORD *need, DWORD *ret)
{
    return enum_ports_impl(srv, lv, buf, cb, need, ret, true);
}
static WINAPI BOOL tt_EnumPortsA(LPSTR srv, DWORD lv, BYTE *buf, DWORD cb, DWORD *need, DWORD *ret)
{
    tt_wstr w = read_str_arg(srv, false);
    return enum_ports_impl(srv ? w.c_str() : nullptr, lv, buf, cb, need, ret, false);
}

static BOOL add_port_ex_impl(const WCHAR *server, DWORD level, const void *buf, const WCHAR *monitor, bool wide)
{
    if (!is_local_server(server)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    if (level != 1) { tt_set_last_error(ERR_INVALID_LEVEL_); return FALSE; }
    NTSTATUS st = 0;
    port_info_1_ pi = {};
    if (!buf || !tt_probe_read_range(buf, sizeof(port_info_1_), &st) || !tt_peek_copy(&pi, buf, sizeof pi)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    tt_wstr wmon;
    if (!read_wstr_nonempty(monitor, wmon)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    tt_wstr pname = read_str_arg(pi.pName, wide);
    if (pname.empty()) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    port_entry pe{ pname, wmon, wmon, 1, false };
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    s.init_defaults_locked();
    bool mon_ok = false;
    for (const auto &m : s.monitors) if (tt_ws_same_name(m.name, wmon.c_str())) { mon_ok = true; break; }
    if (!mon_ok) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    for (const auto &p : s.ports)
        if (tt_ws_same_name(p.name, pname.c_str())) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    if (!tt::try_vec_grow(s.ports, s.ports.size() + 1)) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE; }
    s.ports.push_back(std::move(pe));
    return TRUE;
}
static WINAPI BOOL tt_AddPortExW(LPWSTR srv, DWORD lv, BYTE *buf, LPWSTR mon) { return add_port_ex_impl(srv, lv, buf, mon, true); }
static WINAPI BOOL tt_AddPortExA(LPSTR srv, DWORD lv, BYTE *buf, LPSTR mon)
{
    tt_wstr ws = read_str_arg(srv, false), wm = read_str_arg(mon, false);
    return add_port_ex_impl(srv ? ws.c_str() : nullptr, lv, buf, mon ? wm.c_str() : nullptr, false);
}

static BOOL add_port_impl(const WCHAR *server, HWND hwnd, const WCHAR *monitor)
{
    (void)hwnd;
    if (!is_local_server(server)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    tt_wstr wmon;
    if (!read_wstr_nonempty(monitor, wmon)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    s.init_defaults_locked();
    for (const auto &m : s.monitors) if (tt_ws_same_name(m.name, wmon.c_str())) {
        tt_set_last_error(ERR_CANCELLED_); /* interactive port dialog has no user input in headless mode */
        return FALSE;
    }
    tt_set_last_error(ERR_NOT_SUPPORTED_);
    return FALSE;
}
static WINAPI BOOL tt_AddPortW(LPWSTR srv, HWND hwnd, LPWSTR mon) { return add_port_impl(srv, hwnd, mon); }
static WINAPI BOOL tt_AddPortA(LPSTR srv, HWND hwnd, LPSTR mon)
{
    tt_wstr ws = read_str_arg(srv, false), wm = read_str_arg(mon, false);
    return add_port_impl(srv ? ws.c_str() : nullptr, hwnd, mon ? wm.c_str() : nullptr);
}

static BOOL configure_port_impl(const WCHAR *server, HWND hwnd, const WCHAR *port)
{
    (void)hwnd;
    if (!is_local_server(server)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    tt_wstr wport;
    if (!read_wstr_nonempty(port, wport)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    s.init_defaults_locked();
    for (const auto &p : s.ports) if (tt_ws_same_name(p.name, wport.c_str())) return TRUE;
    tt_set_last_error(ERR_NOT_SUPPORTED_);
    return FALSE;
}
static WINAPI BOOL tt_ConfigurePortW(LPWSTR srv, HWND hwnd, LPWSTR port) { return configure_port_impl(srv, hwnd, port); }
static WINAPI BOOL tt_ConfigurePortA(LPSTR srv, HWND hwnd, LPSTR port)
{
    tt_wstr ws = read_str_arg(srv, false), wp = read_str_arg(port, false);
    return configure_port_impl(srv ? ws.c_str() : nullptr, hwnd, port ? wp.c_str() : nullptr);
}

static BOOL delete_port_impl(const WCHAR *server, HWND hwnd, const WCHAR *port)
{
    (void)hwnd;
    if (!is_local_server(server)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    tt_wstr wport;
    if (!read_wstr_nonempty(port, wport)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    s.init_defaults_locked();
    for (size_t i = 0; i < s.ports.size(); i++) {
        if (tt_ws_same_name(s.ports[i].name, wport.c_str())) {
            if (s.ports[i].builtin) { tt_set_last_error(ERR_ACCESS_DENIED_); return FALSE; }
            s.ports.erase(s.ports.begin() + (long)i);
            return TRUE;
        }
    }
    tt_set_last_error(ERR_NOT_SUPPORTED_);
    return FALSE;
}
static WINAPI BOOL tt_DeletePortW(LPWSTR srv, HWND hwnd, LPWSTR port) { return delete_port_impl(srv, hwnd, port); }
static WINAPI BOOL tt_DeletePortA(LPSTR srv, HWND hwnd, LPSTR port)
{
    tt_wstr ws = read_str_arg(srv, false), wp = read_str_arg(port, false);
    return delete_port_impl(srv ? ws.c_str() : nullptr, hwnd, port ? wp.c_str() : nullptr);
}

/* ================================================================== Print Processors & Datatypes */

static BOOL enum_print_processors_impl(const WCHAR *server, const WCHAR *env, DWORD level, void *buf, DWORD cb, DWORD *needed, DWORD *returned, bool wide)
{
    if (!needed || !returned) { tt_set_last_error(ERR_RPC_NULL_PTR_); return FALSE; }
    NTSTATUS st = 0;
    if (!tt_probe_write_range(needed, sizeof(DWORD), &st) || !tt_probe_write_range(returned, sizeof(DWORD), &st)) {
        tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE;
    }
    if (level != 1) { tt_set_last_error(ERR_INVALID_LEVEL_); return FALSE; }
    if ((!buf && cb) || (buf && cb && !tt_probe_write_range(buf, cb, &st))) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    if (!is_local_server(server)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    const char16_t *valid_env = tt_ws_validate_env(env, true);
    if (!valid_env) return FALSE;
    if (!tt_poke(returned, (DWORD)0)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    std::vector<proc_entry> list;
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        s.init_defaults_locked();
        if (!try_copy_vec_locked(list, s.procs)) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE; }
    }
    ext_packer pk(buf, cb, sizeof(proc_info_1_) * list.size(), wide);
    for (size_t i = 0; i < list.size(); i++) {
        bool w = pk.fits();
        proc_info_1_ pi = {};
        pi.pName = pk.str(list[i].name);
        if (w && pk.fits()) pk.write_at(pk.buf + i * sizeof(proc_info_1_), &pi, sizeof pi);
    }
    if (pk.fault || !tt_poke(needed, (DWORD)pk.need)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    if (!pk.fits() && pk.need) {
        if (buf && cb >= sizeof(proc_info_1_) * list.size()) (void)tt_poke_zero(buf, sizeof(proc_info_1_) * list.size());
        tt_set_last_error(ERR_INSUFF_BUF_);
        return FALSE;
    }
    if (!tt_poke(returned, (DWORD)list.size())) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_EnumPrintProcessorsW(LPWSTR srv, LPWSTR env, DWORD lv, BYTE *buf, DWORD cb, DWORD *need, DWORD *ret)
{
    return enum_print_processors_impl(srv, env, lv, buf, cb, need, ret, true);
}
static WINAPI BOOL tt_EnumPrintProcessorsA(LPSTR srv, LPSTR env, DWORD lv, BYTE *buf, DWORD cb, DWORD *need, DWORD *ret)
{
    tt_wstr ws = read_str_arg(srv, false), we = read_str_arg(env, false);
    return enum_print_processors_impl(srv ? ws.c_str() : nullptr, env ? we.c_str() : nullptr, lv, buf, cb, need, ret, false);
}

static BOOL add_print_processor_impl(const WCHAR *server, const WCHAR *env, const WCHAR *path, const WCHAR *name)
{
    if (!is_local_server(server)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    tt_wstr wpath, wname;
    if (!read_wstr_nonempty(path, wpath) || !read_wstr_nonempty(name, wname)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    const char16_t *valid_env = tt_ws_validate_env(env, false);
    if (!valid_env) return FALSE;
    proc_entry pe{ wname, w_of(valid_env), wpath, false };
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    s.init_defaults_locked();
    for (const auto &p : s.procs)
        if (tt_ws_same_name(p.name, wname.c_str())) { tt_set_last_error(ERR_PROC_EXISTS_); return FALSE; }
    if (!tt::try_vec_grow(s.procs, s.procs.size() + 1)) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE; }
    s.procs.push_back(std::move(pe));
    return TRUE;
}
static WINAPI BOOL tt_AddPrintProcessorW(LPWSTR srv, LPWSTR env, LPWSTR path, LPWSTR name) { return add_print_processor_impl(srv, env, path, name); }
static WINAPI BOOL tt_AddPrintProcessorA(LPSTR srv, LPSTR env, LPSTR path, LPSTR name)
{
    tt_wstr ws = read_str_arg(srv, false), we = read_str_arg(env, false), wp = read_str_arg(path, false), wn = read_str_arg(name, false);
    return add_print_processor_impl(srv ? ws.c_str() : nullptr, env ? we.c_str() : nullptr, path ? wp.c_str() : nullptr, name ? wn.c_str() : nullptr);
}

static BOOL delete_print_processor_impl(const WCHAR *server, const WCHAR *env, const WCHAR *name)
{
    if (!is_local_server(server)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    tt_wstr wname;
    if (!read_wstr_nonempty(name, wname)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    if (!tt_ws_validate_env(env, false)) return FALSE;
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    s.init_defaults_locked();
    for (size_t i = 0; i < s.procs.size(); i++) {
        if (tt_ws_same_name(s.procs[i].name, wname.c_str())) {
            if (s.procs[i].builtin) { tt_set_last_error(ERR_ACCESS_DENIED_); return FALSE; }
            s.procs.erase(s.procs.begin() + (long)i);
            return TRUE;
        }
    }
    tt_set_last_error(ERR_UNKNOWN_PROC_);
    return FALSE;
}
static WINAPI BOOL tt_DeletePrintProcessorW(LPWSTR srv, LPWSTR env, LPWSTR name) { return delete_print_processor_impl(srv, env, name); }
static WINAPI BOOL tt_DeletePrintProcessorA(LPSTR srv, LPSTR env, LPSTR name)
{
    tt_wstr ws = read_str_arg(srv, false), we = read_str_arg(env, false), wn = read_str_arg(name, false);
    return delete_print_processor_impl(srv ? ws.c_str() : nullptr, env ? we.c_str() : nullptr, name ? wn.c_str() : nullptr);
}

static BOOL enum_datatypes_impl(const WCHAR *server, const WCHAR *proc_name, DWORD level, void *buf, DWORD cb, DWORD *needed, DWORD *returned, bool wide)
{
    if (!needed || !returned) { tt_set_last_error(ERR_RPC_NULL_PTR_); return FALSE; }
    NTSTATUS st = 0;
    if (!tt_probe_write_range(needed, sizeof(DWORD), &st) || !tt_probe_write_range(returned, sizeof(DWORD), &st)) {
        tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE;
    }
    if (level != 1) { tt_set_last_error(ERR_INVALID_LEVEL_); return FALSE; }
    if ((!buf && cb) || (buf && cb && !tt_probe_write_range(buf, cb, &st))) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    if (!is_local_server(server)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    tt_wstr wproc;
    if (!read_wstr_nonempty(proc_name, wproc)) { tt_set_last_error(ERR_UNKNOWN_PROC_); return FALSE; }
    if (!tt_poke(returned, (DWORD)0)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        s.init_defaults_locked();
        bool found = false;
        for (const auto &p : s.procs) if (tt_ws_same_name(p.name, wproc.c_str())) { found = true; break; }
        if (!found) { tt_set_last_error(ERR_UNKNOWN_PROC_); return FALSE; }
    }
    static const char16_t *const types[] = { u"RAW", u"RAW [FF appended]", u"RAW [FF auto]", u"NT EMF 1.003", u"NT EMF 1.006", u"NT EMF 1.007", u"NT EMF 1.008", u"TEXT" };
    constexpr size_t N = sizeof(types) / sizeof(types[0]);
    ext_packer pk(buf, cb, sizeof(datatype_info_1_) * N, wide);
    for (size_t i = 0; i < N; i++) {
        bool w = pk.fits();
        datatype_info_1_ di = {};
        di.pName = pk.str(w_of(types[i]));
        if (w && pk.fits()) pk.write_at(pk.buf + i * sizeof(datatype_info_1_), &di, sizeof di);
    }
    if (pk.fault || !tt_poke(needed, (DWORD)pk.need)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    if (!pk.fits()) {
        if (buf && cb >= sizeof(datatype_info_1_) * N) (void)tt_poke_zero(buf, sizeof(datatype_info_1_) * N);
        tt_set_last_error(ERR_INSUFF_BUF_);
        return FALSE;
    }
    if (!tt_poke(returned, (DWORD)N)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_EnumPrintProcessorDatatypesW(LPWSTR srv, LPWSTR proc, DWORD lv, BYTE *buf, DWORD cb, DWORD *need, DWORD *ret)
{
    return enum_datatypes_impl(srv, proc, lv, buf, cb, need, ret, true);
}
static WINAPI BOOL tt_EnumPrintProcessorDatatypesA(LPSTR srv, LPSTR proc, DWORD lv, BYTE *buf, DWORD cb, DWORD *need, DWORD *ret)
{
    tt_wstr ws = read_str_arg(srv, false), wp = read_str_arg(proc, false);
    return enum_datatypes_impl(srv ? ws.c_str() : nullptr, proc ? wp.c_str() : nullptr, lv, buf, cb, need, ret, false);
}

static tt_wstr env_arch_subdir(const char16_t *env)
{
    if (tt_ws_same_name(w_of(env), (const WCHAR *)u"Windows NT x86")) return w_of(u"w32x86");
    if (tt_ws_same_name(w_of(env), (const WCHAR *)u"Windows ARM64")) return w_of(u"ARM64");
    if (tt_ws_same_name(w_of(env), (const WCHAR *)u"Windows ARM")) return w_of(u"ARM");
    if (tt_ws_same_name(w_of(env), (const WCHAR *)u"Windows 4.0")) return w_of(u"WIN40");
    return w_of(u"x64");
}

static BOOL get_spool_dir_impl(const WCHAR *server, const WCHAR *env, DWORD level, void *buf, DWORD cb, DWORD *needed, const char16_t *sub, bool wide, bool probe_needed = true)
{
    NTSTATUS st = 0;
    if (!needed) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    if (level != 1) { tt_set_last_error(ERR_INVALID_LEVEL_); return FALSE; }
    if (probe_needed && !tt_mem_writable(needed, sizeof(DWORD))) {
        tt_set_last_error(ERR_INVALID_USER_BUF_);
        return FALSE;
    }
    if (!buf && cb) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    if (!is_local_server(server)) {
        WCHAR pfx[2] = {};
        bool bad_name = server && tt_peek_copy(pfx, server, sizeof(pfx)) &&
                        pfx[0] && (pfx[0] != u'\\' || pfx[1] != u'\\');
        tt_set_last_error(bad_name ? 123u /* ERROR_INVALID_NAME */ : 1722u /* RPC_S_SERVER_UNAVAILABLE */);
        return FALSE;
    }
    /* NULL/"" names the spooler's own (native x64) environment, also for a WOW64 caller (Win11 26100) */
    tt_wstr wenv;
    if (!read_wstr_opt(env, wenv)) { tt_set_last_error(ERR_INVALID_ENV_); return FALSE; }
    const char16_t *valid_env = !wenv.empty() ? tt_ws_validate_env(wenv.c_str(), false) : u"Windows x64";
    if (!valid_env) return FALSE;
    tt_wstr dir = w_of(u"C:\\Windows\\system32\\spool\\") + w_of(sub) + w_of(u"\\") + env_arch_subdir(valid_env);
    if (wide) {
        DWORD need = (DWORD)((dir.size() + 1) * sizeof(WCHAR));
        if (probe_needed ? !tt_poke(needed, need) : ((*needed = need), false)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
        if (!buf || cb < need) { tt_set_last_error(ERR_INSUFF_BUF_); return FALSE; }
        if (!tt_probe_write_range(buf, need, &st) || !tt_poke_copy(buf, dir.c_str(), need)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    } else {
        std::string a = tt_ws_to_acp(dir);
        DWORD need = (DWORD)(a.size() + 1);
        if (probe_needed ? !tt_poke(needed, need) : ((*needed = need), false)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
        if (!buf || cb < need) { tt_set_last_error(ERR_INSUFF_BUF_); return FALSE; }
        if (!tt_probe_write_range(buf, need, &st) || !tt_poke_copy(buf, a.c_str(), need)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    }
    return TRUE;
}
static WINAPI BOOL tt_GetPrintProcessorDirectoryW(LPWSTR srv, LPWSTR env, DWORD lv, BYTE *buf, DWORD cb, DWORD *need)
{
    return get_spool_dir_impl(srv, env, lv, buf, cb, need, u"PRTPROCS", true);
}
static WINAPI BOOL tt_GetPrintProcessorDirectoryA(LPSTR srv, LPSTR env, DWORD lv, BYTE *buf, DWORD cb, DWORD *need)
{
    tt_wstr ws = read_str_arg(srv, false), we = read_str_arg(env, false);
    return get_spool_dir_impl(srv ? ws.c_str() : nullptr, env ? we.c_str() : nullptr, lv, buf, cb, need, u"PRTPROCS", false);
}
static WINAPI BOOL tt_GetPrinterDriverDirectoryW(LPWSTR srv, LPWSTR env, DWORD lv, BYTE *buf, DWORD cb, DWORD *need)
{
    return get_spool_dir_impl(srv, env, lv, buf, cb, need, u"drivers", true);
}
static WINAPI BOOL tt_GetPrinterDriverDirectoryA(LPSTR srv, LPSTR env, DWORD lv, BYTE *buf, DWORD cb, DWORD *need)
{
    tt_wstr ws = read_str_arg(srv, false), we = read_str_arg(env, false);
    return get_spool_dir_impl(srv ? ws.c_str() : nullptr, env ? we.c_str() : nullptr, lv, buf, cb, need, u"drivers", false);
}

/* ================================================================== Print Providors */

static BOOL add_print_providor_impl(const WCHAR *server, DWORD level, const void *info, bool wide)
{
    if (!is_local_server(server)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    if (level != 1 && level != 2) { tt_set_last_error(ERR_INVALID_LEVEL_); return FALSE; }
    NTSTATUS st = 0;
    if (!info || !tt_probe_read_range(info, level == 1 ? sizeof(prov_info_1_) : sizeof(prov_info_2_), &st)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    if (level == 2) return TRUE;
    prov_info_1_ pi = {};
    if (!tt_peek_copy(&pi, info, sizeof pi)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    tt_wstr name = read_str_arg(pi.pName, wide);
    tt_wstr env = read_str_arg(pi.pEnvironment, wide);
    tt_wstr dll = read_str_arg(pi.pDLLName, wide);
    if (name.empty() || dll.empty()) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    const char16_t *valid_env = tt_ws_validate_env(env.empty() ? nullptr : env.c_str(), false);
    if (!valid_env) return FALSE;
    prov_entry pe{ name, w_of(valid_env), dll, false };
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    s.init_defaults_locked();
    for (const auto &p : s.provs)
        if (tt_ws_same_name(p.name, name.c_str())) { tt_set_last_error(ERR_ALREADY_EXISTS_); return FALSE; }
    if (!tt::try_vec_grow(s.provs, s.provs.size() + 1)) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE; }
    s.provs.push_back(std::move(pe));
    return TRUE;
}
static WINAPI BOOL tt_AddPrintProvidorW(LPWSTR srv, DWORD lv, BYTE *p) { return add_print_providor_impl(srv, lv, p, true); }
static WINAPI BOOL tt_AddPrintProvidorA(LPSTR srv, DWORD lv, BYTE *p)
{
    tt_wstr ws = read_str_arg(srv, false);
    return add_print_providor_impl(srv ? ws.c_str() : nullptr, lv, p, false);
}

static BOOL delete_print_providor_impl(const WCHAR *server, const WCHAR *env, const WCHAR *name)
{
    if (!is_local_server(server)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    tt_wstr wname;
    if (!read_wstr_nonempty(name, wname)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    if (!tt_ws_validate_env(env, false)) return FALSE;
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    s.init_defaults_locked();
    for (size_t i = 0; i < s.provs.size(); i++) {
        if (tt_ws_same_name(s.provs[i].name, wname.c_str())) {
            if (s.provs[i].builtin) { tt_set_last_error(ERR_ACCESS_DENIED_); return FALSE; }
            s.provs.erase(s.provs.begin() + (long)i);
            return TRUE;
        }
    }
    tt_set_last_error(ERR_FILE_NOT_FOUND_);
    return FALSE;
}
static WINAPI BOOL tt_DeletePrintProvidorW(LPWSTR srv, LPWSTR env, LPWSTR name) { return delete_print_providor_impl(srv, env, name); }
static WINAPI BOOL tt_DeletePrintProvidorA(LPSTR srv, LPSTR env, LPSTR name)
{
    tt_wstr ws = read_str_arg(srv, false), we = read_str_arg(env, false), wn = read_str_arg(name, false);
    return delete_print_providor_impl(srv ? ws.c_str() : nullptr, env ? we.c_str() : nullptr, name ? wn.c_str() : nullptr);
}

/* ================================================================== Printer Drivers */

static BOOL enum_printer_drivers_impl(const WCHAR *server, const WCHAR *env, DWORD level, void *buf, DWORD cb, DWORD *needed, DWORD *returned, bool wide)
{
    if (!needed || !returned) { tt_set_last_error(ERR_RPC_NULL_PTR_); return FALSE; }
    NTSTATUS st = 0;
    if (!tt_probe_write_range(needed, sizeof(DWORD), &st) || !tt_probe_write_range(returned, sizeof(DWORD), &st)) {
        tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE;
    }
    size_t sz = tt_driver_info_size(level);
    if (!sz) { tt_set_last_error(ERR_INVALID_LEVEL_); return FALSE; }
    if ((!buf && cb) || (buf && cb && !tt_probe_write_range(buf, cb, &st))) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    if (!is_local_server(server)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    const char16_t *valid_env = tt_ws_validate_env(env, true);
    if (!valid_env) return FALSE;
    bool all_envs = tt_ws_same_name(w_of(valid_env), (const WCHAR *)u"all");
    if (!tt_poke(returned, (DWORD)0)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    std::vector<driver_entry> list;
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        s.init_defaults_locked();
        for (const auto &d : s.drivers) {
            if (all_envs || tt_ws_same_name(d.env, (const WCHAR *)valid_env)) {
                size_t sb = 0;
                if (!add_elem_str_bytes(sb, d) || !tt::try_vec_grow(list, list.size() + 1) ||
                    (sb && !tt::try_alloc_probe(sb))) {
                    tt_set_last_error(ERR_NOT_ENOUGH_MEM_);
                    return FALSE;
                }
                list.push_back(d);
            }
        }
    }
    size_t hdr_bytes = sz * list.size();
    tt::TryBuf hdrs;
    bool have_hdrs = buf && cb >= hdr_bytes && hdr_bytes > 0;
    if (have_hdrs && !hdrs.resize(hdr_bytes)) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE; }
    ext_packer pk(buf, cb, hdr_bytes, wide);
    for (size_t i = 0; i < list.size(); i++) {
        tt_pack_driver_info(pk, have_hdrs ? hdrs.bytes() + i * sz : nullptr, level, list[i], list[i].env);
    }
    if (have_hdrs && pk.fits() && !tt_poke_copy(buf, hdrs.bytes(), hdr_bytes)) pk.fault = true;
    if (pk.fault || !tt_poke(needed, (DWORD)pk.need)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    if (!pk.fits() && pk.need) {
        if (buf && cb >= hdr_bytes) (void)tt_poke_zero(buf, hdr_bytes);
        tt_set_last_error(ERR_INSUFF_BUF_);
        return FALSE;
    }
    if (!tt_poke(returned, (DWORD)list.size())) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_EnumPrinterDriversW(LPWSTR srv, LPWSTR env, DWORD lv, BYTE *buf, DWORD cb, DWORD *need, DWORD *ret)
{
    return enum_printer_drivers_impl(srv, env, lv, buf, cb, need, ret, true);
}
static WINAPI BOOL tt_EnumPrinterDriversA(LPSTR srv, LPSTR env, DWORD lv, BYTE *buf, DWORD cb, DWORD *need, DWORD *ret)
{
    tt_wstr ws = read_str_arg(srv, false), we = read_str_arg(env, false);
    return enum_printer_drivers_impl(srv ? ws.c_str() : nullptr, env ? we.c_str() : nullptr, lv, buf, cb, need, ret, false);
}

static BOOL add_printer_driver_ex_impl(const WCHAR *server, DWORD level, const void *info, DWORD flags, bool wide)
{
    (void)flags;
    if (!is_local_server(server)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    if (level != 2 && level != 3 && level != 4 && level != 6 && level != 8) { tt_set_last_error(ERR_INVALID_LEVEL_); return FALSE; }
    NTSTATUS st = 0;
    size_t sz = tt_driver_info_size(level);
    union {
        driver_info_2_ d2;
        driver_info_3_ d3;
        driver_info_6_ d6;
        driver_info_8_ d8;
    } snap = {};
    if (!info || !tt_probe_read_range(info, sz, &st) || !tt_peek_copy(&snap, info, sz)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    const driver_info_2_ &d2 = snap.d2;
    tt_wstr name = read_str_arg(d2.pName, wide);
    tt_wstr env = read_str_arg(d2.pEnvironment, wide);
    tt_wstr drv_path = read_str_arg(d2.pDriverPath, wide);
    tt_wstr data_file = read_str_arg(d2.pDataFile, wide);
    tt_wstr cfg_file = read_str_arg(d2.pConfigFile, wide);
    if (name.empty() || drv_path.empty() || data_file.empty() || cfg_file.empty()) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    const char16_t *valid_env = tt_ws_validate_env(env.empty() ? nullptr : env.c_str(), false);
    if (!valid_env) return FALSE;
    driver_entry de;
    de.version = d2.cVersion ? d2.cVersion : 3;
    de.name = name; de.env = w_of(valid_env);
    de.driver_path = drv_path; de.data_file = data_file; de.config_file = cfg_file;
    de.default_datatype = w_of(u"RAW");
    de.print_processor = w_of(u"winprint");
    if (level >= 3) {
        de.help_file = read_str_arg(snap.d3.pHelpFile, wide);
        de.monitor_name = read_str_arg(snap.d3.pMonitorName, wide);
        tt_wstr dt = read_str_arg(snap.d3.pDefaultDataType, wide);
        if (!dt.empty()) de.default_datatype = dt;
    }
    if (level >= 6) {
        de.mfg = read_str_arg(snap.d6.pszMfgName, wide);
        de.provider = read_str_arg(snap.d6.pszProvider, wide);
    }
    if (level == 8) {
        tt_wstr pp = read_str_arg(snap.d8.pszPrintProcessor, wide);
        if (!pp.empty()) de.print_processor = pp;
    }
    spooler_state &s = S();
    {
        tt::SysvScopedLock g(s.mu);
        s.init_defaults_locked();
        bool updated = false;
        for (auto &d : s.drivers) {
            if (tt_ws_same_name(d.name, name.c_str()) && tt_ws_same_name(d.env, (const WCHAR *)valid_env)) {
                d = std::move(de); updated = true; break;
            }
        }
        if (!updated) {
            if (!tt::try_vec_grow(s.drivers, s.drivers.size() + 1)) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE; }
            s.drivers.push_back(std::move(de));
        }
    }
    tt_ext_notify_printer_change(nullptr, 0x10000000 /* PRINTER_CHANGE_ADD_PRINTER_DRIVER */);
    return TRUE;
}
static WINAPI BOOL tt_AddPrinterDriverExW(LPWSTR srv, DWORD lv, BYTE *info, DWORD flags) { return add_printer_driver_ex_impl(srv, lv, info, flags, true); }
static WINAPI BOOL tt_AddPrinterDriverExA(LPSTR srv, DWORD lv, BYTE *info, DWORD flags)
{
    tt_wstr ws = read_str_arg(srv, false);
    return add_printer_driver_ex_impl(srv ? ws.c_str() : nullptr, lv, info, flags, false);
}
static WINAPI BOOL tt_AddPrinterDriverW(LPWSTR srv, DWORD lv, BYTE *info) { return add_printer_driver_ex_impl(srv, lv, info, 0x4 /* APD_COPY_NEW_FILES */, true); }
static WINAPI BOOL tt_AddPrinterDriverA(LPSTR srv, DWORD lv, BYTE *info)
{
    tt_wstr ws = read_str_arg(srv, false);
    return add_printer_driver_ex_impl(srv ? ws.c_str() : nullptr, lv, info, 0x4, false);
}

static BOOL delete_printer_driver_ex_impl(const WCHAR *server, const WCHAR *env, const WCHAR *name, DWORD del_flag, DWORD ver_flag)
{
    (void)del_flag; (void)ver_flag;
    if (!is_local_server(server)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    tt_wstr wname;
    if (!read_wstr_nonempty(name, wname)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    const char16_t *valid_env = tt_ws_validate_env(env, false);
    if (!valid_env) return FALSE;
    spooler_state &s = S();
    bool removed = false;
    {
        tt::SysvScopedLock g(s.mu);
        s.init_defaults_locked();
        for (size_t i = 0; i < s.drivers.size(); i++) {
            if (tt_ws_same_name(s.drivers[i].name, wname.c_str()) && tt_ws_same_name(s.drivers[i].env, (const WCHAR *)valid_env)) {
                if (s.drivers[i].builtin) { tt_set_last_error(ERR_DRIVER_IN_USE_); return FALSE; }
                s.drivers.erase(s.drivers.begin() + (long)i);
                removed = true;
                break;
            }
        }
    }
    if (!removed) { tt_set_last_error(ERR_UNKNOWN_DRIVER_); return FALSE; }
    tt_ext_notify_printer_change(nullptr, 0x40000000 /* PRINTER_CHANGE_DELETE_PRINTER_DRIVER */);
    return TRUE;
}
static WINAPI BOOL tt_DeletePrinterDriverExW(LPWSTR srv, LPWSTR env, LPWSTR name, DWORD df, DWORD vf) { return delete_printer_driver_ex_impl(srv, env, name, df, vf); }
static WINAPI BOOL tt_DeletePrinterDriverExA(LPSTR srv, LPSTR env, LPSTR name, DWORD df, DWORD vf)
{
    tt_wstr ws = read_str_arg(srv, false), we = read_str_arg(env, false), wn = read_str_arg(name, false);
    return delete_printer_driver_ex_impl(srv ? ws.c_str() : nullptr, env ? we.c_str() : nullptr, name ? wn.c_str() : nullptr, df, vf);
}
static WINAPI BOOL tt_DeletePrinterDriverW(LPWSTR srv, LPWSTR env, LPWSTR name) { return delete_printer_driver_ex_impl(srv, env, name, 0, 0); }
static WINAPI BOOL tt_DeletePrinterDriverA(LPSTR srv, LPSTR env, LPSTR name) { return tt_DeletePrinterDriverExA(srv, env, name, 0, 0); }

static LONG upload_driver_pkg_impl(const WCHAR *server, const WCHAR *inf, const WCHAR *env, DWORD flags, HWND hwnd, void *dest, ULONG *cch, bool wide, bool probe_inf = true)
{
    (void)flags; (void)hwnd;
    NTSTATUS st = 0;
    uint32_t cap = 0;
    tt_wstr out_w;
    if (!inf || !cch || !tt_probe_write_range(cch, sizeof(ULONG), &st) || !tt_peek_u32(cch, &cap))
        return (LONG)0x80070057; /* E_INVALIDARG */
    if (probe_inf) {
        if (!tt_probe_read_range(inf, 2, &st) || !read_wstr_nonempty(inf, out_w))
            return (LONG)0x80070057;
    } else {
        if (!*inf) return (LONG)0x80070057;
        out_w = inf;
    }
    if (!is_local_server(server)) return (LONG)(0x80070000u | ERR_INVALID_PRN_NAME_);
    if (!tt_ws_validate_env(env, false)) return (LONG)(0x80070000u | ERR_INVALID_ENV_);
    UI("kernel32", GetFileAttributesW, DWORD (WINAPI *)(const WCHAR *));
    if (!GetFileAttributesW_ || GetFileAttributesW_(out_w.c_str()) == 0xFFFFFFFFu)
        return (LONG)(0x80070000u | ERR_FILE_NOT_FOUND_);
    if (wide) {
        ULONG need = (ULONG)out_w.size() + 1;
        if (!dest || cap < need) {
            if (!tt_poke(cch, need)) return (LONG)0x80070057;
            return (LONG)(0x80070000u | ERR_INSUFF_BUF_);
        }
        if (!tt_probe_write_range(dest, (size_t)need * sizeof(WCHAR), &st) ||
            !tt_poke_copy(dest, out_w.c_str(), (size_t)need * sizeof(WCHAR)) ||
            !tt_poke(cch, need))
            return (LONG)0x80070057;
    } else {
        std::string a = tt_ws_to_acp(out_w);
        ULONG need = (ULONG)a.size() + 1;
        if (!dest || cap < need) {
            if (!tt_poke(cch, need)) return (LONG)0x80070057;
            return (LONG)(0x80070000u | ERR_INSUFF_BUF_);
        }
        if (!tt_probe_write_range(dest, need, &st) ||
            !tt_poke_copy(dest, a.c_str(), need) ||
            !tt_poke(cch, need))
            return (LONG)0x80070057;
    }
    return 0; /* S_OK */
}
static WINAPI LONG tt_UploadPrinterDriverPackageW(LPCWSTR srv, LPCWSTR inf, LPCWSTR env, DWORD flags, HWND hwnd, LPWSTR dest, ULONG *cch)
{
    return upload_driver_pkg_impl(srv, inf, env, flags, hwnd, dest, cch, true, true);
}
static WINAPI LONG tt_UploadPrinterDriverPackageA(LPCSTR srv, LPCSTR inf, LPCSTR env, DWORD flags, HWND hwnd, LPSTR dest, ULONG *cch)
{
    NTSTATUS st = 0;
    uint8_t ch = 0;
    if (!inf || !tt_probe_read_range(inf, 1, &st) || !tt_peek_u8(inf, &ch) || !ch) return (LONG)0x80070057;
    tt_wstr ws = read_str_arg(srv, false), wi = read_str_arg(inf, false), we = read_str_arg(env, false);
    if (wi.empty()) return (LONG)0x80070057;
    return upload_driver_pkg_impl(srv ? ws.c_str() : nullptr, wi.c_str(), env ? we.c_str() : nullptr, flags, hwnd, dest, cch, false, false);
}

/* ================================================================== Printers (Add / Delete / Set / Reset / Connections) */

static bool read_devmode_safe(const void *p, bool wide, tt_devmodew *out)
{
    if (!p || !out) return false;
    NTSTATUS st = 0;
    if (wide) {
        constexpr size_t min_sz = offsetof(tt_devmodew, dmFields) + 4;
        tt_devmodew tmp = {};
        if (!tt_probe_read_range(p, min_sz, &st) || !tt_peek_copy(&tmp, p, min_sz)) return false;
        WORD dmsz = tmp.dmSize;
        if (dmsz < min_sz) return false;
        size_t copy_sz = dmsz < sizeof(tt_devmodew) ? dmsz : sizeof(tt_devmodew);
        if (copy_sz > min_sz) {
            const uint8_t *tail = (const uint8_t *)p + min_sz;
            size_t tail_sz = copy_sz - min_sz;
            if (!tt_probe_read_range(tail, tail_sz, &st) || !tt_peek_copy((uint8_t *)&tmp + min_sz, tail, tail_sz))
                return false;
        }
        tmp.dmSize = (WORD)copy_sz;
        *out = tmp;
        return true;
    } else {
        constexpr size_t min_sz = offsetof(tt_devmodea, dmFields) + 4;
        tt_devmodea tmp = {};
        if (!tt_probe_read_range(p, min_sz, &st) || !tt_peek_copy(&tmp, p, min_sz)) return false;
        WORD dmsz = tmp.dmSize;
        if (dmsz < min_sz) return false;
        size_t copy_sz = dmsz < sizeof(tt_devmodea) ? dmsz : sizeof(tt_devmodea);
        if (copy_sz > min_sz) {
            const uint8_t *tail = (const uint8_t *)p + min_sz;
            size_t tail_sz = copy_sz - min_sz;
            if (!tt_probe_read_range(tail, tail_sz, &st) || !tt_peek_copy((uint8_t *)&tmp + min_sz, tail, tail_sz))
                return false;
        }
        tmp.dmSize = (WORD)copy_sz;
        tt_devmode_a_to_w(&tmp, out);
        return true;
    }
}

static HANDLE add_printer_impl(const WCHAR *server, DWORD level, const void *info, bool wide)
{
    if (!is_local_server(server)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return nullptr; }
    if (level != 2) { tt_set_last_error(ERR_INVALID_LEVEL_); return nullptr; }
    NTSTATUS st = 0;
    printer_info_2_ p2 = {};
    if (!info || !tt_probe_read_range(info, sizeof(printer_info_2_), &st) || !tt_peek_copy(&p2, info, sizeof p2)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return nullptr;
    }
    tt_wstr pname = read_str_arg(p2.pPrinterName, wide);
    tt_wstr port = read_str_arg(p2.pPortName, wide);
    tt_wstr driver = read_str_arg(p2.pDriverName, wide);
    tt_wstr proc = read_str_arg(p2.pPrintProcessor, wide);
    if (pname.empty() || port.empty() || driver.empty() || proc.empty()) {
        tt_set_last_error(ERR_INVALID_PARAM_); return nullptr;
    }
    tt_printer_desc existing;
    if (tt_printer_find(pname.c_str(), &existing)) {
        tt_set_last_error(ERR_PRN_ALREADY_EXISTS_); return nullptr;
    }
    tt_printer_desc d;
    d.name = pname;
    d.port = port;
    d.driver = driver;
    d.comment = read_str_arg(p2.pComment, wide);
    d.location = read_str_arg(p2.pLocation, wide);
    d.attributes = p2.Attributes ? p2.Attributes : (0x40 /* LOCAL */ | 0x200);
    d.status = p2.Status;
    d.pdf = tt_ws_same_name(port, (const WCHAR *)u"PORTPROMPT:");

    tt_devmodew dm = {}, parsed = {};
    tt_ws_default_devmode(d, &dm);
    bool have_dm = p2.pDevMode && read_devmode_safe(p2.pDevMode, wide, &parsed);
    tt_wstr lpn = lower_w(pname);
    tt_printer_desc d_copy = d;
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        s.init_defaults_locked();
        for (const auto &dp : s.dynamic_printers) {
            if (tt_ws_same_name(dp.name, pname.c_str())) {
                tt_set_last_error(ERR_PRN_ALREADY_EXISTS_);
                return nullptr;
            }
        }
        if (!tt::try_vec_grow(s.dynamic_printers, s.dynamic_printers.size() + 1)) {
            tt_set_last_error(ERR_NOT_ENOUGH_MEM_);
            return nullptr;
        }
        s.deleted_printers.erase(lpn);
        s.dynamic_printers.push_back(std::move(d_copy));
        s.default_devmodes.erase(lpn);   /* a re-added name starts from the driver's default */
    }
    if (have_dm && tt_printer_merge_devmode(pname.c_str(), &parsed, &dm)) set_default_devmode(pname, dm);
    HANDLE h = nullptr;
    if (!tt_ws_open_printer_handle(d, &dm, &h)) return nullptr;
    tt_ext_notify_printer_change(pname.c_str(), 0x1 /* PRINTER_CHANGE_ADD_PRINTER */);
    return h;
}
static WINAPI HANDLE tt_AddPrinterW(LPWSTR srv, DWORD lv, BYTE *p) { return add_printer_impl(srv, lv, p, true); }
static WINAPI HANDLE tt_AddPrinterA(LPSTR srv, DWORD lv, BYTE *p)
{
    tt_wstr ws = read_str_arg(srv, false);
    return add_printer_impl(srv ? ws.c_str() : nullptr, lv, p, false);
}

static WINAPI BOOL tt_DeletePrinter(HANDLE hp)
{
    bool is_srv = false;
    tt_printer_desc d;
    if (!tt_ws_is_valid_handle(hp, &is_srv, &d, nullptr)) return FALSE;
    if (is_srv) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    tt_wstr ldn = lower_w(d.name);
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        bool was_dyn = false;
        for (size_t i = 0; i < s.dynamic_printers.size(); i++) {
            if (tt_ws_same_name(s.dynamic_printers[i].name, d.name.c_str())) {
                s.dynamic_printers.erase(s.dynamic_printers.begin() + (long)i);
                was_dyn = true;
                break;
            }
        }
        if (!was_dyn && !s.deleted_printers.count(ldn) &&
            !try_tree_insert_probe(s.deleted_printers, wstr_alloc_bytes(ldn))) {
            tt_set_last_error(ERR_NOT_ENOUGH_MEM_);
            return FALSE;
        }
        s.printer_overrides.erase(ldn);
        s.default_devmodes.erase(ldn);
        if (!was_dyn) s.deleted_printers.insert(std::move(ldn));
    }
    tt_ext_notify_printer_change(d.name.c_str(), 0x4 /* PRINTER_CHANGE_DELETE_PRINTER */);
    return TRUE;
}

static BOOL set_printer_impl(HANDLE hp, DWORD level, const void *info, DWORD cmd, bool wide)
{
    bool is_srv = false;
    tt_printer_desc d;
    tt_devmodew dm;
    bool new_dm = false;   /* a pDevMode came along: merged (checked) onto the default, the printer's new default */
    if (!tt_ws_is_valid_handle(hp, &is_srv, &d, &dm)) return FALSE;
    if (is_srv) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    if (level != 0 && level != 2 && level != 3 && level != 4 && level != 5 && level != 7 && level != 8 && level != 9) {
        tt_set_last_error(ERR_INVALID_LEVEL_); return FALSE;
    }
    if (level != 0 && !info) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    NTSTATUS st = 0;
    if (level == 2) {
        printer_info_2_ p2 = {};
        if (!tt_probe_read_range(info, sizeof(printer_info_2_), &st) || !tt_peek_copy(&p2, info, sizeof p2)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
        tt_wstr port = read_str_arg(p2.pPortName, wide);
        tt_wstr drv = read_str_arg(p2.pDriverName, wide);
        if (!port.empty()) d.port = port;
        if (!drv.empty()) d.driver = drv;
        d.comment = read_str_arg(p2.pComment, wide);
        d.location = read_str_arg(p2.pLocation, wide);
        if (p2.Attributes) d.attributes = p2.Attributes;
        if (p2.pDevMode) {
            tt_devmodew parsed = {};
            if (read_devmode_safe(p2.pDevMode, wide, &parsed) && tt_printer_merge_devmode(d.name.c_str(), &parsed, &dm)) new_dm = true;
        }
    } else if (level == 3) {
        if (!tt_probe_read_range(info, sizeof(void *), &st)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    } else if (level == 4) {
        printer_info_4_ p4 = {};
        if (!tt_probe_read_range(info, sizeof(printer_info_4_), &st) || !tt_peek_copy(&p4, info, sizeof p4)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
        d.attributes = p4.Attributes;
    } else if (level == 5) {
        printer_info_5_ p5 = {};
        if (!tt_probe_read_range(info, sizeof(printer_info_5_), &st) || !tt_peek_copy(&p5, info, sizeof p5)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
        tt_wstr port = read_str_arg(p5.pPortName, wide);
        if (!port.empty()) d.port = port;
        d.attributes = p5.Attributes;
    } else if (level == 7) {
        if (!tt_probe_read_range(info, sizeof(void *) + sizeof(DWORD), &st)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    } else if (level == 8 || level == 9) {
        printer_info_8_ p8 = {};
        if (!tt_probe_read_range(info, sizeof(printer_info_8_), &st) || !tt_peek_copy(&p8, info, sizeof p8)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
        if (p8.pDevMode) {
            tt_devmodew parsed = {};
            if (read_devmode_safe(p8.pDevMode, wide, &parsed) && tt_printer_merge_devmode(d.name.c_str(), &parsed, &dm)) new_dm = true;
        }
    }
    /* Apply printer control command */
    switch (cmd) {
    case 0: break;
    case 1: /* PRINTER_CONTROL_PAUSE */ d.status |= 0x1 /* PRINTER_STATUS_PAUSED */; break;
    case 2: /* PRINTER_CONTROL_RESUME */ d.status &= ~(DWORD)0x1; break;
    case 3: /* PRINTER_CONTROL_PURGE */ {
        tt_ws_abort_handle_job(hp);
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        s.jobs.erase(std::remove_if(s.jobs.begin(), s.jobs.end(),
            [&](const tt_job_record &j) { return tt_ws_same_name(j.printer, d.name.c_str()); }), s.jobs.end());
        break;
    }
    case 4: /* PRINTER_CONTROL_SET_STATUS */
        if (level == 0) d.status = (DWORD)((ULONG_PTR)info & 0xFFFFFFFFu);
        break;
    default: tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    tt_wstr ldn = lower_w(d.name);
    tt_printer_desc d_ovr = d, d_dyn = d;
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        size_t need = 0;
        auto add_need = [&](size_t x) noexcept -> bool { return tt::checked_add(need, x, &need); };
        auto oit = s.printer_overrides.find(ldn);
        if (oit == s.printer_overrides.end() &&
            (!add_need(sizeof(decltype(s.printer_overrides)::value_type) + 64u) || !add_need(wstr_alloc_bytes(ldn)))) {
            tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE;
        }
        auto dit = new_dm ? s.default_devmodes.find(ldn) : s.default_devmodes.end();
        if (new_dm && dit == s.default_devmodes.end() &&
            (!add_need(sizeof(decltype(s.default_devmodes)::value_type) + 64u) || !add_need(wstr_alloc_bytes(ldn)))) {
            tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE;
        }
        if (need && !tt::try_alloc_probe(need)) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE; }
        if (oit != s.printer_overrides.end()) oit->second = std::move(d_ovr);
        else s.printer_overrides.emplace(ldn, std::move(d_ovr));
        if (new_dm) {
            if (dit != s.default_devmodes.end()) dit->second = dm;
            else s.default_devmodes.emplace(std::move(ldn), dm);
        }
        for (auto &dp : s.dynamic_printers) {
            if (tt_ws_same_name(dp.name, d.name.c_str())) {
                dp = std::move(d_dyn);
                break;
            }
        }
    }
    tt_ws_update_handle_desc(hp, d, &dm);
    tt_ext_notify_printer_change(d.name.c_str(), 0x2 /* PRINTER_CHANGE_SET_PRINTER */);
    return TRUE;
}
static WINAPI BOOL tt_SetPrinterW(HANDLE h, DWORD lv, BYTE *p, DWORD cmd) { return set_printer_impl(h, lv, p, cmd, true); }
static WINAPI BOOL tt_SetPrinterA(HANDLE h, DWORD lv, BYTE *p, DWORD cmd) { return set_printer_impl(h, lv, p, cmd, false); }

static BOOL reset_printer_impl(HANDLE hp, const void *def, bool wide)
{
    const void *dm = nullptr;
    if (def) {
        NTSTATUS st = 0;
        printer_defaults_ext_ d = {};
        if (!tt_probe_read_range(def, sizeof(printer_defaults_ext_), &st) || !tt_peek_copy(&d, def, sizeof d)) {
            tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
        }
        if (d.pDatatype && d.pDatatype != (void *)(LONG_PTR)-1) {
            tt_wstr dt = read_str_arg(d.pDatatype, wide);
            if (!dt.empty() && !tt_ws_same_name(w_of(u"RAW"), dt.c_str())) {
                tt_set_last_error(ERR_INVALID_DATATYPE_); return FALSE;
            }
        }
        if (d.pDevMode && d.pDevMode != (void *)(LONG_PTR)-1) dm = d.pDevMode;
    }
    return tt_ws_reset_handle(hp, dm, wide) ? TRUE : FALSE;
}
static WINAPI BOOL tt_ResetPrinterW(HANDLE h, void *def) { return reset_printer_impl(h, def, true); }
static WINAPI BOOL tt_ResetPrinterA(HANDLE h, void *def) { return reset_printer_impl(h, def, false); }

static WINAPI BOOL tt_AddPrinterConnectionW(LPWSTR name)
{
    tt_wstr wname;
    if (!read_wstr_nonempty(name, wname)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    tt_printer_desc d;
    if (!tt_printer_find(wname.c_str(), &d)) {
        /* If UNC path \\server\printer and matches a local printer name after last backslash */
        const WCHAR *slash = nullptr;
        for (const WCHAR *p = wname.c_str(); *p; p++) if (*p == '\\') slash = p;
        if (!slash || !tt_printer_find(slash + 1, &d)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    }
    tt_wstr key = lower_w(wname);
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    if (!s.connected_printers.count(key)) {
        if (!try_tree_insert_probe(s.connected_printers, wstr_alloc_bytes(key))) {
            tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE;
        }
        s.connected_printers.insert(std::move(key));
    }
    return TRUE;
}
static WINAPI BOOL tt_AddPrinterConnectionA(LPSTR name)
{
    tt_wstr w = read_str_arg(name, false);
    return tt_AddPrinterConnectionW(name ? &w[0] : nullptr);
}
static WINAPI BOOL tt_DeletePrinterConnectionW(LPWSTR name)
{
    tt_wstr wname;
    if (!read_wstr_nonempty(name, wname)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    tt_wstr key = lower_w(wname);
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    if (!s.connected_printers.erase(key)) {
        tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_DeletePrinterConnectionA(LPSTR name)
{
    tt_wstr w = read_str_arg(name, false);
    return tt_DeletePrinterConnectionW(name ? &w[0] : nullptr);
}

/* ================================================================== Jobs (EnumJobs / GetJob / SetJob / ReadPrinter / SeekPrinter / GetSpoolFileHandle) */

static BOOL enum_jobs_impl(HANDLE hp, DWORD first, DWORD count, DWORD level, void *buf, DWORD cb, DWORD *needed, DWORD *returned, bool wide)
{
    bool is_srv = false;
    tt_printer_desc d;
    if (!tt_ws_is_valid_handle(hp, &is_srv, &d, nullptr)) return FALSE;
    if (is_srv) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    if (!needed || !returned) { tt_set_last_error(ERR_RPC_NULL_PTR_); return FALSE; }
    NTSTATUS st = 0;
    if (!tt_probe_write_range(needed, sizeof(DWORD), &st) || !tt_probe_write_range(returned, sizeof(DWORD), &st)) {
        tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE;
    }
    size_t sz = job_info_sz(level);
    if (!sz) { tt_set_last_error(ERR_INVALID_LEVEL_); return FALSE; }
    if ((!buf && cb) || (buf && cb && !tt_probe_write_range(buf, cb, &st))) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    if (!tt_poke(returned, (DWORD)0)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    std::vector<tt_job_record> list;
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        DWORD seen = 0;
        for (const auto &j : s.jobs) {
            if (!tt_ws_same_name(j.printer, d.name.c_str())) continue;
            if (seen >= first && list.size() < count) {
                size_t sb = 0;
                if (!add_elem_str_bytes(sb, j) || !tt::try_vec_grow(list, list.size() + 1) ||
                    (sb && !tt::try_alloc_probe(sb))) {
                    tt_set_last_error(ERR_NOT_ENOUGH_MEM_);
                    return FALSE;
                }
                list.push_back(j);
            }
            seen++;
        }
    }
    ext_packer pk(buf, cb, sz * list.size(), wide);
    for (size_t i = 0; i < list.size(); i++) pack_job(pk, pk.buf ? pk.buf + i * sz : nullptr, level, list[i]);
    if (pk.fault || !tt_poke(needed, (DWORD)pk.need)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    if (!pk.fits() && pk.need) {
        if (buf && cb >= sz * list.size()) (void)tt_poke_zero(buf, sz * list.size());
        tt_set_last_error(ERR_INSUFF_BUF_);
        return FALSE;
    }
    if (!tt_poke(returned, (DWORD)list.size())) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_EnumJobsW(HANDLE h, DWORD first, DWORD cnt, DWORD lv, BYTE *buf, DWORD cb, DWORD *need, DWORD *ret)
{
    return enum_jobs_impl(h, first, cnt, lv, buf, cb, need, ret, true);
}
static WINAPI BOOL tt_EnumJobsA(HANDLE h, DWORD first, DWORD cnt, DWORD lv, BYTE *buf, DWORD cb, DWORD *need, DWORD *ret)
{
    return enum_jobs_impl(h, first, cnt, lv, buf, cb, need, ret, false);
}

static BOOL get_job_impl(HANDLE hp, DWORD job_id, DWORD level, void *buf, DWORD cb, DWORD *needed, bool wide)
{
    bool is_srv = false;
    tt_printer_desc d;
    if (!tt_ws_is_valid_handle(hp, &is_srv, &d, nullptr)) return FALSE;
    if (is_srv) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    if (!needed) { tt_set_last_error(ERR_RPC_NULL_PTR_); return FALSE; }
    NTSTATUS st = 0;
    if (!tt_probe_write_range(needed, sizeof(DWORD), &st)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    size_t sz = job_info_sz(level);
    if (!sz) { tt_set_last_error(ERR_INVALID_LEVEL_); return FALSE; }
    if ((!buf && cb) || (buf && cb && !tt_probe_write_range(buf, cb, &st))) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    tt_job_record rec;
    bool found = false;
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        for (const auto &j : s.jobs) {
            if (j.id == job_id && tt_ws_same_name(j.printer, d.name.c_str())) {
                size_t sb = 0;
                if (!add_elem_str_bytes(sb, j) || (sb && !tt::try_alloc_probe(sb))) {
                    tt_set_last_error(ERR_NOT_ENOUGH_MEM_);
                    return FALSE;
                }
                rec = j;
                found = true;
                break;
            }
        }
    }
    if (!found) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    ext_packer pk(buf, cb, sz, wide);
    pack_job(pk, (uint8_t *)buf, level, rec);
    if (pk.fault || !tt_poke(needed, (DWORD)pk.need)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    if (!pk.fits()) { tt_set_last_error(ERR_INSUFF_BUF_); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetJobW(HANDLE h, DWORD id, DWORD lv, BYTE *buf, DWORD cb, DWORD *need) { return get_job_impl(h, id, lv, buf, cb, need, true); }
static WINAPI BOOL tt_GetJobA(HANDLE h, DWORD id, DWORD lv, BYTE *buf, DWORD cb, DWORD *need) { return get_job_impl(h, id, lv, buf, cb, need, false); }

static BOOL set_job_impl(HANDLE hp, DWORD job_id, DWORD level, const void *buf, DWORD cmd, bool wide)
{
    bool is_srv = false;
    tt_printer_desc d;
    if (!tt_ws_is_valid_handle(hp, &is_srv, &d, nullptr)) return FALSE;
    if (is_srv) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    if (level > 4) { tt_set_last_error(ERR_INVALID_LEVEL_); return FALSE; }
    if (level != 0 && !buf) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    NTSTATUS st = 0;
    if (level != 0 && !tt_probe_read_range(buf, job_info_sz(level), &st)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    tt_wstr doc;
    DWORD priority = 0, position = 0;
    if (level == 1) {
        job_info_1_ j1 = {};
        if (!tt_peek_copy(&j1, buf, sizeof j1)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
        doc = read_str_arg(j1.pDocument, wide);
        priority = j1.Priority;
        position = j1.Position;
    } else if (level == 2 || level == 4) {
        job_info_2_ j2 = {};
        if (!tt_peek_copy(&j2, buf, sizeof j2)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
        doc = read_str_arg(j2.pDocument, wide);
        priority = j2.Priority;
        position = j2.Position;
    }
    bool found = false, deleted = false;
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        for (size_t i = 0; i < s.jobs.size(); i++) {
            auto &j = s.jobs[i];
            if (j.id != job_id || !tt_ws_same_name(j.printer, d.name.c_str())) continue;
            found = true;
            if (level == 1 || level == 2 || level == 4) {
                if (!doc.empty()) j.document = std::move(doc);
                if (priority) j.priority = priority;
                if (position) j.position = position;
            }
            switch (cmd) {
            case 0: break;
            case 1: /* JOB_CONTROL_PAUSE */ j.status |= 0x1 /* JOB_STATUS_PAUSED */; break;
            case 2: /* JOB_CONTROL_RESUME */ j.status &= ~(DWORD)0x1; break;
            case 3: /* JOB_CONTROL_CANCEL */
            case 5: /* JOB_CONTROL_DELETE */
                s.jobs.erase(s.jobs.begin() + (long)i);
                deleted = true;
                break;
            case 4: /* JOB_CONTROL_RESTART */ j.status = 0x8; j.pages_printed = 0; break;
            case 6: /* JOB_CONTROL_SENT_TO_PRINTER */ j.status |= 0x10 /* JOB_STATUS_PRINTING */; break;
            case 7: /* JOB_CONTROL_LAST_PAGE_EJECTED */ j.status |= 0x80 /* JOB_STATUS_PRINTED */; break;
            default: tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
            }
            break;
        }
    }
    if (!found) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    tt_ext_notify_printer_change(d.name.c_str(), deleted ? 0x400 /* DELETE_JOB */ : 0x200 /* SET_JOB */);
    return TRUE;
}
static WINAPI BOOL tt_SetJobW(HANDLE h, DWORD id, DWORD lv, BYTE *buf, DWORD cmd) { return set_job_impl(h, id, lv, buf, cmd, true); }
static WINAPI BOOL tt_SetJobA(HANDLE h, DWORD id, DWORD lv, BYTE *buf, DWORD cmd) { return set_job_impl(h, id, lv, buf, cmd, false); }

static WINAPI BOOL tt_ReadPrinter(HANDLE hp, void *buf, DWORD cb, DWORD *read_out)
{
    return tt_ws_read_handle(hp, buf, cb, read_out) ? TRUE : FALSE;
}

static WINAPI BOOL tt_SeekPrinter(HANDLE hp, int64_t dist, int64_t *new_ptr, DWORD method, BOOL bWrite)
{
    (void)bWrite;
    if (new_ptr) {
        NTSTATUS st = 0;
        if (!tt_probe_write_range(new_ptr, sizeof(int64_t), &st)) {
            tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE;
        }
    }
    int64_t pos = 0;
    if (!tt_ws_seek_handle(hp, dist, &pos, method)) return FALSE;
    if (new_ptr && !tt_poke_copy(new_ptr, &pos, sizeof pos)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    return TRUE;
}

static WINAPI HANDLE tt_GetSpoolFileHandle(HANDLE hp)
{
    std::string path;
    if (!tt_ws_get_spool_path(hp, &path, nullptr)) return INVALID_HANDLE_VALUE;
    char *win = tt_unix_to_win(path.c_str());
    if (!win) { tt_set_last_error(ERR_FILE_NOT_FOUND_); return INVALID_HANDLE_VALUE; }
    tt_wstr wpath = tt_ws_from_u8(win);
    free(win);
    UI("kernel32", CreateFileW, HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
    if (!CreateFileW_) { tt_set_last_error(ERR_NOT_SUPPORTED_); return INVALID_HANDLE_VALUE; }
    return CreateFileW_(wpath.c_str(), 0x80000000u | 0x40000000u /* GENERIC_READ|WRITE */, 3 /* FILE_SHARE_READ|WRITE */,
                        nullptr, 3 /* OPEN_EXISTING */, 0x80, nullptr);
}

/* ================================================================== PrinterData / PrinterKey */

static bool handle_reg_root(HANDLE hp, tt_wstr *root_out)
{
    bool is_srv = false;
    tt_printer_desc d;
    if (!tt_ws_is_valid_handle(hp, &is_srv, &d, nullptr)) return false;
    *root_out = is_srv ? tt_wstr() : lower_w(d.name);
    return true;
}

static tt_wstr normalize_reg_subkey(const tt_wstr &root, const WCHAR *key)
{
    if (root.empty() || !key || !*key) return tt_wstr(); /* Win11: server handle ignores pKeyName */
    return lower_w(key);
}

static bool acp_append_w(const char *s, size_t len, tt::TryBuf *out)
{
    WCHAR nul = 0;
    if (!len) return out->append(&nul, sizeof(WCHAR));
    if (len > (size_t)INT_MAX) return false;
    int need = tt_acp_to_utf16(s, (int)len, nullptr, 0);
    if (need <= 0) return out->append(&nul, sizeof(WCHAR));
    size_t bytes = 0;
    if (!tt::checked_mul<size_t>((size_t)need, sizeof(WCHAR), &bytes)) return false;
    WCHAR *tmp = (WCHAR *)malloc(bytes);
    if (!tmp) return false;
    int got = tt_acp_to_utf16(s, (int)len, tmp, need);
    bool ok = (got > 0 ? out->append(tmp, (size_t)got * sizeof(WCHAR)) : true) && out->append(&nul, sizeof(WCHAR));
    free(tmp);
    return ok;
}

static bool w_append_acp(const WCHAR *ws, size_t len, tt::TryBuf *out)
{
    char nul = 0;
    if (!len) return out->append(&nul, 1);
    if (len > (size_t)INT_MAX) return false;
    int need = tt_utf16_to_acp(ws, (int)len, nullptr, 0);
    if (need <= 0) return out->append(&nul, 1);
    char *tmp = (char *)malloc((size_t)need);
    if (!tmp) return false;
    int got = tt_utf16_to_acp(ws, (int)len, tmp, need);
    bool ok = (got > 0 ? out->append(tmp, (size_t)got) : true) && out->append(&nul, 1);
    free(tmp);
    return ok;
}

static bool multisz_a_to_w(const uint8_t *data, size_t cb, tt::TryBuf *out)
{
    WCHAR nul = 0;
    size_t i = 0, wcount = 0;
    while (i < cb) {
        size_t len = strnlen((const char *)data + i, cb - i);
        if (len == 0) {
            if (!out->append(&nul, sizeof(WCHAR))) return false;
            wcount++;
            break;
        }
        size_t before = out->size();
        if (!acp_append_w((const char *)data + i, len, out)) return false;
        wcount += (out->size() - before) / sizeof(WCHAR);
        i += len + 1;
    }
    if (wcount == 0 || ((const WCHAR *)out->data())[wcount - 1] != 0) {
        if (!out->append(&nul, sizeof(WCHAR))) return false;
        wcount++;
    }
    if (wcount < 2 || ((const WCHAR *)out->data())[wcount - 2] != 0) {
        if (!out->append(&nul, sizeof(WCHAR))) return false;
    }
    return true;
}

static bool multisz_w_to_a(const uint8_t *raw, size_t raw_sz, tt::TryBuf *out)
{
    char nul = 0;
    size_t nw = raw_sz / sizeof(WCHAR);
    const WCHAR *ws = (const WCHAR *)raw;
    size_t i = 0;
    while (i < nw) {
        size_t len = 0;
        while (i + len < nw && ws[i + len] != 0) len++;
        if (len == 0) {
            if (!out->append(&nul, 1)) return false;
            break;
        }
        if (!w_append_acp(ws + i, len, out)) return false;
        i += len + 1;
    }
    if (!out->size() || out->data()[out->size() - 1] != 0) {
        if (!out->append(&nul, 1)) return false;
    }
    if (out->size() < 2 || out->data()[out->size() - 2] != 0) {
        if (!out->append(&nul, 1)) return false;
    }
    return true;
}

static bool probe_reg_wstr(const WCHAR *s, bool required, tt_wstr *out)
{
    if (!s) {
        if (required) return false;
        out->clear();
        return true;
    }
    if (!read_wstr_opt(s, *out)) return false;
    return !required || !out->empty();
}

static bool probe_reg_astr(const char *s, bool required, tt_wstr *out)
{
    out->clear();
    std::string a;
    if (!tt_peek_guest_astr(s, a, /*allow_null=*/!required)) return false;
    if (!s) return true;
    if (required && a.empty()) return false;
    *out = tt_ws_from_acp(a.c_str());
    return !required || !out->empty();
}

static DWORD set_printer_data_ex_impl(HANDLE hp, const WCHAR *key, const WCHAR *val, DWORD type, const BYTE *data, DWORD cb, bool wide)
{
    tt_wstr root;
    if (!handle_reg_root(hp, &root)) return ERR_INVALID_HANDLE_;
    tt_wstr kname, vname;
    if (!probe_reg_wstr(val, true, &vname) || !probe_reg_wstr(key, false, &kname)) return ERR_INVALID_PARAM_;
    if (cb && !data) return ERR_INVALID_PARAM_;
    NTSTATUS st = 0;
    if (cb && !tt_probe_read_range(data, cb, &st)) return ERR_INVALID_PARAM_;
    tt_wstr sub = normalize_reg_subkey(root, key ? kname.c_str() : nullptr);
    reg_value rv;
    rv.type = type;
    if (cb) {
        RegBuf *staged = new (std::nothrow) RegBuf();
        if (!staged) return ERR_NOT_ENOUGH_MEM_;
        uint8_t stack_chunk[2048];
        uint8_t *heap_chunk = cb > sizeof(stack_chunk) ? (uint8_t *)malloc(65536) : nullptr;
        uint8_t *chunk = heap_chunk ? heap_chunk : stack_chunk;
        size_t chunk_sz = heap_chunk ? 65536 : sizeof(stack_chunk);
        for (size_t off = 0; off < cb; ) {
            size_t take = (cb - off) > chunk_sz ? chunk_sz : (cb - off);
            if (!tt_peek_copy(chunk, data + off, take)) { free(heap_chunk); staged->unpin(); return ERR_INVALID_PARAM_; }
            if (!staged->buf.append(chunk, take)) { free(heap_chunk); staged->unpin(); return ERR_NOT_ENOUGH_MEM_; }
            off += take;
        }
        free(heap_chunk);
        if (!wide && (type == 1 /* REG_SZ */ || type == 2 /* REG_EXPAND_SZ */)) {
            RegBuf *conv = new (std::nothrow) RegBuf();
            if (!conv) { staged->unpin(); return ERR_NOT_ENOUGH_MEM_; }
            size_t slen = strnlen(staged->buf.data(), staged->buf.size());
            bool ok = acp_append_w(staged->buf.data(), slen, &conv->buf);
            staged->unpin();
            if (!ok) { conv->unpin(); return ERR_NOT_ENOUGH_MEM_; }
            rv.data = conv;
        } else if (!wide && type == 7 /* REG_MULTI_SZ */) {
            RegBuf *conv = new (std::nothrow) RegBuf();
            if (!conv) { staged->unpin(); return ERR_NOT_ENOUGH_MEM_; }
            bool ok = multisz_a_to_w((const uint8_t *)staged->buf.data(), staged->buf.size(), &conv->buf);
            staged->unpin();
            if (!ok) { conv->unpin(); return ERR_NOT_ENOUGH_MEM_; }
            rv.data = conv;
        } else {
            rv.data = staged;
        }
    }
    tt_wstr lvname = lower_w(vname);
    tt_wstr orig_sub = (!sub.empty() && !kname.empty()) ? kname : tt_wstr();
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        s.init_defaults_locked();
        if (!reg_set_locked(s, root, sub, orig_sub, lvname, std::move(vname), std::move(rv)))
            return ERR_NOT_ENOUGH_MEM_;
    }
    return ERR_SUCCESS_;
}
static WINAPI DWORD tt_SetPrinterDataExW(HANDLE h, LPCWSTR key, LPCWSTR val, DWORD type, BYTE *data, DWORD cb)
{
    return set_printer_data_ex_impl(h, key, val, type, data, cb, true);
}
static WINAPI DWORD tt_SetPrinterDataExA(HANDLE h, LPCSTR key, LPCSTR val, DWORD type, BYTE *data, DWORD cb)
{
    tt_wstr wk, wv;
    if (!probe_reg_astr(val, true, &wv) || !probe_reg_astr(key, false, &wk)) return ERR_INVALID_PARAM_;
    return set_printer_data_ex_impl(h, key ? wk.c_str() : nullptr, wv.c_str(), type, data, cb, false);
}
static WINAPI DWORD tt_SetPrinterDataW(HANDLE h, LPWSTR val, DWORD type, BYTE *data, DWORD cb)
{
    return set_printer_data_ex_impl(h, (const WCHAR *)u"PrinterDriverData", val, type, data, cb, true);
}
static WINAPI DWORD tt_SetPrinterDataA(HANDLE h, LPSTR val, DWORD type, BYTE *data, DWORD cb)
{
    tt_wstr wv;
    if (!probe_reg_astr(val, true, &wv)) return ERR_INVALID_PARAM_;
    return set_printer_data_ex_impl(h, (const WCHAR *)u"PrinterDriverData", wv.c_str(), type, data, cb, false);
}

static DWORD get_printer_data_ex_impl(HANDLE hp, const WCHAR *key, const WCHAR *val, DWORD *ptype, BYTE *data, DWORD cb, DWORD *needed, bool wide)
{
    tt_wstr root;
    if (!handle_reg_root(hp, &root)) return ERR_INVALID_HANDLE_;
    tt_wstr kname, vname;
    NTSTATUS st = 0;
    if (!probe_reg_wstr(val, true, &vname) || !probe_reg_wstr(key, false, &kname) ||
        !needed || !tt_probe_write_range(needed, sizeof(DWORD), &st)) return ERR_INVALID_PARAM_;
    if (ptype && !tt_probe_write_range(ptype, sizeof(DWORD), &st)) return ERR_INVALID_PARAM_;
    if (cb && (!data || !tt_probe_write_range(data, cb, &st))) return ERR_INVALID_USER_BUF_;
    tt_wstr sub = normalize_reg_subkey(root, key ? kname.c_str() : nullptr);
    tt_wstr lvname = lower_w(vname);
    reg_value rv;
    bool found = false;
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        s.init_defaults_locked();
        auto rit = s.reg.find(root);
        if (rit != s.reg.end()) {
            auto kit = rit->second.find(sub);
            if (kit != rit->second.end()) {
                auto vit = kit->second.values.find(lvname);
                if (vit != kit->second.values.end()) { rv = vit->second.second; found = true; }
            }
        }
    }
    if (!found) { (void)tt_poke(needed, (DWORD)0); return ERR_FILE_NOT_FOUND_; }
    if (ptype && !tt_poke(ptype, rv.type)) return ERR_INVALID_PARAM_;
    if (!wide && (rv.type == 1 || rv.type == 2) && rv.size() >= 2) {
        size_t nw = rv.size() / 2;
        const WCHAR *ws = (const WCHAR *)rv.bytes();
        while (nw && ws[nw - 1] == 0) nw--;
        tt::TryBuf abuf;
        if (!w_append_acp(ws, nw, &abuf) || abuf.size() > (size_t)UINT32_MAX) return ERR_NOT_ENOUGH_MEM_;
        DWORD need = (DWORD)abuf.size();
        if (!tt_poke(needed, need)) return ERR_INVALID_PARAM_;
        if (!data || cb < need) return ERR_MORE_DATA_;
        if (!tt_poke_copy(data, abuf.data(), need)) return ERR_INVALID_USER_BUF_;
        return ERR_SUCCESS_;
    }
    if (!wide && rv.type == 7 /* REG_MULTI_SZ */ && rv.size() >= 2) {
        tt::TryBuf ma;
        if (!multisz_w_to_a(rv.bytes(), rv.size(), &ma) || ma.size() > (size_t)UINT32_MAX) return ERR_NOT_ENOUGH_MEM_;
        DWORD need = (DWORD)ma.size();
        if (!tt_poke(needed, need)) return ERR_INVALID_PARAM_;
        if (!data || cb < need) return ERR_MORE_DATA_;
        if (!tt_poke_copy(data, ma.data(), need)) return ERR_INVALID_USER_BUF_;
        return ERR_SUCCESS_;
    }
    if (rv.size() > (size_t)UINT32_MAX) return ERR_NOT_ENOUGH_MEM_;
    DWORD need = (DWORD)rv.size();
    if (!tt_poke(needed, need)) return ERR_INVALID_PARAM_;
    if (!data || cb < need) return ERR_MORE_DATA_;
    if (need && !tt_poke_copy(data, rv.bytes(), need)) return ERR_INVALID_USER_BUF_;
    return ERR_SUCCESS_;
}
static WINAPI DWORD tt_GetPrinterDataExW(HANDLE h, LPCWSTR key, LPCWSTR val, DWORD *ptype, BYTE *data, DWORD cb, DWORD *need)
{
    return get_printer_data_ex_impl(h, key, val, ptype, data, cb, need, true);
}
static WINAPI DWORD tt_GetPrinterDataExA(HANDLE h, LPCSTR key, LPCSTR val, DWORD *ptype, BYTE *data, DWORD cb, DWORD *need)
{
    tt_wstr wk, wv;
    if (!probe_reg_astr(val, true, &wv) || !probe_reg_astr(key, false, &wk)) return ERR_INVALID_PARAM_;
    return get_printer_data_ex_impl(h, key ? wk.c_str() : nullptr, wv.c_str(), ptype, data, cb, need, false);
}
static WINAPI DWORD tt_GetPrinterDataW(HANDLE h, LPWSTR val, DWORD *ptype, BYTE *data, DWORD cb, DWORD *need)
{
    return get_printer_data_ex_impl(h, (const WCHAR *)u"PrinterDriverData", val, ptype, data, cb, need, true);
}
static WINAPI DWORD tt_GetPrinterDataA(HANDLE h, LPSTR val, DWORD *ptype, BYTE *data, DWORD cb, DWORD *need)
{
    tt_wstr wv;
    if (!probe_reg_astr(val, true, &wv)) return ERR_INVALID_PARAM_;
    return get_printer_data_ex_impl(h, (const WCHAR *)u"PrinterDriverData", wv.c_str(), ptype, data, cb, need, false);
}

static DWORD delete_printer_data_ex_impl(HANDLE hp, const WCHAR *key, const WCHAR *val)
{
    tt_wstr root;
    if (!handle_reg_root(hp, &root)) return ERR_INVALID_HANDLE_;
    tt_wstr kname, vname;
    if (!probe_reg_wstr(val, true, &vname) || !probe_reg_wstr(key, false, &kname)) return ERR_INVALID_PARAM_;
    tt_wstr sub = normalize_reg_subkey(root, key ? kname.c_str() : nullptr);
    tt_wstr lvname = lower_w(vname);
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    auto rit = s.reg.find(root);
    if (rit == s.reg.end()) return ERR_FILE_NOT_FOUND_;
    auto kit = rit->second.find(sub);
    if (kit == rit->second.end()) return ERR_FILE_NOT_FOUND_;
    if (!kit->second.values.erase(lvname)) return ERR_FILE_NOT_FOUND_;
    return ERR_SUCCESS_;
}
static WINAPI DWORD tt_DeletePrinterDataExW(HANDLE h, LPCWSTR key, LPCWSTR val) { return delete_printer_data_ex_impl(h, key, val); }
static WINAPI DWORD tt_DeletePrinterDataExA(HANDLE h, LPCSTR key, LPCSTR val)
{
    tt_wstr wk, wv;
    if (!probe_reg_astr(val, true, &wv) || !probe_reg_astr(key, false, &wk)) return ERR_INVALID_PARAM_;
    return delete_printer_data_ex_impl(h, key ? wk.c_str() : nullptr, wv.c_str());
}

static DWORD enum_printer_data_impl(HANDLE hp, DWORD idx, void *vname, DWORD cb_vname, DWORD *pcb_vname, DWORD *ptype, BYTE *data, DWORD cb_data, DWORD *pcb_data, bool wide)
{
    tt_wstr root;
    if (!handle_reg_root(hp, &root)) return ERR_INVALID_HANDLE_;
    NTSTATUS st = 0;
    if (pcb_vname && !tt_probe_write_range(pcb_vname, sizeof(DWORD), &st)) return ERR_INVALID_PARAM_;
    if (ptype && !tt_probe_write_range(ptype, sizeof(DWORD), &st)) return ERR_INVALID_PARAM_;
    if (pcb_data && !tt_probe_write_range(pcb_data, sizeof(DWORD), &st)) return ERR_INVALID_PARAM_;
    if (cb_vname && (!vname || !tt_probe_write_range(vname, cb_vname, &st))) return ERR_INVALID_USER_BUF_;
    if (cb_data && (!data || !tt_probe_write_range(data, cb_data, &st))) return ERR_INVALID_USER_BUF_;
    std::vector<std::pair<tt_wstr, reg_value>> items;
    tt_wstr sub = normalize_reg_subkey(root, (const WCHAR *)u"PrinterDriverData");
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        s.init_defaults_locked();
        auto rit = s.reg.find(root);
        if (rit != s.reg.end()) {
            auto kit = rit->second.find(sub);
            if (kit != rit->second.end()) {
                size_t sb = 0;
                for (const auto &kv : kit->second.values)
                    if (!add_elem_str_bytes(sb, kv.second)) return ERR_NOT_ENOUGH_MEM_;
                if (!tt::try_vec_grow(items, kit->second.values.size()) || (sb && !tt::try_alloc_probe(sb)))
                    return ERR_NOT_ENOUGH_MEM_;
                for (const auto &kv : kit->second.values) items.push_back(kv.second);
            }
        }
    }
    if (idx >= items.size()) return ERR_NO_MORE_ITEMS_;
    const auto &it = items[idx];
    if (ptype && !tt_poke(ptype, it.second.type)) return ERR_INVALID_PARAM_;
    DWORD name_need = wide ? (DWORD)((it.first.size() + 1) * 2) : (DWORD)(tt_ws_to_acp(it.first).size() + 1);
    if (pcb_vname && !tt_poke(pcb_vname, name_need)) return ERR_INVALID_PARAM_;
    DWORD data_need = it.second.size() <= (size_t)UINT32_MAX ? (DWORD)it.second.size() : 0;
    tt::TryBuf conv_data;
    bool str_conv = !wide && (it.second.type == 1 || it.second.type == 2) && it.second.size() >= 2;
    bool msz_conv = !wide && it.second.type == 7 && it.second.size() >= 2;
    if (str_conv) {
        size_t nw = it.second.size() / 2;
        const WCHAR *ws = (const WCHAR *)it.second.bytes();
        while (nw && ws[nw - 1] == 0) nw--;
        if (!w_append_acp(ws, nw, &conv_data) || conv_data.size() > (size_t)UINT32_MAX) return ERR_NOT_ENOUGH_MEM_;
        data_need = (DWORD)conv_data.size();
    } else if (msz_conv) {
        if (!multisz_w_to_a(it.second.bytes(), it.second.size(), &conv_data) || conv_data.size() > (size_t)UINT32_MAX)
            return ERR_NOT_ENOUGH_MEM_;
        data_need = (DWORD)conv_data.size();
    } else if (it.second.size() > (size_t)UINT32_MAX) {
        return ERR_NOT_ENOUGH_MEM_;
    }
    if (pcb_data && !tt_poke(pcb_data, data_need)) return ERR_INVALID_PARAM_;
    if (vname && cb_vname < name_need) return ERR_MORE_DATA_;
    if (data && cb_data < data_need) return ERR_MORE_DATA_;
    if (vname && cb_vname >= name_need) {
        if (wide) {
            if (!tt_poke_copy(vname, it.first.c_str(), name_need)) return ERR_INVALID_USER_BUF_;
        } else {
            std::string an = tt_ws_to_acp(it.first);
            if (!tt_poke_copy(vname, an.c_str(), name_need)) return ERR_INVALID_USER_BUF_;
        }
    }
    if (data && cb_data >= data_need && data_need) {
        if (str_conv || msz_conv) {
            if (!tt_poke_copy(data, conv_data.data(), data_need)) return ERR_INVALID_USER_BUF_;
        } else if (!tt_poke_copy(data, it.second.bytes(), data_need)) {
            return ERR_INVALID_USER_BUF_;
        }
    }
    return ERR_SUCCESS_;
}
static WINAPI DWORD tt_EnumPrinterDataW(HANDLE h, DWORD idx, LPWSTR vn, DWORD cbvn, DWORD *pcbvn, DWORD *pt, BYTE *d, DWORD cbd, DWORD *pcbd)
{
    return enum_printer_data_impl(h, idx, vn, cbvn, pcbvn, pt, d, cbd, pcbd, true);
}
static WINAPI DWORD tt_EnumPrinterDataA(HANDLE h, DWORD idx, LPSTR vn, DWORD cbvn, DWORD *pcbvn, DWORD *pt, BYTE *d, DWORD cbd, DWORD *pcbd)
{
    return enum_printer_data_impl(h, idx, vn, cbvn, pcbvn, pt, d, cbd, pcbd, false);
}

static DWORD enum_printer_data_ex_impl(HANDLE hp, const WCHAR *key, void *buf, DWORD cb, DWORD *needed, DWORD *count, bool wide)
{
    {
        tt_wstr root;
        if (!handle_reg_root(hp, &root)) return ERR_INVALID_HANDLE_;
        NTSTATUS st = 0;
        if (!needed || !count ||
            !tt_probe_write_range(needed, sizeof(DWORD), &st) ||
            !tt_probe_write_range(count, sizeof(DWORD), &st)) return ERR_INVALID_PARAM_;
        if (cb && (!buf || !tt_probe_write_range(buf, cb, &st))) return ERR_INVALID_USER_BUF_;
        if (!tt_poke(count, (DWORD)0) || !tt_poke(needed, (DWORD)0)) return ERR_INVALID_PARAM_;
        tt_wstr wkey;
        bool readable = !key || read_wstr_opt(key, wkey);
        if (readable) {
            std::vector<std::pair<tt_wstr, reg_value>> items;
            bool key_found = false;
            const tt_wstr sub = normalize_reg_subkey(root, key ? wkey.c_str() : nullptr);   /* reads the program's key: not under the lock */
            {
                spooler_state &s = S();
                tt::SysvScopedLock g(s.mu);
                s.init_defaults_locked();
                auto rit = s.reg.find(root);
                if (rit != s.reg.end()) {
                    auto kit = rit->second.find(sub);
                    if (kit != rit->second.end()) {
                        key_found = true;
                        size_t sb = 0;
                        for (const auto &kv : kit->second.values)
                            if (!add_elem_str_bytes(sb, kv.second)) return ERR_NOT_ENOUGH_MEM_;
                        if (!tt::try_vec_grow(items, kit->second.values.size()) || (sb && !tt::try_alloc_probe(sb)))
                            return ERR_NOT_ENOUGH_MEM_;
                        for (const auto &kv : kit->second.values) items.push_back(kv.second);
                    }
                }
            }
            if (!key_found) return ERR_FILE_NOT_FOUND_;
            if (items.empty()) return ERR_SUCCESS_;
            size_t structs_sz = 0;
            if (!tt::checked_mul<size_t>(sizeof(printer_enum_values_), items.size(), &structs_sz))
                return ERR_NOT_ENOUGH_MEM_;
            ext_packer pk(buf, cb, structs_sz, wide);
            for (size_t i = 0; i < items.size(); i++) {
                bool w = pk.fits();
                printer_enum_values_ ev = {};
                ev.pValueName = pk.str(items[i].first);
                ev.cbValueName = wide ? (DWORD)((items[i].first.size() + 1) * 2) : (DWORD)(tt_ws_to_acp(items[i].first).size() + 1);
                ev.dwType = items[i].second.type;
                if (!wide && (ev.dwType == 1 || ev.dwType == 2) && items[i].second.size() >= 2) {
                    size_t nw = items[i].second.size() / 2;
                    const WCHAR *ws = (const WCHAR *)items[i].second.bytes();
                    while (nw && ws[nw - 1] == 0) nw--;
                    tt::TryBuf abuf;
                    if (!w_append_acp(ws, nw, &abuf) || abuf.size() > (size_t)UINT32_MAX) return ERR_NOT_ENOUGH_MEM_;
                    ev.cbData = (DWORD)abuf.size();
                    ev.pData = pk.blob(abuf.data(), ev.cbData);
                } else if (!wide && ev.dwType == 7 && items[i].second.size() >= 2) {
                    tt::TryBuf ma;
                    if (!multisz_w_to_a(items[i].second.bytes(), items[i].second.size(), &ma) || ma.size() > (size_t)UINT32_MAX)
                        return ERR_NOT_ENOUGH_MEM_;
                    ev.cbData = (DWORD)ma.size();
                    ev.pData = pk.blob(ma.data(), ev.cbData);
                } else {
                    if (items[i].second.size() > (size_t)UINT32_MAX) return ERR_NOT_ENOUGH_MEM_;
                    ev.cbData = (DWORD)items[i].second.size();
                    ev.pData = pk.blob(items[i].second.bytes(), ev.cbData);
                }
                if (w && pk.fits()) pk.write_at(pk.buf + i * sizeof(printer_enum_values_), &ev, sizeof ev);
            }
            if (pk.overflow) return ERR_NOT_ENOUGH_MEM_;
            if (pk.fault) return ERR_INVALID_USER_BUF_;
            if (!tt_poke(needed, (DWORD)pk.need)) return ERR_INVALID_PARAM_;
            if (!pk.fits()) return ERR_MORE_DATA_;
            if (!tt_poke(count, (DWORD)items.size())) return ERR_INVALID_PARAM_;
            return ERR_SUCCESS_;
        }
    }
    /* Match Win11 RPC stub behavior (and test_locked_reads_1440): raise guest AV after releasing all C++ locals. */
    tt_raise_av(false, key);
    return ERR_INVALID_PARAM_;
}
static WINAPI DWORD tt_EnumPrinterDataExW(HANDLE h, LPCWSTR key, BYTE *buf, DWORD cb, DWORD *need, DWORD *cnt)
{
    return enum_printer_data_ex_impl(h, key, buf, cb, need, cnt, true);
}
static WINAPI DWORD tt_EnumPrinterDataExA(HANDLE h, LPCSTR key, BYTE *buf, DWORD cb, DWORD *need, DWORD *cnt)
{
    tt_wstr wk = read_str_arg(key, false);
    return enum_printer_data_ex_impl(h, key ? wk.c_str() : nullptr, buf, cb, need, cnt, false);
}

static DWORD enum_printer_key_impl(HANDLE hp, const WCHAR *key, void *subkey, DWORD cb, DWORD *needed, bool wide)
{
    tt_wstr root;
    if (!handle_reg_root(hp, &root)) return ERR_INVALID_HANDLE_;
    NTSTATUS st = 0;
    if (!needed || !tt_probe_write_range(needed, sizeof(DWORD), &st)) return ERR_INVALID_PARAM_;
    if (cb && (!subkey || !tt_probe_write_range(subkey, cb, &st))) return ERR_INVALID_USER_BUF_;
    tt_wstr wkey;
    if (!read_wstr_opt(key, wkey)) return ERR_INVALID_PARAM_;
    tt_wstr prefix = key ? lower_w(wkey) : tt_wstr();
    if (!prefix.empty() && prefix.back() != '\\') prefix.push_back('\\');
    std::set<tt_wstr> found_names;
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        s.init_defaults_locked();
        auto rit = s.reg.find(root);
        if (rit != s.reg.end()) {
            for (const auto &kv : rit->second) {
                const tt_wstr &k = kv.first;
                if (k.empty()) continue;
                if (prefix.empty()) {
                    size_t sl = k.find('\\');
                    const tt_wstr &src = kv.second.orig_subkey.empty() ? k : kv.second.orig_subkey;
                    size_t len = (sl == tt_wstr::npos || sl > src.size()) ? src.size() : sl;
                    tt_wstr part;
                    if (!tt::try_str_reserve(part, len)) return ERR_NOT_ENOUGH_MEM_;
                    part.assign(src, 0, len);
                    if (!found_names.count(part)) {
                        if (!try_tree_insert_probe(found_names, wstr_alloc_bytes(part))) return ERR_NOT_ENOUGH_MEM_;
                        found_names.insert(std::move(part));
                    }
                } else if (k.size() > prefix.size() && k.compare(0, prefix.size(), prefix) == 0) {
                    const tt_wstr &src = (kv.second.orig_subkey.size() > prefix.size()) ? kv.second.orig_subkey : k;
                    size_t rem = src.size() - prefix.size();
                    size_t sl = src.find('\\', prefix.size());
                    size_t len = (sl == tt_wstr::npos) ? rem : (sl - prefix.size());
                    tt_wstr part;
                    if (!tt::try_str_reserve(part, len)) return ERR_NOT_ENOUGH_MEM_;
                    part.assign(src, prefix.size(), len);
                    if (!found_names.count(part)) {
                        if (!try_tree_insert_probe(found_names, wstr_alloc_bytes(part))) return ERR_NOT_ENOUGH_MEM_;
                        found_names.insert(std::move(part));
                    }
                }
            }
        }
    }
    if (wide) {
        std::vector<WCHAR> out;
        for (const auto &n : found_names) { out.insert(out.end(), n.begin(), n.end()); out.push_back(0); }
        out.push_back(0);
        if (found_names.empty()) out.push_back(0);
        DWORD need = (DWORD)(out.size() * sizeof(WCHAR));
        if (!tt_poke(needed, need)) return ERR_INVALID_PARAM_;
        if (!subkey || cb < need) return ERR_MORE_DATA_;
        if (!tt_poke_copy(subkey, out.data(), need)) return ERR_INVALID_USER_BUF_;
    } else {
        std::vector<char> out;
        for (const auto &n : found_names) { std::string a = tt_ws_to_acp(n); out.insert(out.end(), a.begin(), a.end()); out.push_back(0); }
        out.push_back(0);
        if (found_names.empty()) out.push_back(0);
        DWORD need = (DWORD)out.size();
        if (!tt_poke(needed, need)) return ERR_INVALID_PARAM_;
        if (!subkey || cb < need) return ERR_MORE_DATA_;
        if (!tt_poke_copy(subkey, out.data(), need)) return ERR_INVALID_USER_BUF_;
    }
    return ERR_SUCCESS_;
}
static WINAPI DWORD tt_EnumPrinterKeyW(HANDLE h, LPCWSTR key, LPWSTR sub, DWORD cb, DWORD *need)
{
    return enum_printer_key_impl(h, key, sub, cb, need, true);
}
static WINAPI DWORD tt_EnumPrinterKeyA(HANDLE h, LPCSTR key, LPSTR sub, DWORD cb, DWORD *need)
{
    tt_wstr wk = read_str_arg(key, false);
    return enum_printer_key_impl(h, key ? wk.c_str() : nullptr, sub, cb, need, false);
}

/* ================================================================== Printer Change Notifications */

static WINAPI HANDLE tt_FindFirstPrinterChangeNotification(HANDLE hp, DWORD fdwFlags, DWORD fdwOptions, void *pOptions)
{
    (void)fdwOptions; (void)pOptions;
    bool is_srv = false;
    tt_printer_desc d;
    if (!tt_ws_is_valid_handle(hp, &is_srv, &d, nullptr)) return INVALID_HANDLE_VALUE;
    if (!fdwFlags && !pOptions) { tt_set_last_error(ERR_INVALID_PARAM_); return INVALID_HANDLE_VALUE; }
    UI("kernel32", CreateEventW, HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *));
    if (!CreateEventW_) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return INVALID_HANDLE_VALUE; }
    HANDLE ev = CreateEventW_(nullptr, TRUE, FALSE, nullptr);
    if (!ev) return INVALID_HANDLE_VALUE;
    tt::Ref ev_obj = tt::handle(ev, TT_OBJ_EVENT);
    notify_entry ne{ ev, std::move(ev_obj), d.name, is_srv, fdwFlags ? fdwFlags : 0xFFFFFFFFu, 0 };
    bool pushed = false;
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        if (tt::try_vec_grow(s.notifies, s.notifies.size() + 1)) {
            s.notifies.push_back(std::move(ne));
            pushed = true;
        }
    }
    if (!pushed) {
        UI("kernel32", CloseHandle, BOOL (WINAPI *)(HANDLE));
        if (CloseHandle_) CloseHandle_(ev);
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_);
        return INVALID_HANDLE_VALUE;
    }
    return ev;
}

static WINAPI BOOL tt_FindNextPrinterChangeNotification(HANDLE hChange, DWORD *pdwChange, void *pvReserved, void **ppInfo)
{
    (void)pvReserved;
    if (!hChange || hChange == INVALID_HANDLE_VALUE) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    NTSTATUS st = 0;
    if (pdwChange && !tt_probe_write_range(pdwChange, sizeof(DWORD), &st)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    if (ppInfo && !tt_probe_write_range(ppInfo, sizeof(void *), &st)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    tt::Ref cur = tt::handle(hChange, TT_OBJ_EVENT);
    if (!cur) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    printer_notify_info_ *info = nullptr;
    if (ppInfo) {
        info = (printer_notify_info_ *)tt_heap_alloc(sizeof(printer_notify_info_), true);
        if (!info) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE; }
        info->Version = 2;
        info->Flags = 0;
        info->Count = 0;
    }
    UI("kernel32", ResetEvent, BOOL (WINAPI *)(HANDLE));
    DWORD changes = 0;
    bool found = false, oom = false;
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        for (auto &n : s.notifies) {
            if (n.event == hChange && n.ev_obj.get() == cur.get()) {
                if (info && s.notify_info_caps.find(info) == s.notify_info_caps.end() &&
                    !try_tree_insert_probe(s.notify_info_caps)) {
                    oom = true;
                    break;
                }
                changes = n.pending_changes;
                n.pending_changes = 0;
                if (ResetEvent_) ResetEvent_(hChange);
                if (info) s.notify_info_caps[info] = 1;
                found = true;
                break;
            }
        }
    }
    if (oom) {
        if (info) tt_heap_free(info);
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_);
        return FALSE;
    }
    if (!found) {
        if (info) tt_heap_free(info);
        tt_set_last_error(ERR_INVALID_HANDLE_);
        return FALSE;
    }
    if ((pdwChange && !tt_poke(pdwChange, changes)) || (ppInfo && !tt_poke(ppInfo, (void *)info))) {
        if (info) {
            bool owned = false;
            {
                spooler_state &s = S();
                tt::SysvScopedLock g(s.mu);
                owned = s.notify_info_caps.erase(info) != 0;
            }
            if (owned) tt_heap_free(info);
        }
        tt_set_last_error(ERR_INVALID_USER_BUF_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_FreePrinterNotifyInfo(void *pInfo)
{
    if (!pInfo) return TRUE;
    bool owned = false;
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        owned = s.notify_info_caps.erase(pInfo) != 0;
    }
    if (owned) tt_heap_free(pInfo);
    return TRUE;
}

static WINAPI BOOL tt_FindClosePrinterChangeNotification(HANDLE hChange)
{
    if (!hChange || hChange == INVALID_HANDLE_VALUE) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    tt::Ref cur = tt::handle(hChange, TT_OBJ_EVENT);
    if (!cur) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    bool found = false;
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        for (size_t i = 0; i < s.notifies.size(); i++) {
            if (s.notifies[i].event == hChange && s.notifies[i].ev_obj.get() == cur.get()) {
                found = true;
                break;
            }
        }
    }
    if (!found) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    if (!tt_handle_close_if(hChange, cur.get())) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        for (size_t i = 0; i < s.notifies.size(); i++) {
            if (s.notifies[i].event == hChange && s.notifies[i].ev_obj.get() == cur.get()) {
                s.notifies.erase(s.notifies.begin() + (long)i);
                break;
            }
        }
    }
    return TRUE;
}

/* ================================================================== Misc winspool.drv exports */

static WINAPI LONG tt_AdvancedDocumentPropertiesA(HWND w, HANDLE h, LPSTR name, void *out, void *in)
{
    tt_wstr n = read_str_arg(name, false);
    LONG r = tt_ws_document_properties(w, h, name ? n.c_str() : nullptr, out, in, 4 | 2 | (in ? 8 : 0), false);
    return r < 0 ? -1 : (r == 1 ? 1 : 0);
}

static WINAPI LONG tt_ExtDeviceMode(HWND hwnd, HANDLE hinst, void *dmOut, LPSTR devName, LPSTR port, void *dmIn, LPSTR profile, DWORD fMode)
{
    (void)hinst; (void)port; (void)profile;
    tt_wstr n = read_str_arg(devName, false);
    return tt_ws_document_properties(hwnd, nullptr, devName ? n.c_str() : nullptr, dmOut, dmIn, fMode, false);
}

static WINAPI int tt_DeviceCapabilities(LPCSTR dev, LPCSTR port, WORD cap, LPSTR out, const void *dm)
{
    return tt_ws_device_caps_a(dev, port, cap, out, dm);
}

static WINAPI BOOL tt_PrinterProperties(HWND hwnd, HANDLE hp)
{
    bool is_srv = false;
    tt_printer_desc d;
    tt_devmodew dm;
    if (!tt_ws_is_valid_handle(hp, &is_srv, &d, &dm)) return FALSE;
    if (is_srv) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    int r = tt_printer_properties_dialog(hwnd, &dm);
    if (r == 1 /* IDOK */) { tt_ws_update_handle_desc(hp, d, &dm); set_default_devmode(d.name, dm); }
    return TRUE;
}

static WINAPI HANDLE tt_ConnectToPrinterDlg(HWND hwnd, DWORD flags)
{
    if (flags != 0) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return nullptr;
    }
    if (hwnd) {
        typedef BOOL (WINAPI *iw_t)(HWND);
        static void *slot_;
        auto pIw = (iw_t)tt_cached_builtin(&slot_, "user32", "IsWindow");
        if (pIw && !pIw(hwnd)) {
            tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
            return nullptr;
        }
    }
    tt_set_last_error(0);
    return nullptr;
}

static WINAPI LPWSTR tt_StartDocDlgW(HANDLE hp, void *doc)
{
    if (!tt_ws_is_valid_handle(hp, nullptr, nullptr, nullptr)) return (LPWSTR)(LONG_PTR)-1;
    tt_wstr title;
    if (doc) {
        NTSTATUS st = 0;
        doc_info_dlg_ di = {};
        if (tt_probe_read_range(doc, sizeof(doc_info_dlg_), &st) && tt_peek_copy(&di, doc, sizeof di)) {
            title = read_str_arg(di.lpszDocName, true);
        }
    }
    tt_wstr out = tt_ws_ask_output_file(title);
    if (out.empty()) { tt_set_last_error(ERR_CANCELLED_); return (LPWSTR)(LONG_PTR)-2; }
    WCHAR *res = (WCHAR *)tt_heap_alloc((out.size() + 1) * sizeof(WCHAR), false);
    if (!res) return (LPWSTR)(LONG_PTR)-1;
    memcpy(res, out.c_str(), (out.size() + 1) * sizeof(WCHAR));
    return res;
}

static WINAPI LPSTR tt_StartDocDlgA(HANDLE hp, void *doc)
{
    if (!tt_ws_is_valid_handle(hp, nullptr, nullptr, nullptr)) return (LPSTR)(LONG_PTR)-1;
    tt_wstr title;
    if (doc) {
        NTSTATUS st = 0;
        doc_info_dlg_ di = {};
        if (tt_probe_read_range(doc, sizeof(doc_info_dlg_), &st) && tt_peek_copy(&di, doc, sizeof di)) {
            title = read_str_arg(di.lpszDocName, false);
        }
    }
    tt_wstr out = tt_ws_ask_output_file(title);
    if (out.empty()) { tt_set_last_error(ERR_CANCELLED_); return (LPSTR)(LONG_PTR)-2; }
    std::string a = tt_ws_to_acp(out);
    char *res = (char *)tt_heap_alloc(a.size() + 1, false);
    if (!res) return (LPSTR)(LONG_PTR)-1;
    memcpy(res, a.c_str(), a.size() + 1);
    return res;
}

static void ensure_spooler_defaults(void)
{
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    s.init_defaults_locked();
}

static WINAPI BOOL tt_SpoolerInit(void)
{
    ensure_spooler_defaults();
    tt_set_last_error(50 /* ERROR_NOT_SUPPORTED */);
    return FALSE;
}

static int32_t g_perf_open_count = 0;
static WINAPI DWORD tt_PerfOpen(LPWSTR lpDeviceNames)
{
    if (lpDeviceNames) {
        NTSTATUS st = 0;
        if (!tt_probe_read_range(lpDeviceNames, sizeof(WCHAR), &st))
            return ERR_INVALID_PARAM_;
    }
    ensure_spooler_defaults();
    __atomic_add_fetch(&g_perf_open_count, 1, __ATOMIC_ACQ_REL);
    return ERR_SUCCESS_;
}
static WINAPI DWORD tt_PerfCollect(LPWSTR lpValueName, void **lppData, DWORD *lpcbTotalBytes, DWORD *lpNumObjectTypes)
{
    (void)lpValueName; (void)lppData;
    NTSTATUS st = 0;
    if (lpcbTotalBytes) {
        if (!tt_probe_write_range(lpcbTotalBytes, sizeof(DWORD), &st) || !tt_poke(lpcbTotalBytes, (DWORD)0)) return ERR_INVALID_PARAM_;
    }
    if (lpNumObjectTypes) {
        if (!tt_probe_write_range(lpNumObjectTypes, sizeof(DWORD), &st) || !tt_poke(lpNumObjectTypes, (DWORD)0)) return ERR_INVALID_PARAM_;
    }
    return ERR_SUCCESS_;
}
static WINAPI DWORD tt_PerfClose(void) { return ERR_SUCCESS_; }

static bool xcv_name_eq(const WCHAR *a, const char16_t *b)
{
    if (!a || !b) return false;
    while (*a && *b) {
        if (*a != (WCHAR)*b) return false;
        a++; b++;
    }
    return *a == 0 && *b == 0;
}

static BOOL xcv_data_impl(HANDLE hXcv, LPCWSTR dataName, BYTE *inData, DWORD cbIn, BYTE *outData, DWORD cbOut, DWORD *pcbNeed, DWORD *pdwStatus, bool probe_status)
{
    if (probe_status && !tt_ws_is_valid_handle(hXcv, nullptr, nullptr, nullptr)) return FALSE;
    NTSTATUS st = 0;
    if (!pcbNeed || !tt_probe_write_range(pcbNeed, sizeof(DWORD), &st)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    if (!dataName || !pdwStatus || (cbOut && !outData)) {
        tt_set_last_error(ERR_RPC_NULL_PTR_); return FALSE;
    }
    tt_wstr dname;
    if (!read_wstr_opt(dataName, dname) ||
        (probe_status && !tt_probe_write_range(pdwStatus, sizeof(DWORD), &st))) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    auto set_status = [&](DWORD v) -> bool {
        if (probe_status) return tt_poke(pdwStatus, v);
        *pdwStatus = v;
        return true;
    };
    bool is_port_valid = xcv_name_eq(dname.c_str(), u"PortIsValid");
    /* PortIsValid ignores cbIn and bounds-probes inData via read_wstr_opt below. */
    if (!is_port_valid && cbIn && (!inData || !tt_probe_read_range(inData, cbIn, &st))) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    if (cbOut && !tt_probe_write_range(outData, cbOut, &st)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    /* Win11 localmon: "MonitorUI" is case-sensitive and ignores hXcv (NULL succeeds on XcvDataPort). */
    if (xcv_name_eq(dname.c_str(), u"MonitorUI")) {
        static const char16_t ui[] = u"localui.dll";
        DWORD need = sizeof(ui);
        if (!tt_poke(pcbNeed, need)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
        if (!outData || cbOut < need) {
            if (!set_status(ERR_INSUFF_BUF_)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
            return TRUE;
        }
        if (!tt_poke_copy(outData, ui, need) || !set_status(ERR_SUCCESS_)) {
            tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE;
        }
        return TRUE;
    }
    if (!probe_status && !tt_ws_is_valid_handle(hXcv, nullptr, nullptr, nullptr)) return FALSE;
    if (!tt_poke(pcbNeed, (DWORD)0) || !set_status(ERR_SUCCESS_)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    if (dname.empty()) {
        if (!set_status(ERR_INVALID_PARAM_)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
        return TRUE;
    }
    if (xcv_name_eq(dname.c_str(), u"AddPort")) {
        if (!inData || cbIn < 2) {
            if (!set_status(ERR_INVALID_PARAM_)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
            return TRUE;
        }
        size_t maxc = cbIn / 2;
        tt_wstr raw;
        if (!tt::try_str_reset_resize(raw, maxc)) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE; }
        if (!tt_peek_copy(&raw[0], inData, maxc * sizeof(WCHAR))) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
        size_t len = 0;
        while (len < maxc && raw[len]) len++;
        tt_wstr pname(raw.c_str(), len);
        if (pname.empty()) {
            if (!set_status(ERR_INVALID_PARAM_)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
            return TRUE;
        }
        DWORD st_out = ERR_SUCCESS_;
        port_entry pe{ pname, w_of(u"Local Port"), w_of(u"Local Port"), 1, false };
        {
            spooler_state &s = S();
            tt::SysvScopedLock g(s.mu);
            s.init_defaults_locked();
            bool exists = false;
            for (const auto &p : s.ports) if (tt_ws_same_name(p.name, pname.c_str())) { exists = true; break; }
            if (exists) st_out = ERR_ALREADY_EXISTS_;
            else if (!tt::try_vec_grow(s.ports, s.ports.size() + 1)) st_out = ERR_NOT_ENOUGH_MEM_;
            else s.ports.push_back(std::move(pe));
        }
        if (!set_status(st_out)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
        return TRUE;
    }
    if (xcv_name_eq(dname.c_str(), u"DeletePort")) {
        if (!inData || cbIn < 2) {
            if (!set_status(ERR_INVALID_PARAM_)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
            return TRUE;
        }
        size_t maxc = cbIn / 2;
        tt_wstr raw;
        if (!tt::try_str_reset_resize(raw, maxc)) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE; }
        if (!tt_peek_copy(&raw[0], inData, maxc * sizeof(WCHAR))) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
        size_t len = 0;
        while (len < maxc && raw[len]) len++;
        tt_wstr pname(raw.c_str(), len);
        DWORD st_out = ERR_FILE_NOT_FOUND_;
        {
            spooler_state &s = S();
            tt::SysvScopedLock g(s.mu);
            s.init_defaults_locked();
            for (size_t i = 0; i < s.ports.size(); i++) {
                if (tt_ws_same_name(s.ports[i].name, pname.c_str())) {
                    if (s.ports[i].builtin) st_out = ERR_ACCESS_DENIED_;
                    else { s.ports.erase(s.ports.begin() + (long)i); st_out = ERR_SUCCESS_; }
                    break;
                }
            }
        }
        if (!set_status(st_out)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
        return TRUE;
    }
    if (xcv_name_eq(dname.c_str(), u"PortIsValid")) {
        /* Win11 localmon ignores cbInputData for PortIsValid and reads pInputData as NUL-terminated WSTR. */
        tt_wstr pname;
        if (!inData || !read_wstr_opt((const WCHAR *)inData, pname) || pname.empty()) {
            if (!set_status(ERR_FILE_NOT_FOUND_)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
            return TRUE;
        }
        tt_wstr low = lower_w(pname);
        bool known = (low == w_of(u"file:") || low == w_of(u"nul:") || low == w_of(u"portprompt:") ||
                      (low.size() == 5 && low[4] == u':' && low[3] >= u'1' && low[3] <= u'9' &&
                       ((low[0] == u'l' && low[1] == u'p' && low[2] == u't') ||
                        (low[0] == u'c' && low[1] == u'o' && low[2] == u'm'))));
        if (known) {
            if (!set_status(ERR_SUCCESS_)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
            return TRUE;
        }
        UI("kernel32", GetFileAttributesW, DWORD (WINAPI *)(const WCHAR *));
        if (GetFileAttributesW_) {
            DWORD saved = tt_get_last_error();
            DWORD attr = GetFileAttributesW_(pname.c_str());
            tt_set_last_error(saved);
            DWORD st_out = (attr != 0xFFFFFFFFu)
                ? ((attr & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */) ? ERR_PATH_NOT_FOUND_ : ERR_SUCCESS_)
                : ERR_FILE_NOT_FOUND_;
            if (!set_status(st_out)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
            return TRUE;
        }
        if (!set_status(ERR_SUCCESS_)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
        return TRUE;
    }
    if (!set_status(ERR_INVALID_PARAM_)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_XcvDataW(HANDLE hXcv, LPCWSTR dataName, BYTE *inData, DWORD cbIn, BYTE *outData, DWORD cbOut, DWORD *pcbNeed, DWORD *pdwStatus)
{
    return xcv_data_impl(hXcv, dataName, inData, cbIn, outData, cbOut, pcbNeed, pdwStatus, true);
}

/* ================================================================== spoolss (20 exports) */

static WINAPI void *tt_DllAllocSplMem(DWORD cb)
{
    void *p = tt_heap_alloc(cb ? cb : 1, true);
    if (!p) tt_set_last_error(ERR_NOT_ENOUGH_MEM_);
    return p;
}
static WINAPI BOOL tt_DllFreeSplMem(void *mem)
{
    if (mem) tt_heap_free(mem);
    return TRUE;
}
static WINAPI LPWSTR tt_AllocSplStr(LPCWSTR s)
{
    if (!s) return nullptr;
    size_t len = 0;
    if (!tt_peek_len(s, &len)) { tt_set_last_error(ERR_INVALID_PARAM_); return nullptr; }
    size_t bytes = 0;
    if (len == SIZE_MAX || !tt::checked_mul<size_t>(len + 1, sizeof(WCHAR), &bytes)) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_);
        return nullptr;
    }
    WCHAR *r = (WCHAR *)tt_heap_alloc(bytes, false);
    if (!r) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return nullptr; }
    if (len && !tt_peek_copy(r, s, len * sizeof(WCHAR))) {
        tt_heap_free(r);
        tt_set_last_error(ERR_INVALID_PARAM_);
        return nullptr;
    }
    r[len] = 0;
    return r;
}
static WINAPI BOOL tt_DllFreeSplStr(LPWSTR s)
{
    if (s) tt_heap_free(s);
    return TRUE;
}
static WINAPI BOOL tt_BuildOtherNamesFromMachineName(WCHAR ***pNames, DWORD *pnNames)
{
    NTSTATUS st = 0;
    if (!pNames || !pnNames ||
        !tt_probe_write_range(pNames, sizeof(WCHAR **), &st) ||
        !tt_probe_write_range(pnNames, sizeof(DWORD), &st)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    UI("kernel32", GetComputerNameW, BOOL (WINAPI *)(WCHAR *, DWORD *));
    WCHAR comp[256] = {};
    DWORD cn = 256;
    if (!GetComputerNameW_ || !GetComputerNameW_(comp, &cn)) {
        (void)tt_poke(pNames, (WCHAR **)nullptr);
        (void)tt_poke(pnNames, (DWORD)0);
        return FALSE;
    }
    /* Single contiguous block so callers release with one DllFreeSplMem(*pNames).
     * Windows returns [0]=L"", [1]=<computername>, [2]=L"127.0.0.1" (spoolss.c:168). */
    static const char16_t kLoopback[] = u"127.0.0.1";
    size_t s0_bytes = sizeof(WCHAR);
    size_t s1_bytes = ((size_t)cn + 1) * sizeof(WCHAR);
    size_t s2_bytes = sizeof(kLoopback);
    BYTE *block = (BYTE *)tt_heap_alloc(3 * sizeof(WCHAR *) + s0_bytes + s1_bytes + s2_bytes, true);
    if (!block) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE; }
    WCHAR **arr = (WCHAR **)block;
    WCHAR *str0 = (WCHAR *)(block + 3 * sizeof(WCHAR *));
    WCHAR *str1 = (WCHAR *)((BYTE *)str0 + s0_bytes);
    WCHAR *str2 = (WCHAR *)((BYTE *)str1 + s1_bytes);
    str0[0] = 0;
    memcpy(str1, comp, s1_bytes);
    memcpy(str2, kLoopback, s2_bytes);
    arr[0] = str0;
    arr[1] = str1;
    arr[2] = str2;
    if (!tt_poke(pnNames, (DWORD)3) || !tt_poke(pNames, arr)) {
        (void)tt_poke(pnNames, (DWORD)0);
        (void)tt_poke(pNames, (WCHAR **)nullptr);
        tt_heap_free(block);
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    return TRUE;
}
static constexpr ULONG_PTR SPL_SELF_TOKEN_SENTINEL = 0x53504C01u;
static WINAPI HANDLE tt_RevertToPrinterSelf(void)
{
    tt_set_last_error(1008 /* ERROR_NO_TOKEN */);
    return (HANDLE)SPL_SELF_TOKEN_SENTINEL; /* opaque self-impersonation token sentinel */
}
static WINAPI BOOL tt_ImpersonatePrinterClient(HANDLE hToken)
{
    if (!hToken) {
        tt_set_last_error(ERR_INVALID_HANDLE_);
        return FALSE;
    }
    if (hToken == (HANDLE)SPL_SELF_TOKEN_SENTINEL) return TRUE;
    typedef BOOL (WINAPI *stt_t)(HANDLE *, HANDLE);
    static void *slot_;
    auto pStt = (stt_t)tt_cached_builtin(&slot_, "advapi32", "SetThreadToken");
    if (pStt) return pStt(nullptr, hToken);
    tt_set_last_error(ERR_INVALID_HANDLE_);
    return FALSE;
}
static WINAPI BOOL tt_InitializeRouter(HANDLE hSpoolerStatus) { (void)hSpoolerStatus; ensure_spooler_defaults(); tt_set_last_error(0); return TRUE; }
static WINAPI BOOL tt_IsLocalCall(void) { return TRUE; }
static WINAPI BOOL tt_SplIsUpgrade(void) { tt_set_last_error(50 /* ERROR_NOT_SUPPORTED */); return TRUE; }
static WINAPI BOOL tt_SpoolerHasInitialized(void) { ensure_spooler_defaults(); tt_set_last_error(50 /* ERROR_NOT_SUPPORTED */); return FALSE; }
static WINAPI BOOL tt_WaitForSpoolerInitialization(void) { ensure_spooler_defaults(); return TRUE; }

static WINAPI HMODULE spl_load_driver(LPCWSTR file)
{
    UI("kernel32", LoadLibraryW, HMODULE (WINAPI *)(const WCHAR *));
    return (file && LoadLibraryW_) ? LoadLibraryW_(file) : nullptr;
}
static WINAPI HMODULE spl_refcnt_load_driver(LPCWSTR file, DWORD flags, DWORD ver, BOOL b)
{
    (void)flags; (void)ver; (void)b;
    return spl_load_driver(file);
}
static WINAPI BOOL spl_refcnt_unload_driver(HMODULE hm, BOOL b)
{
    (void)b;
    UI("kernel32", FreeLibrary, BOOL (WINAPI *)(HMODULE));
    return (hm && FreeLibrary_) ? FreeLibrary_(hm) : TRUE;
}
static WINAPI BOOL spl_force_unload_driver(LPCWSTR file) { (void)file; return TRUE; }

static WINAPI BOOL tt_SplInitializeWinSpoolDrv(void **table)
{
    NTSTATUS st = 0;
    if (!table || !tt_probe_write_range(table, 9 * sizeof(void *), &st)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    UI("kernel32", LoadLibraryW, HMODULE (WINAPI *)(const WCHAR *));
    UI("kernel32", GetProcAddress, void *(WINAPI *)(HMODULE, const char *));
    static HMODULE s_winspool = nullptr;
    HMODULE hm = __atomic_load_n(&s_winspool, __ATOMIC_ACQUIRE);
    if (!hm && LoadLibraryW_) {
        HMODULE loaded = LoadLibraryW_((const WCHAR *)u"winspool.drv");
        if (loaded) {
            HMODULE expected = nullptr;
            if (__atomic_compare_exchange_n(&s_winspool, &expected, loaded, false, __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)) {
                hm = loaded;
            } else {
                UI("kernel32", FreeLibrary, BOOL (WINAPI *)(HMODULE));
                if (FreeLibrary_) FreeLibrary_(loaded);
                hm = expected;
            }
        }
    }
    if (!hm || !GetProcAddress_) return FALSE;
    static const char *const kNames[9] = {
        "OpenPrinterW",
        "ClosePrinter",
        "SpoolerDevQueryPrintW",
        "SpoolerPrinterEvent",
        "DocumentPropertiesW",
        (const char *)(uintptr_t)212,
        (const char *)(uintptr_t)213,
        (const char *)(uintptr_t)214,
        (const char *)(uintptr_t)215,
    };
    void *ptrs[9] = {};
    for (int i = 0; i < 9; i++) {
        ptrs[i] = GetProcAddress_(hm, kNames[i]);
        if (!ptrs[i]) return FALSE;
    }
    if (!tt_poke_copy(table, ptrs, sizeof(ptrs))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    return TRUE;
}

/* ================================================================== localspl (2 exports) */

namespace {
struct local_port_file {
    HANDLE hf = INVALID_HANDLE_VALUE;
    LONG refs = 1;
};
void lmon_file_release(local_port_file *pf)
{
    if (!pf) return;
    if (__atomic_sub_fetch(&pf->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        if (pf->hf != INVALID_HANDLE_VALUE) {
            UI("kernel32", CloseHandle, BOOL (WINAPI *)(HANDLE));
            if (CloseHandle_) CloseHandle_(pf->hf);
        }
        delete pf;
    }
}
struct local_port_handle {
    uint64_t gen = 0;
    tt_wstr name;
    bool is_file_port = false;
    bool doc_started = false;
    local_port_file *file = nullptr;
};
pthread_mutex_t lmon_mu = PTHREAD_MUTEX_INITIALIZER;
std::set<local_port_handle *> lmon_handles;
uint64_t lmon_next_gen = 1;

WINAPI BOOL lmon_enum_ports(LPWSTR srv, DWORD lv, BYTE *buf, DWORD cb, DWORD *need, DWORD *ret)
{
    /* Win11 localmon EnumPorts ignores pName (server name). */
    (void)srv;
    return enum_ports_impl(nullptr, lv, buf, cb, need, ret, true);
}

WINAPI BOOL lmon_open_port(LPWSTR name, HANDLE *ph)
{
    NTSTATUS st = 0;
    if (!name || !ph || !tt_probe_write_range(ph, sizeof(HANDLE), &st)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    tt_wstr pname;
    if (!read_wstr_opt(name, pname)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    if (pname.empty()) return FALSE;
    bool known = false;
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        s.init_defaults_locked();
        for (const auto &p : s.ports) {
            if (tt_ws_same_name(p.name, pname.c_str())) { known = true; break; }
        }
    }
    if (!known) {
        for (const auto &pr : tt_printers()) {
            if (!pr.port.empty() && tt_ws_same_name(pr.port, pname.c_str())) { known = true; break; }
        }
    }
    /* Win11 localmon returns FALSE without modifying LastError for unknown ports. */
    if (!known) return FALSE;
    local_port_handle *h = new (std::nothrow) local_port_handle();
    if (!h) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    h->name = std::move(pname);
    h->is_file_port = tt_ws_same_name(h->name, (const WCHAR *)u"FILE:");
    bool inserted = false;
    {
        tt::SysvScopedLock g(lmon_mu);
        if (try_tree_insert_probe(lmon_handles)) {
            h->gen = lmon_next_gen++;
            lmon_handles.insert(h);
            inserted = true;
        }
    }
    if (!inserted) {
        delete h;
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_);
        return FALSE;
    }
    if (!tt_poke(ph, (HANDLE)h)) {
        bool owned = false;
        { tt::SysvScopedLock g(lmon_mu); owned = lmon_handles.erase(h) != 0; }
        if (owned) delete h;
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    return TRUE;
}
WINAPI BOOL lmon_open_port_ex(LPWSTR port, LPWSTR prn, HANDLE *ph, void *mon)
{
    (void)prn; (void)mon;
    return lmon_open_port(port, ph);
}
WINAPI BOOL lmon_start_doc_port(HANDLE hp, LPWSTR prn, DWORD job_id, DWORD level, BYTE *di)
{
    (void)prn; (void)job_id;
    bool is_file = false;
    uint64_t gen = 0;
    {
        tt::SysvScopedLock g(lmon_mu);
        auto *h = (local_port_handle *)hp;
        if (!lmon_handles.count(h)) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
        if (h->doc_started) return TRUE;
        is_file = h->is_file_port;
        gen = h->gen;
        if (!is_file) { h->doc_started = true; return TRUE; }
    }
    struct doc_info_1w_ { const WCHAR *pDocName; const WCHAR *pOutputFile; const WCHAR *pDatatype; };
    NTSTATUS st = 0;
    doc_info_1w_ info = {};
    if (level != 1 || !di || !tt_probe_read_range(di, sizeof(doc_info_1w_), &st) || !tt_peek_copy(&info, di, sizeof(info))) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    tt_wstr out_path;
    if (!read_wstr_nonempty(info.pOutputFile, out_path)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    UI("kernel32", CreateFileW, HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
    UI("kernel32", CloseHandle, BOOL (WINAPI *)(HANDLE));
    if (!CreateFileW_) { tt_set_last_error(ERR_NOT_SUPPORTED_); return FALSE; }
    HANDLE hf = CreateFileW_(out_path.c_str(), 0x40000000u /* GENERIC_WRITE */,
                             3 /* FILE_SHARE_READ | FILE_SHARE_WRITE */,
                             nullptr, 2 /* CREATE_ALWAYS */, 0x80u /* FILE_ATTRIBUTE_NORMAL */, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    local_port_file *pf = new (std::nothrow) local_port_file{ hf, 1 };
    if (!pf) {
        if (CloseHandle_) CloseHandle_(hf);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    bool release_extra = false;
    bool ok = true;
    {
        tt::SysvScopedLock g(lmon_mu);
        auto *h = (local_port_handle *)hp;
        if (!lmon_handles.count(h) || h->gen != gen) {
            release_extra = true;
            ok = false;
        } else if (h->doc_started) {
            release_extra = true;
        } else {
            h->file = pf;
            h->doc_started = true;
        }
    }
    if (release_extra) lmon_file_release(pf);
    if (!ok) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    return TRUE;
}
WINAPI BOOL lmon_write_port(HANDLE hp, BYTE *buf, DWORD cb, DWORD *written)
{
    NTSTATUS st = 0;
    if (written && !tt_probe_write_range(written, sizeof(DWORD), &st)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    if (cb && (!buf || !tt_probe_read_range(buf, cb, &st))) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    bool is_file = false;
    local_port_file *pf = nullptr;
    {
        tt::SysvScopedLock g(lmon_mu);
        auto *h = (local_port_handle *)hp;
        if (!lmon_handles.count(h)) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
        is_file = h->is_file_port;
        if (h->file) {
            pf = h->file;
            __atomic_add_fetch(&pf->refs, 1, __ATOMIC_ACQ_REL);
        }
    }
    if (is_file) {
        if (!pf) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
        UI("kernel32", WriteFile, BOOL (WINAPI *)(HANDLE, const void *, DWORD, DWORD *, void *));
        if (!WriteFile_) {
            lmon_file_release(pf);
            tt_set_last_error(ERR_NOT_SUPPORTED_);
            return FALSE;
        }
        DWORD w = 0;
        BOOL ok = WriteFile_(pf->hf, buf, cb, &w, nullptr);
        DWORD err = ok ? 0 : tt_get_last_error();
        lmon_file_release(pf);
        if (!ok) tt_set_last_error(err);
        if (written && !tt_poke(written, w)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
        return ok;
    }
    if (written && !tt_poke(written, cb)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    return TRUE;
}
WINAPI BOOL lmon_read_port(HANDLE hp, BYTE *buf, DWORD cb, DWORD *read_out)
{
    NTSTATUS st = 0;
    if (read_out && !tt_probe_write_range(read_out, sizeof(DWORD), &st)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    if (cb && (!buf || !tt_probe_write_range(buf, cb, &st))) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    {
        tt::ScopedLock g(lmon_mu);
        if (!lmon_handles.count((local_port_handle *)hp)) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    }
    if (read_out && !tt_poke(read_out, (DWORD)0)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    return TRUE;
}
WINAPI BOOL lmon_end_doc_port(HANDLE hp)
{
    local_port_file *pf = nullptr;
    {
        tt::SysvScopedLock g(lmon_mu);
        auto *h = (local_port_handle *)hp;
        if (!lmon_handles.count(h)) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
        pf = h->file;
        h->file = nullptr;
        h->doc_started = false;
    }
    lmon_file_release(pf);
    return TRUE;
}
WINAPI BOOL lmon_close_port(HANDLE hp)
{
    local_port_file *pf = nullptr;
    local_port_handle *h = nullptr;
    {
        tt::SysvScopedLock g(lmon_mu);
        auto it = lmon_handles.find((local_port_handle *)hp);
        if (it == lmon_handles.end()) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
        h = *it;
        lmon_handles.erase(it);
        pf = h->file;
        h->file = nullptr;
    }
    lmon_file_release(pf);
    delete h;
    return TRUE;
}
WINAPI BOOL lmon_get_prn_data(HANDLE hp, DWORD cid, LPWSTR vn, LPWSTR inb, DWORD cbin, LPWSTR outb, DWORD cbout, DWORD *ret)
{
    (void)hp; (void)cid; (void)vn; (void)inb; (void)cbin; (void)outb; (void)cbout;
    NTSTATUS st = 0;
    if (ret && tt_probe_write_range(ret, sizeof(DWORD), &st)) (void)tt_poke(ret, (DWORD)0);
    tt_set_last_error(ERR_NOT_SUPPORTED_);
    return FALSE;
}
WINAPI BOOL lmon_set_timeouts(HANDLE hp, void *cto, DWORD res) { (void)hp; (void)cto; (void)res; return TRUE; }
WINAPI BOOL lmon_xcv_open(LPCWSTR obj, DWORD access, HANDLE *ph)
{
    (void)obj; (void)access;
    typedef BOOL (WINAPI *open_t)(LPWSTR, HANDLE *, void *);
    auto fn = (open_t)WS_API("winspool.drv", "OpenPrinterW");
    return fn ? fn(nullptr, ph, nullptr) : FALSE;
}
WINAPI DWORD lmon_xcv_data(HANDLE hXcv, LPCWSTR name, BYTE *inb, DWORD cbin, BYTE *outb, DWORD cbout, DWORD *need)
{
    DWORD status = ERR_SUCCESS_;
    if (!xcv_data_impl(hXcv, name, inb, cbin, outb, cbout, need, &status, false)) return tt_get_last_error();
    return status;
}
WINAPI BOOL lmon_xcv_close(HANDLE hXcv)
{
    typedef BOOL (WINAPI *close_t)(HANDLE);
    auto fn = (close_t)WS_API("winspool.drv", "ClosePrinter");
    return fn ? fn(hXcv) : FALSE;
}

struct monitor_vtbl {
    void *pfnEnumPorts, *pfnOpenPort, *pfnOpenPortEx, *pfnStartDocPort, *pfnWritePort, *pfnReadPort,
         *pfnEndDocPort, *pfnClosePort, *pfnAddPort, *pfnAddPortEx, *pfnConfigurePort, *pfnDeletePort,
         *pfnGetPrinterDataFromPort, *pfnSetPortTimeOuts, *pfnXcvOpenPort, *pfnXcvDataPort, *pfnXcvClosePort;
};
struct monitor_ex_t {
    DWORD dwMonitorSize;
    monitor_vtbl Monitor;
};
static monitor_ex_t g_local_mon = {
    sizeof(monitor_vtbl),
    {
        (void *)lmon_enum_ports, (void *)lmon_open_port, (void *)lmon_open_port_ex, (void *)lmon_start_doc_port,
        (void *)lmon_write_port, (void *)lmon_read_port, (void *)lmon_end_doc_port, (void *)lmon_close_port,
        (void *)tt_AddPortW, (void *)tt_AddPortExW, (void *)tt_ConfigurePortW, (void *)tt_DeletePortW,
        (void *)lmon_get_prn_data, (void *)lmon_set_timeouts, (void *)lmon_xcv_open, (void *)lmon_xcv_data,
        (void *)lmon_xcv_close,
    }
};
static monitor_ex_t *g_local_mon_guest = nullptr;
} /* anonymous namespace */

static WINAPI void *tt_InitializePrintMonitor(LPWSTR regroot)
{
    (void)regroot;
    ensure_spooler_defaults();
    monitor_ex_t *m = __atomic_load_n(&g_local_mon_guest, __ATOMIC_ACQUIRE);
    if (m) return m;
    auto *p = static_cast<monitor_ex_t *>(tt_heap_alloc(sizeof(monitor_ex_t), false));
    if (!p) return nullptr;
    *p = g_local_mon;
    monitor_ex_t *exp = nullptr;
    if (!__atomic_compare_exchange_n(&g_local_mon_guest, &exp, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        tt_heap_free(p);
        return exp;
    }
    return p;
}

static WINAPI BOOL tt_InitializePrintProvidor(void *pProv, DWORD cbProv, LPWSTR regpath)
{
    (void)regpath;
    NTSTATUS st = 0;
    if (!pProv || cbProv < sizeof(void *) || !tt_probe_write_range(pProv, cbProv, &st)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    ensure_spooler_defaults();
    void *ws_open = WS_API("winspool.drv", "OpenPrinterW");
    void *ws_getprn = WS_API("winspool.drv", "GetPrinterW");
    void *ws_enumprn = WS_API("winspool.drv", "EnumPrintersW");
    void *ws_getdrv = WS_API("winspool.drv", "GetPrinterDriverW");
    void *ws_startdoc = WS_API("winspool.drv", "StartDocPrinterW");
    void *ws_startpg = WS_API("winspool.drv", "StartPagePrinter");
    void *ws_write = WS_API("winspool.drv", "WritePrinter");
    void *ws_endpg = WS_API("winspool.drv", "EndPagePrinter");
    void *ws_abort = WS_API("winspool.drv", "AbortPrinter");
    void *ws_enddoc = WS_API("winspool.drv", "EndDocPrinter");
    void *ws_addjob = WS_API("winspool.drv", "AddJobW");
    void *ws_sched = WS_API("winspool.drv", "ScheduleJob");
    void *ws_close = WS_API("winspool.drv", "ClosePrinter");
    void *ws_getform = WS_API("winspool.drv", "GetFormW");
    void *ws_enumforms = WS_API("winspool.drv", "EnumFormsW");

    void *slots[] = {
        ws_open, (void *)tt_SetJobW, (void *)tt_GetJobW, (void *)tt_EnumJobsW,
        (void *)tt_AddPrinterW, (void *)tt_DeletePrinter, (void *)tt_SetPrinterW, ws_getprn,
        ws_enumprn, (void *)tt_AddPrinterDriverW, (void *)tt_EnumPrinterDriversW, ws_getdrv,
        (void *)tt_GetPrinterDriverDirectoryW, (void *)tt_DeletePrinterDriverW,
        (void *)tt_AddPrintProcessorW, (void *)tt_EnumPrintProcessorsW,
        (void *)tt_GetPrintProcessorDirectoryW, (void *)tt_DeletePrintProcessorW,
        (void *)tt_EnumPrintProcessorDatatypesW, ws_startdoc, ws_startpg, ws_write,
        ws_endpg, ws_abort, (void *)tt_ReadPrinter, ws_enddoc, ws_addjob, ws_sched,
        (void *)tt_GetPrinterDataW, (void *)tt_SetPrinterDataW, nullptr, ws_close,
        (void *)tt_AddFormW, (void *)tt_DeleteFormW, ws_getform, (void *)tt_SetFormW,
        ws_enumforms, (void *)tt_EnumMonitorsW, (void *)tt_EnumPortsW, (void *)tt_AddPortW,
        (void *)tt_ConfigurePortW, (void *)tt_DeletePortW, nullptr, nullptr, nullptr,
        (void *)tt_AddPrinterConnectionW, (void *)tt_DeletePrinterConnectionW, nullptr,
        (void *)tt_AddMonitorW, (void *)tt_DeleteMonitorW, (void *)tt_ResetPrinterW, nullptr,
        (void *)tt_FindFirstPrinterChangeNotification, (void *)tt_FindClosePrinterChangeNotification,
        (void *)tt_AddPortExW, nullptr, nullptr, nullptr, nullptr, nullptr,
        (void *)tt_EnumPrinterDataW, nullptr, nullptr, nullptr, nullptr,
        (void *)tt_SetPrinterDataExW, (void *)tt_GetPrinterDataExW, (void *)tt_EnumPrinterDataExW,
        (void *)tt_EnumPrinterKeyW, (void *)tt_DeletePrinterDataExW, nullptr,
        (void *)tt_SeekPrinter, (void *)tt_DeletePrinterDriverExW, nullptr, nullptr, nullptr,
        (void *)tt_XcvDataW, (void *)tt_AddPrinterDriverExW,
    };
    if (!tt_poke_zero(pProv, cbProv)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    size_t n = std::min<size_t>(cbProv, sizeof(slots));
    if (!tt_poke_copy(pProv, slots, n)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    return TRUE;
}

/* ================================================================== winprint (5 exports) */

namespace {
struct print_proc_open_data_ {
    void *pDevMode;
    WCHAR *pDatatype, *pParameters, *pDocumentName;
    DWORD JobId;
    WCHAR *pOutputFile, *pPrinterName;
};
static_assert(sizeof(print_proc_open_data_) == (TT_64 ? 56 : 28) &&
              offsetof(print_proc_open_data_, JobId) == (TT_64 ? 32 : 16), "PRINTPROCESSOROPENDATA ABI");
struct print_proc_handle {
    tt_wstr port, printer, datatype, doc_name, output;
    DWORD job_id = 0;
    DWORD status = 0;
};
pthread_mutex_t wp_mu = PTHREAD_MUTEX_INITIALIZER;
std::set<print_proc_handle *> wp_handles;
} /* anonymous namespace */

static WINAPI HANDLE tt_OpenPrintProcessor(LPWSTR port, void *open_data)
{
    if (!open_data) { tt_set_last_error(ERR_INVALID_PARAM_); return nullptr; }
    NTSTATUS st = 0;
    print_proc_open_data_ od = {};
    if (!tt_probe_read_range(open_data, sizeof(print_proc_open_data_), &st) || !tt_peek_copy(&od, open_data, sizeof od)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return nullptr;
    }
    tt_wstr dt = read_str_arg(od.pDatatype, true);
    tt_wstr dtl = lower_w(dt);
    if (!dtl.empty() && dtl != w_of(u"raw") && dtl != w_of(u"text") &&
        dtl.find(w_of(u"nt emf")) != 0 && dtl.find(w_of(u"raw")) != 0) {
        tt_set_last_error(ERR_INVALID_DATATYPE_); return nullptr;
    }
    print_proc_handle *h = new (std::nothrow) print_proc_handle();
    if (!h) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    h->port = read_str_arg(port, true);
    h->printer = read_str_arg(od.pPrinterName, true);
    h->datatype = dt.empty() ? w_of(u"RAW") : dt;
    h->doc_name = read_str_arg(od.pDocumentName, true);
    h->output = read_str_arg(od.pOutputFile, true);
    h->job_id = od.JobId;
    bool inserted = false;
    {
        tt::SysvScopedLock g(wp_mu);
        if (try_tree_insert_probe(wp_handles)) {
            wp_handles.insert(h);
            inserted = true;
        }
    }
    if (!inserted) {
        delete h;
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_);
        return nullptr;
    }
    return (HANDLE)h;
}

static WINAPI BOOL tt_PrintDocumentOnPrintProcessor(HANDLE hp, LPWSTR doc_name)
{
    tt_wstr wdoc;
    if (!doc_name || !read_wstr_opt(doc_name, wdoc)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    tt::SysvScopedLock g(wp_mu);
    if (!wp_handles.count((print_proc_handle *)hp)) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_ControlPrintProcessor(HANDLE hp, DWORD cmd)
{
    tt::ScopedLock g(wp_mu);
    auto it = wp_handles.find((print_proc_handle *)hp);
    if (it == wp_handles.end()) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    switch (cmd) {
    case 1: (*it)->status |= 0x1; return TRUE;
    case 2: (*it)->status &= ~1u; return TRUE;
    case 3: (*it)->status |= 0x4; return TRUE;
    default: tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
}

static WINAPI BOOL tt_ClosePrintProcessor(HANDLE hp)
{
    tt::SysvScopedLock g(wp_mu);
    auto it = wp_handles.find((print_proc_handle *)hp);
    if (it == wp_handles.end()) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    delete *it;
    wp_handles.erase(it);
    return TRUE;
}

/* ================================================================== localui (1 export) */

namespace {
WINAPI BOOL localui_add_port(LPCWSTR srv, HWND hwnd, LPCWSTR monitor, LPWSTR *out_name)
{
    (void)hwnd;
    if (out_name) {
        NTSTATUS st = 0;
        if (!tt_probe_write_range(out_name, sizeof(LPWSTR), &st) || !tt_poke(out_name, (LPWSTR)nullptr)) {
            tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE;
        }
    }
    if (!is_local_server(srv)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    tt_wstr wmon;
    if (!read_wstr_nonempty(monitor, wmon) || !tt_ws_same_name(w_of(u"Local Port"), wmon.c_str())) {
        tt_set_last_error(ERR_UNKNOWN_PORT_);
        return FALSE;
    }
    tt_set_last_error(ERR_CANCELLED_);
    return FALSE;
}
WINAPI BOOL localui_configure_port(LPCWSTR srv, HWND hwnd, LPCWSTR port)
{
    if (!is_local_server(srv)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    tt_wstr wport;
    if (!read_wstr_nonempty(port, wport)) {
        tt_set_last_error(ERR_UNKNOWN_PORT_);
        return FALSE;
    }
    BOOL r = configure_port_impl(srv, hwnd, wport.c_str());
    if (!r && tt_get_last_error() == ERR_NOT_SUPPORTED_) tt_set_last_error(ERR_UNKNOWN_PORT_);
    return r;
}
WINAPI BOOL localui_delete_port(LPCWSTR srv, HWND hwnd, LPCWSTR port)
{
    return delete_port_impl(srv, hwnd, port);
}
struct monitor_ui_t {
    DWORD dwMonitorUISize;
    void *pfnAddPortUI;
    void *pfnConfigurePortUI;
    void *pfnDeletePortUI;
};
static monitor_ui_t g_local_ui = {
    sizeof(monitor_ui_t),
    (void *)localui_add_port,
    (void *)localui_configure_port,
    (void *)localui_delete_port,
};
static monitor_ui_t *g_local_ui_guest = nullptr;
} /* anonymous namespace */

static WINAPI void *tt_InitializePrintMonitorUI(void)
{
    monitor_ui_t *u = __atomic_load_n(&g_local_ui_guest, __ATOMIC_ACQUIRE);
    if (u) return u;
    auto *p = static_cast<monitor_ui_t *>(tt_heap_alloc(sizeof(monitor_ui_t), false));
    if (!p) return nullptr;
    *p = g_local_ui;
    monitor_ui_t *exp = nullptr;
    if (!__atomic_compare_exchange_n(&g_local_ui_guest, &exp, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        tt_heap_free(p);
        return exp;
    }
    return p;
}

/* ================================================================== printui (1 export) */

static WINAPI void tt_PrintUIEntryW(HWND hwnd, HINSTANCE hinst, LPCWSTR cmdline, DWORD nCmdShow)
{
    (void)hinst; (void)nCmdShow;
    tt_wstr cmd;
    if (!read_wstr_nonempty(cmdline, cmd)) return;
    /* Parse standard PrintUIEntryW flags: /y (set default), /n "name", /p (properties), /dl (delete local) */
    bool set_def = false, props = false, del_local = false;
    tt_wstr printer_name;
    for (size_t i = 0; i < cmd.size(); ) {
        while (i < cmd.size() && (cmd[i] == ' ' || cmd[i] == '\t')) i++;
        if (i >= cmd.size()) break;
        if (cmd[i] == '/' || cmd[i] == '-') {
            i++;
            size_t st = i;
            while (i < cmd.size() && cmd[i] != ' ' && cmd[i] != '\t') i++;
            tt_wstr sw = lower_w(cmd.substr(st, i - st));
            if (sw == w_of(u"y")) set_def = true;
            else if (sw == w_of(u"p") || sw == w_of(u"e")) props = true;
            else if (sw == w_of(u"dl")) del_local = true;
            else if (sw == w_of(u"n")) {
                while (i < cmd.size() && (cmd[i] == ' ' || cmd[i] == '\t')) i++;
                if (i < cmd.size() && cmd[i] == '"') {
                    i++;
                    size_t qs = i;
                    while (i < cmd.size() && cmd[i] != '"') i++;
                    printer_name = cmd.substr(qs, i - qs);
                    if (i < cmd.size()) i++;
                } else {
                    size_t qs = i;
                    while (i < cmd.size() && cmd[i] != ' ' && cmd[i] != '\t') i++;
                    printer_name = cmd.substr(qs, i - qs);
                }
            }
        } else {
            while (i < cmd.size() && cmd[i] != ' ' && cmd[i] != '\t') i++;
        }
    }
    if (printer_name.empty()) return;
    if (set_def) {
        typedef BOOL (WINAPI *sdp_t)(LPCWSTR);
        auto fn = (sdp_t)WS_API("winspool.drv", "SetDefaultPrinterW");
        if (fn) fn(printer_name.c_str());
    } else if (del_local || props) {
        typedef BOOL (WINAPI *op_t)(LPWSTR, HANDLE *, void *);
        typedef BOOL (WINAPI *cp_t)(HANDLE);
        auto op = (op_t)WS_API("winspool.drv", "OpenPrinterW");
        auto cp = (cp_t)WS_API("winspool.drv", "ClosePrinter");
        tt::GuestScratch<HANDLE> h_sc;
        size_t nbytes = (printer_name.size() + 1) * sizeof(WCHAR);
        WCHAR *name_g = (WCHAR *)tt_heap_alloc(nbytes, false);
        if (op && h_sc && name_g) {
            memcpy(name_g, printer_name.c_str(), nbytes);
            *h_sc.get() = nullptr;
            if (op(name_g, h_sc.get(), nullptr) && *h_sc.get()) {
                HANDLE h = *h_sc.get();
                if (del_local) tt_DeletePrinter(h);
                else tt_PrinterProperties(hwnd, h);
                if (cp) cp(h);
            }
        }
        if (name_g) tt_heap_free(name_g);
    }
}

using LPBYTE = BYTE *;
using LPDWORD = DWORD *;
using HKEY = HANDLE;
using HRESULT = LONG;
constexpr HRESULT SPL_E_NOTIMPL_ = (HRESULT)0x80004001u;
constexpr HRESULT SPL_S_OK_ = 0;

static WINAPI DWORD tt_GetPrintProcessorCapabilities(LPWSTR pValueName, DWORD dwAttributes,
                                                     LPBYTE pData, DWORD nSize, LPDWORD pcbNeeded)
{
    (void)dwAttributes;
    NTSTATUS st = 0;
    if (!pcbNeeded || !tt_probe_write_range(pcbNeeded, sizeof(DWORD), &st))
        return ERR_INVALID_PARAM_;
    if (pValueName && !tt_probe_read_range(pValueName, sizeof(WCHAR), &st))
        return ERR_INVALID_PARAM_;
    tt_wstr dt = lower_w(read_str_arg(pValueName, true));
    if (!dt.empty() && dt != w_of(u"raw") && dt != w_of(u"text") &&
        dt.find(w_of(u"nt emf")) != 0 && dt.find(w_of(u"raw")) != 0)
        return ERR_INVALID_DATATYPE_;
    struct caps1_t { DWORD dwLevel, dwNupOptions, dwPageOrderFlags, dwNumberOfCopies; };
    if (!tt_poke(pcbNeeded, (DWORD)sizeof(caps1_t)))
        return ERR_INVALID_PARAM_;
    if (!pData || nSize < sizeof(caps1_t))
        return ERR_INSUFF_BUF_;
    if (!tt_probe_write_range(pData, sizeof(caps1_t), &st))
        return ERR_INVALID_USER_BUF_;
    caps1_t c = { 1, 1, 0, 1 };
    if (!tt_poke_copy(pData, &c, sizeof(c)))
        return ERR_INVALID_USER_BUF_;
    return ERR_SUCCESS_;
}

/* ================================================================== spoolss extensions (+131 -> 151/151) */

static WINAPI BOOL spl_AbortPrinter(HANDLE h)
{
    auto fn = (BOOL (WINAPI *)(HANDLE))WS_API("winspool.drv", "AbortPrinter");
    return fn ? fn(h) : FALSE;
}
static WINAPI BOOL spl_AddJobW(HANDLE h, DWORD lvl, LPBYTE buf, DWORD cb, LPDWORD need)
{
    auto fn = (BOOL (WINAPI *)(HANDLE, DWORD, LPBYTE, DWORD, LPDWORD))WS_API("winspool.drv", "AddJobW");
    return fn ? fn(h, lvl, buf, cb, need) : FALSE;
}
static WINAPI BOOL spl_ClosePrinter(HANDLE h)
{
    auto fn = (BOOL (WINAPI *)(HANDLE))WS_API("winspool.drv", "ClosePrinter");
    return fn ? fn(h) : FALSE;
}
static WINAPI BOOL spl_EndDocPrinter(HANDLE h)
{
    auto fn = (BOOL (WINAPI *)(HANDLE))WS_API("winspool.drv", "EndDocPrinter");
    return fn ? fn(h) : FALSE;
}
static WINAPI BOOL spl_EndPagePrinter(HANDLE h)
{
    auto fn = (BOOL (WINAPI *)(HANDLE))WS_API("winspool.drv", "EndPagePrinter");
    return fn ? fn(h) : FALSE;
}
static WINAPI BOOL spl_EnumFormsW(HANDLE h, DWORD lvl, LPBYTE buf, DWORD cb, LPDWORD need, LPDWORD ret)
{
    auto fn = (BOOL (WINAPI *)(HANDLE, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD))WS_API("winspool.drv", "EnumFormsW");
    return fn ? fn(h, lvl, buf, cb, need, ret) : FALSE;
}
static WINAPI BOOL spl_EnumPrintersW(DWORD flags, LPWSTR name, DWORD lvl, LPBYTE buf, DWORD cb, LPDWORD need, LPDWORD ret)
{
    auto fn = (BOOL (WINAPI *)(DWORD, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD))WS_API("winspool.drv", "EnumPrintersW");
    return fn ? fn(flags, name, lvl, buf, cb, need, ret) : FALSE;
}
static WINAPI BOOL spl_GetFormW(HANDLE h, LPWSTR name, DWORD lvl, LPBYTE buf, DWORD cb, LPDWORD need)
{
    auto fn = (BOOL (WINAPI *)(HANDLE, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD))WS_API("winspool.drv", "GetFormW");
    return fn ? fn(h, name, lvl, buf, cb, need) : FALSE;
}
/* Windows' spoolss hands the server's name to RPC unread: an unreadable one raises (own-tests wave_869:398, x64;
 * 32-bit Windows has no spoolss.dll) */
static WINAPI BOOL spl_GetPrinterDriverDirectoryW(LPWSTR srv, LPWSTR env, DWORD lv, BYTE *buf, DWORD cb, DWORD *need)
{
    if (srv && !tt_mem_readable(srv, sizeof *srv)) {
        if (TT_64) tt_raise_av(false, srv);
        else tt_set_last_error(ERR_INVALID_PRN_NAME_);
        return FALSE;
    }
    return tt_GetPrinterDriverDirectoryW(srv, env, lv, buf, cb, need);
}
static WINAPI BOOL spl_GetPrinterW(HANDLE h, DWORD lvl, LPBYTE buf, DWORD cb, LPDWORD need)
{
    auto fn = (BOOL (WINAPI *)(HANDLE, DWORD, LPBYTE, DWORD, LPDWORD))WS_API("winspool.drv", "GetPrinterW");
    return fn ? fn(h, lvl, buf, cb, need) : FALSE;
}
static WINAPI BOOL spl_GetPrinterDriverW(HANDLE h, LPWSTR env, DWORD lvl, LPBYTE buf, DWORD cb, LPDWORD need)
{
    auto fn = (BOOL (WINAPI *)(HANDLE, LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD))WS_API("winspool.drv", "GetPrinterDriverW");
    return fn ? fn(h, env, lvl, buf, cb, need) : FALSE;
}
static WINAPI BOOL spl_GetPrinterDriverExW(HANDLE h, LPWSTR env, DWORD lvl, LPBYTE buf, DWORD cb, LPDWORD need,
                                           DWORD client_major, DWORD client_minor, LPDWORD server_major, LPDWORD server_minor)
{
    (void)client_major; (void)client_minor;
    NTSTATUS st = 0;
    if (server_major && tt_probe_write_range(server_major, sizeof(DWORD), &st)) (void)tt_poke(server_major, (DWORD)3);
    if (server_minor && tt_probe_write_range(server_minor, sizeof(DWORD), &st)) (void)tt_poke(server_minor, (DWORD)0);
    return spl_GetPrinterDriverW(h, env, lvl, buf, cb, need);
}
static WINAPI BOOL spl_OpenPrinterW(LPWSTR name, HANDLE *ph, void *def)
{
    auto fn = (BOOL (WINAPI *)(LPWSTR, HANDLE *, void *))WS_API("winspool.drv", "OpenPrinterW");
    return fn ? fn(name, ph, def) : FALSE;
}
static WINAPI BOOL spl_OpenPrinterExW(LPWSTR name, HANDLE *ph, void *def, void *client_info)
{
    (void)client_info;
    return spl_OpenPrinterW(name, ph, def);
}
static WINAPI BOOL spl_OpenPrinterPortW(LPWSTR name, HANDLE *ph, void *def)
{
    return spl_OpenPrinterW(name, ph, def);
}
static WINAPI BOOL spl_ScheduleJob(HANDLE h, DWORD job_id)
{
    auto fn = (BOOL (WINAPI *)(HANDLE, DWORD))WS_API("winspool.drv", "ScheduleJob");
    return fn ? fn(h, job_id) : FALSE;
}
static WINAPI DWORD spl_StartDocPrinterW(HANDLE h, DWORD lvl, LPBYTE di)
{
    auto fn = (DWORD (WINAPI *)(HANDLE, DWORD, LPBYTE))WS_API("winspool.drv", "StartDocPrinterW");
    return fn ? fn(h, lvl, di) : 0;
}
static WINAPI BOOL spl_StartPagePrinter(HANDLE h)
{
    auto fn = (BOOL (WINAPI *)(HANDLE))WS_API("winspool.drv", "StartPagePrinter");
    return fn ? fn(h) : FALSE;
}
static WINAPI BOOL spl_WritePrinter(HANDLE h, void *buf, DWORD cb, LPDWORD written)
{
    auto fn = (BOOL (WINAPI *)(HANDLE, void *, DWORD, LPDWORD))WS_API("winspool.drv", "WritePrinter");
    return fn ? fn(h, buf, cb, written) : FALSE;
}
static WINAPI HANDLE spl_AddPrinterExW(LPWSTR name, DWORD lvl, LPBYTE prn, void *client_info, DWORD client_lvl)
{
    (void)client_info; (void)client_lvl;
    return tt_AddPrinterW(name, lvl, prn);
}
static WINAPI DWORD spl_DeletePrinterDataW(HANDLE h, LPWSTR value_name)
{
    static const char16_t kDef[] = u"PrinterDriverData";
    return tt_DeletePrinterDataExW(h, (LPCWSTR)kDef, value_name);
}
static WINAPI DWORD spl_DeletePrinterKeyW(HANDLE h, LPCWSTR key_name)
{
    tt_wstr root;
    if (!handle_reg_root(h, &root)) return ERR_INVALID_HANDLE_;
    tt_wstr sub;
    if (key_name) {
        tt_wstr wk;
        if (!read_wstr_opt(key_name, wk)) return ERR_INVALID_PARAM_;
        sub = lower_w(wk);
        while (!sub.empty() && sub.back() == '\\') sub.pop_back();
    }
    tt_wstr pfx;
    if (!sub.empty()) { pfx = sub; pfx.push_back('\\'); }
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    auto rit = s.reg.find(root);
    if (rit == s.reg.end()) return ERR_SUCCESS_;
    if (sub.empty()) {
        rit->second.clear();
    } else {
        for (auto it = rit->second.begin(); it != rit->second.end(); ) {
            if (it->first == sub || (it->first.size() > pfx.size() && it->first.compare(0, pfx.size(), pfx) == 0))
                it = rit->second.erase(it);
            else
                ++it;
        }
    }
    return ERR_SUCCESS_;
}
static WINAPI BOOL spl_FlushPrinter(HANDLE h, void *buf, DWORD cb, LPDWORD written, DWORD sleep_ms)
{
    (void)sleep_ms;
    if (!h) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    NTSTATUS st = 0;
    if (written && !tt_probe_write_range(written, sizeof(DWORD), &st)) {
        tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE;
    }
    if (cb && (!buf || !tt_probe_read_range(buf, cb, &st))) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    if (written && !tt_poke(written, cb)) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    return TRUE;
}
static BOOL set_port_impl(LPWSTR name, LPWSTR port_name, DWORD lvl, LPBYTE port_info, bool probe_port_name)
{
    (void)lvl;
    if (!is_local_server(name)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    NTSTATUS st = 0;
    if (!port_name || (probe_port_name && !tt_probe_read_range(port_name, sizeof(WCHAR), &st)) ||
        !port_info || !tt_probe_read_range(port_info, sizeof(DWORD), &st)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL spl_SetPortW(LPWSTR name, LPWSTR port_name, DWORD lvl, LPBYTE port_info)
{
    return set_port_impl(name, port_name, lvl, port_info, true);
}
static WINAPI DWORD spl_WaitForPrinterChange(HANDLE h, DWORD flags)
{
    (void)flags;
    if (!h) { tt_set_last_error(ERR_INVALID_HANDLE_); return 0; }
    return 0;
}
static DWORD ws_default_msgbox_result(DWORD type)
{
    /* Non-blocking default button matching MB_TYPEMASK / MB_DEFMASK so headless callers never stall. */
    DWORD buttons = type & 0x0Fu;
    DWORD def_idx = (type >> 8) & 0x0Fu;
    switch (buttons) {
    case 0: /* MB_OK */                return 1 /* IDOK */;
    case 1: /* MB_OKCANCEL */          return def_idx == 1 ? 2 /* IDCANCEL */ : 1 /* IDOK */;
    case 2: /* MB_ABORTRETRYIGNORE */  return def_idx == 1 ? 4 /* IDRETRY */ : (def_idx == 2 ? 5 /* IDIGNORE */ : 3 /* IDABORT */);
    case 3: /* MB_YESNOCANCEL */       return def_idx == 1 ? 7 /* IDNO */ : (def_idx == 2 ? 2 /* IDCANCEL */ : 6 /* IDYES */);
    case 4: /* MB_YESNO */             return def_idx == 1 ? 7 /* IDNO */ : 6 /* IDYES */;
    case 5: /* MB_RETRYCANCEL */       return def_idx == 1 ? 2 /* IDCANCEL */ : 4 /* IDRETRY */;
    case 6: /* MB_CANCELTRYCONTINUE */ return def_idx == 1 ? 10 /* IDTRYAGAIN */ : (def_idx == 2 ? 11 /* IDCONTINUE */ : 2 /* IDCANCEL */);
    default:                           return 1 /* IDOK */;
    }
}
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

static WINAPI DWORD spl_PrinterMessageBoxW(HANDLE h, DWORD err, HWND hwnd, LPWSTR text, LPWSTR caption, DWORD type)
{
    (void)h; (void)err; (void)hwnd; (void)text; (void)caption; (void)type;
    /* Win11 26100: legacy Win9x API returns ERROR_NOT_SUPPORTED (50) without modifying LastError. */
    return 50u /* ERROR_NOT_SUPPORTED */;
}
static WINAPI BOOL spl_AddPerMachineConnectionW(LPCWSTR server, LPCWSTR printer, LPCWSTR print_server, LPCWSTR provider)
{
    (void)print_server; (void)provider;
    if (!is_local_server(server)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    if (!printer) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    return tt_AddPrinterConnectionW((LPWSTR)printer);
}
static WINAPI BOOL spl_DeletePerMachineConnectionW(LPCWSTR server, LPCWSTR printer)
{
    if (!is_local_server(server)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    if (!printer) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    return tt_DeletePrinterConnectionW((LPWSTR)printer);
}
static WINAPI BOOL spl_EnumPerMachineConnectionsW(LPCWSTR server, LPBYTE buf, DWORD cb, LPDWORD need, LPDWORD ret)
{
    (void)buf; (void)cb;
    NTSTATUS st = 0;
    if (!is_local_server(server)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    if (!need || !ret || !tt_probe_write_range(need, sizeof(DWORD), &st) || !tt_probe_write_range(ret, sizeof(DWORD), &st) ||
        !tt_poke(need, (DWORD)0) || !tt_poke(ret, (DWORD)0)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    return TRUE;
}
static WINAPI void *spl_ReallocSplMem(void *old_mem, DWORD cb_old, DWORD cb_new)
{
    NTSTATUS st = 0;
    DWORD cp = (old_mem && cb_old < cb_new) ? cb_old : (old_mem ? cb_new : 0);
    if (cp && !tt_probe_read_range(old_mem, cp, &st)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return nullptr;
    }
    void *n = tt_DllAllocSplMem(cb_new);
    if (!n) return nullptr;
    if (old_mem) {
        if (cp && !tt_peek_copy(n, old_mem, cp)) {
            tt_DllFreeSplMem(n);
            tt_set_last_error(ERR_INVALID_PARAM_);
            return nullptr;
        }
        tt_DllFreeSplMem(old_mem);
    }
    return n;
}
static WINAPI BOOL spl_ReallocSplStr(LPWSTR *ppstr, LPCWSTR str)
{
    NTSTATUS st = 0;
    if (!ppstr || !tt_probe_write_range(ppstr, sizeof(LPWSTR), &st)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    if (str) {
        size_t slen = 0;
        if (!tt_peek_len(str, &slen)) {
            tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
        }
    }
    LPWSTR old_str = nullptr;
    if (!tt_peek_ptr(ppstr, (void **)&old_str)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    LPWSTR copy = str ? tt_AllocSplStr(str) : nullptr;
    if (str && !copy) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE; }
    if (!tt_poke(ppstr, copy)) {
        if (copy) tt_DllFreeSplStr(copy);
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    if (old_str) tt_DllFreeSplStr(old_str);
    return TRUE;
}
static WINAPI void spl_FreeOtherNames(WCHAR **names, DWORD count)
{
    (void)count;
    if (names) tt_DllFreeSplMem(names);
}
static WINAPI void *spl_MIDL_user_allocate1(SIZE_T len)
{
    return tt_heap_alloc(len ? len : 1, true);
}
static WINAPI void spl_MIDL_user_free1(void *p)
{
    tt_DllFreeSplMem(p);
}
static WINAPI LPBYTE spl_PackStrings(LPCWSTR *src, LPBYTE dst, const DWORD *offsets, LPBYTE end)
{
    NTSTATUS st = 0;
    if (!src || !dst || !offsets || !end || (uintptr_t)end < (uintptr_t)dst) return end;
    for (size_t i = 0; ; i++) {
        DWORD off = 0;
        if (!tt_probe_read_range(offsets + i, sizeof(DWORD), &st) || !tt_peek_u32(offsets + i, &off)) break;
        if (off == 0xFFFFFFFFu) break;
        if ((uintptr_t)dst + off < (uintptr_t)dst) break;
        LPCWSTR s = nullptr;
        if (!tt_probe_read_range(src + i, sizeof(LPCWSTR), &st) || !tt_peek_ptr(src + i, (void **)&s)) break;
        LPWSTR *slot = (LPWSTR *)(dst + off);
        if (!tt_probe_write_range(slot, sizeof(LPWSTR), &st)) break;
        if (!s) {
            if (!tt_poke(slot, (LPWSTR)nullptr)) break;
        } else {
            tt_wstr staged;
            size_t bytes = 0;
            if (!read_wstr_opt(s, staged) || staged.size() == SIZE_MAX ||
                !tt::checked_mul<size_t>(staged.size() + 1, sizeof(WCHAR), &bytes)) break;
            if ((uintptr_t)end < bytes) break;
            LPBYTE new_end = end - bytes;
            if ((uintptr_t)new_end < (uintptr_t)dst || (uintptr_t)new_end < (uintptr_t)slot + sizeof(LPWSTR)) break;
            if (!tt_probe_write_range(new_end, bytes, &st) || !tt_poke_copy(new_end, staged.c_str(), bytes)) break;
            if (!tt_poke(slot, (LPWSTR)new_end)) break;
            end = new_end;
        }
    }
    return end;
}
static WINAPI BOOL spl_MarshallDownStructure(LPBYTE st_ptr, const DWORD *offsets, DWORD cb_size, DWORD flag)
{
    (void)flag;
    NTSTATUS st = 0;
    if (!st_ptr || !offsets) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    uintptr_t base = (uintptr_t)st_ptr;
    if (base + cb_size < base) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    for (size_t i = 0; ; i++) {
        DWORD off = 0;
        if (!tt_probe_read_range(offsets + i, sizeof(DWORD), &st) || !tt_peek_u32(offsets + i, &off)) return FALSE;
        if (off == 0xFFFFFFFFu) return TRUE;
        if (off > cb_size || cb_size - off < sizeof(uintptr_t)) {
            tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
        }
        uintptr_t *slot = (uintptr_t *)(st_ptr + off);
        void *vp = nullptr;
        if (!tt_probe_write_range(slot, sizeof(uintptr_t), &st) || !tt_peek_ptr(slot, &vp)) return FALSE;
        uintptr_t v = (uintptr_t)vp;
        if (v > base && v - base < cb_size && !tt_poke(slot, (uintptr_t)(v - base))) return FALSE;
    }
}
static WINAPI BOOL spl_MarshallUpStructure(DWORD cb_size, LPBYTE st_ptr, const DWORD *offsets, DWORD struct_size, DWORD flag)
{
    (void)struct_size; (void)flag;
    NTSTATUS st = 0;
    if (!st_ptr || !offsets) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    uintptr_t base = (uintptr_t)st_ptr;
    if (base + cb_size < base) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    for (size_t i = 0; ; i++) {
        DWORD off = 0;
        if (!tt_probe_read_range(offsets + i, sizeof(DWORD), &st) || !tt_peek_u32(offsets + i, &off)) return FALSE;
        if (off == 0xFFFFFFFFu) return TRUE;
        if (off > cb_size || cb_size - off < sizeof(uintptr_t)) {
            tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
        }
        uintptr_t *slot = (uintptr_t *)(st_ptr + off);
        void *vp = nullptr;
        if (!tt_probe_write_range(slot, sizeof(uintptr_t), &st) || !tt_peek_ptr(slot, &vp)) return FALSE;
        uintptr_t v = (uintptr_t)vp;
        if (v && v < cb_size && !tt_poke(slot, (uintptr_t)(v + base))) return FALSE;
    }
}
static WINAPI DWORD spl_FormatPrinterForRegistryKey(LPCWSTR src, LPWSTR dst, DWORD cch)
{
    NTSTATUS st = 0;
    size_t dst_bytes = 0;
    tt_wstr staged;
    if (!src || !dst || !cch || !read_wstr_opt(src, staged) ||
        !tt::checked_mul<size_t>(cch, sizeof(WCHAR), &dst_bytes) ||
        !tt_probe_write_range(dst, dst_bytes, &st))
        return ERR_INVALID_PARAM_;
    if (staged.size() >= cch) return ERR_INSUFF_BUF_;
    for (WCHAR &ch : staged) if (ch == '\\') ch = (WCHAR)',';
    if (!tt_poke_copy(dst, staged.c_str(), (staged.size() + 1) * sizeof(WCHAR))) return ERR_INVALID_USER_BUF_;
    return ERR_SUCCESS_;
}
static WINAPI DWORD spl_FormatRegistryKeyForPrinter(LPCWSTR src, LPWSTR dst, DWORD cch)
{
    NTSTATUS st = 0;
    size_t dst_bytes = 0;
    tt_wstr staged;
    if (!src || !dst || !cch || !read_wstr_opt(src, staged) ||
        !tt::checked_mul<size_t>(cch, sizeof(WCHAR), &dst_bytes) ||
        !tt_probe_write_range(dst, dst_bytes, &st))
        return ERR_INVALID_PARAM_;
    if (staged.size() >= cch) return ERR_INSUFF_BUF_;
    for (WCHAR &ch : staged) if (ch == ',') ch = (WCHAR)'\\';
    if (!tt_poke_copy(dst, staged.c_str(), (staged.size() + 1) * sizeof(WCHAR))) return ERR_INVALID_USER_BUF_;
    return ERR_SUCCESS_;
}
static WINAPI void *spl_RouterAllocPrinterNotifyInfo(DWORD count)
{
    size_t extra = 0;
    if (count > 1 && !tt::checked_mul<size_t>((size_t)(count - 1), sizeof(printer_notify_info_data_), &extra)) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_);
        return nullptr;
    }
    size_t sz = 0;
    if (!tt::checked_add<size_t>(sizeof(printer_notify_info_), extra, &sz)) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_);
        return nullptr;
    }
    printer_notify_info_ *info = (printer_notify_info_ *)tt_heap_alloc(sz, true);
    if (!info) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_);
        return nullptr;
    }
    info->Version = 2; info->Flags = 0; info->Count = 0;
    bool inserted = false;
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        if (s.notify_info_caps.find(info) != s.notify_info_caps.end() ||
            try_tree_insert_probe(s.notify_info_caps)) {
            s.notify_info_caps[info] = count;
            inserted = true;
        }
    }
    if (!inserted) {
        tt_heap_free(info);
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_);
        return nullptr;
    }
    return info;
}
static WINAPI BOOL spl_RouterFreePrinterNotifyInfo(void *info)
{
    return tt_FreePrinterNotifyInfo(info);
}
static WINAPI BOOL spl_AppendPrinterNotifyInfoData(void *pInfo, const void *pData, DWORD flags)
{
    (void)flags;
    NTSTATUS st = 0;
    printer_notify_info_data_ tmp = {};
    if (!pInfo || !pData || !tt_probe_write_range(pInfo, sizeof(printer_notify_info_), &st) ||
        !tt_probe_read_range(pData, sizeof(printer_notify_info_data_), &st) ||
        !tt_peek_copy(&tmp, pData, sizeof(tmp))) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    DWORD cap = 0;
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        auto it = s.notify_info_caps.find(pInfo);
        if (it == s.notify_info_caps.end()) {
            tt_set_last_error(ERR_INVALID_PARAM_);
            return FALSE;
        }
        cap = it->second;
    }
    printer_notify_info_ *info = (printer_notify_info_ *)pInfo;
    DWORD cur_cnt = 0;
    if (!tt_peek_u32(&info->Count, &cur_cnt)) {
        tt_set_last_error(ERR_INVALID_USER_BUF_);
        return FALSE;
    }
    if (cur_cnt >= cap) {
        tt_set_last_error(ERR_INSUFF_BUF_);
        return FALSE;
    }
    size_t off = 0;
    if (!tt::checked_mul<size_t>(cur_cnt, sizeof(printer_notify_info_data_), &off) ||
        !tt_probe_write_range((BYTE *)&info->aData[0] + off, sizeof(printer_notify_info_data_), &st) ||
        !tt_poke_copy((BYTE *)&info->aData[0] + off, &tmp, sizeof(tmp)) ||
        !tt_poke(&info->Count, cur_cnt + 1)) {
        tt_set_last_error(ERR_INVALID_USER_BUF_);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL spl_IsNamedPipeRpcCall(void) { return FALSE; }
static WINAPI HANDLE spl_LoadDriver(LPCWSTR file) { return (HANDLE)spl_load_driver(file); }
static WINAPI HANDLE spl_LoadDriverFiletoConvertDevmode(LPCWSTR file) { return (HANDLE)spl_load_driver(file); }
static WINAPI BOOL spl_UnloadDriver(HANDLE h) { return spl_refcnt_unload_driver((HMODULE)h, FALSE); }
static WINAPI BOOL spl_UnloadDriverFile(HANDLE h) { return spl_refcnt_unload_driver((HMODULE)h, FALSE); }
static WINAPI BOOL spl_SplDriverUnloadComplete(LPCWSTR driver_file)
{
    tt_wstr df;
    if (!read_wstr_nonempty(driver_file, df)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    tt_wstr key = lower_w(df);
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        if (!s.unloaded_drivers.count(key)) {
            if (!try_tree_insert_probe(s.unloaded_drivers, wstr_alloc_bytes(key))) {
                tt_set_last_error(ERR_NOT_ENOUGH_MEM_);
                return FALSE;
            }
            s.unloaded_drivers.insert(std::move(key));
        }
    }
    tt_ext_notify_printer_change(nullptr, 0x04000000u /* PRINTER_CHANGE_DELETE_PRINTER_DRIVER */);
    tt_set_last_error(ERR_SUCCESS_);
    return TRUE;
}
static WINAPI BOOL spl_SplStartPhase2Init(void) { ensure_spooler_defaults(); return TRUE; }
/* the calling user's HKEY_CURRENT_USER as a key of its own (RegCloseKey); NULL with the registry's error */
static WINAPI HANDLE spl_GetClientUserHandle(DWORD access)
{
    typedef LONG (WINAPI *rocu_t)(DWORD, HANDLE *);
    static void *slot_;
    auto rocu = (rocu_t)tt_cached_builtin(&slot_, "advapi32", "RegOpenCurrentUser");
    HANDLE key = nullptr;
    LONG e = rocu ? rocu(access, &key) : (LONG)ERR_NOT_SUPPORTED_;
    if (e) { tt_set_last_error((DWORD)e); return nullptr; }
    return key;
}
static WINAPI void *spl_DbgGetPointers(void) { return nullptr; }
static DWORD g_spl_alloc_fail_count = 0;
static WINAPI BOOL spl_SetAllocFailCount(HANDLE h, DWORD num_alloc, DWORD fail_count, DWORD flags, DWORD reserved)
{
    (void)num_alloc;
    if (!tt_ws_is_valid_handle(h, nullptr, nullptr, nullptr)) return FALSE;
    if (reserved != 0 || (flags & ~0x3u) != 0) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    __atomic_store_n(&g_spl_alloc_fail_count, fail_count, __ATOMIC_RELEASE);
    return TRUE;
}
extern int tt_dbg_vsnprintf(char *buf, size_t size, const char *fmt, const void *args);
#if TT_64
static WINAPI char *spl_pszDbgAllocMsgA(const char *fmt, ...)
#else
static __attribute__((cdecl)) char *spl_pszDbgAllocMsgA(const char *fmt, ...)
#endif
{
    if (!fmt) { tt_set_last_error(ERR_INVALID_PARAM_); return nullptr; }
    char buf[2048] = {};
    tt_va_list ap;
    tt_va_start(ap, fmt);
    int r = tt_dbg_vsnprintf(buf, sizeof(buf) - 1, fmt, (const void *)ap);
    tt_va_end(ap);
    if (r == -3 || r == -2) { tt_set_last_error(ERR_INVALID_PARAM_); return nullptr; }
    size_t len = (r < 0) ? (sizeof(buf) - 1) : (size_t)r;
    buf[len] = '\0';
    char *out = (char *)tt_DllAllocSplMem((DWORD)(len + 1));
    if (!out) return nullptr;
    memcpy(out, buf, len + 1);
    return out;
}
#if TT_64
static WINAPI void spl_vDbgLogError(UINT status, const char *fmt, ...)
#else
static __attribute__((cdecl)) void spl_vDbgLogError(UINT status, const char *fmt, ...)
#endif
{
    if (!fmt) return;
    char buf[1024] = {};
    tt_va_list ap;
    tt_va_start(ap, fmt);
    int r = tt_dbg_vsnprintf(buf, sizeof(buf) - 1, fmt, (const void *)ap);
    tt_va_end(ap);
    if (r == -3 || r == -2) return;
    size_t len = (r < 0) ? (sizeof(buf) - 1) : (size_t)r;
    buf[len] = '\0';
    TT_TRACE("spoolss[0x%08x]: %s\n", (unsigned)status, buf);
}

static WINAPI BOOL spl_CallDrvDevModeConversion(LPCWSTR driver, LPCWSTR printer, void *in_dm, void **out_dm, DWORD *out_sz, DWORD req_ver, DWORD flags)
{
    (void)driver; (void)req_ver; (void)flags;
    NTSTATUS st = 0;
    if (!out_dm || !out_sz || !tt_probe_write_range(out_dm, sizeof(void *), &st) ||
        !tt_probe_write_range(out_sz, sizeof(DWORD), &st) ||
        !tt_poke(out_dm, (void *)nullptr) || !tt_poke(out_sz, (DWORD)0)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    tt_wstr prn = read_str_arg(printer, true);
    tt_devmodew dm = {};
    if (!prn.empty() && tt_ext_default_devmode(prn, &dm)) {
        /* loaded printer default */
    } else {
        tt_printer_desc pd = {};
        pd.name = prn.empty() ? w_of(u"Microsoft Print to PDF") : prn;
        tt_ws_default_devmode(pd, &dm);
    }
    if (in_dm) {
        bool is_wide = false;
        WORD spec_w = 0, size_w = 0, spec_a = 0, size_a = 0;
        if (tt_probe_read_range(in_dm, offsetof(tt_devmodew, dmFields) + 4, &st) &&
            tt_peek_u16((const uint8_t *)in_dm + offsetof(tt_devmodew, dmSpecVersion), &spec_w) &&
            tt_peek_u16((const uint8_t *)in_dm + offsetof(tt_devmodew, dmSize), &size_w)) {
            if ((spec_w == 0x0401 || spec_w == 0x0400 || spec_w == 0x0320) && size_w >= 124 && size_w <= sizeof(tt_devmodew))
                is_wide = true;
        }
        if (!is_wide && tt_probe_read_range(in_dm, offsetof(tt_devmodea, dmFields) + 4, &st)) {
            if (!tt_peek_u16((const uint8_t *)in_dm + offsetof(tt_devmodea, dmSpecVersion), &spec_a) ||
                !tt_peek_u16((const uint8_t *)in_dm + offsetof(tt_devmodea, dmSize), &size_a) ||
                !(spec_a == 0x0401 || spec_a == 0x0400 || spec_a == 0x0320) || size_a < 40) {
                tt_set_last_error(ERR_INVALID_PARAM_);
                return FALSE;
            }
        }
        tt_devmodew parsed = {};
        if (!read_devmode_safe(in_dm, is_wide, &parsed)) {
            tt_set_last_error(ERR_INVALID_PARAM_);
            return FALSE;
        }
        if (parsed.dmDeviceName[0]) memcpy(dm.dmDeviceName, parsed.dmDeviceName, sizeof(dm.dmDeviceName));
        dm.dmFields |= parsed.dmFields;
        if (parsed.dmFields & 0x00000001u) dm.dmOrientation = parsed.dmOrientation;
        if (parsed.dmFields & 0x00000002u) dm.dmPaperSize = parsed.dmPaperSize;
        if (parsed.dmFields & 0x00000004u) dm.dmPaperLength = parsed.dmPaperLength;
        if (parsed.dmFields & 0x00000008u) dm.dmPaperWidth = parsed.dmPaperWidth;
        if (parsed.dmFields & 0x00000010u) dm.dmScale = parsed.dmScale;
        if (parsed.dmFields & 0x00000100u) dm.dmCopies = parsed.dmCopies;
        if (parsed.dmFields & 0x00000200u) dm.dmDefaultSource = parsed.dmDefaultSource;
        if (parsed.dmFields & 0x00000400u) dm.dmPrintQuality = parsed.dmPrintQuality;
        if (parsed.dmFields & 0x00000800u) dm.dmColor = parsed.dmColor;
        if (parsed.dmFields & 0x00001000u) dm.dmDuplex = parsed.dmDuplex;
        if (parsed.dmFields & 0x00002000u) dm.dmYResolution = parsed.dmYResolution;
        if (parsed.dmFields & 0x00004000u) dm.dmTTOption = parsed.dmTTOption;
        if (parsed.dmFields & 0x00008000u) dm.dmCollate = parsed.dmCollate;
        if (parsed.dmFields & 0x00010000u) memcpy(dm.dmFormName, parsed.dmFormName, sizeof(dm.dmFormName));
    }
    dm.dmSpecVersion = 0x0401;
    dm.dmSize = sizeof(tt_devmodew);
    dm.dmDriverExtra = 0;
    void *mem = tt_DllAllocSplMem(sizeof(tt_devmodew));
    if (!mem) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE; }
    memcpy(mem, &dm, sizeof(tt_devmodew));
    if (!tt_poke(out_sz, (DWORD)sizeof(tt_devmodew)) || !tt_poke(out_dm, mem)) {
        (void)tt_poke(out_sz, (DWORD)0);
        (void)tt_poke(out_dm, (void *)nullptr);
        tt_DllFreeSplMem(mem);
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    tt_set_last_error(ERR_SUCCESS_);
    return TRUE;
}
static WINAPI DWORD spl_CallRouterFindFirstPrinterChangeNotification(HANDLE h, DWORD flags, DWORD opts, HANDLE notify, void *opts_ptr)
{
    (void)opts;
    bool is_srv = false;
    tt_printer_desc d;
    if (!tt_ws_is_valid_handle(h, &is_srv, &d, nullptr)) return ERR_INVALID_HANDLE_;
    if (!notify || notify == INVALID_HANDLE_VALUE) {
        tt_set_last_error(ERR_INVALID_HANDLE_);
        return ERR_INVALID_HANDLE_;
    }
    if (!flags && !opts_ptr) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return ERR_INVALID_PARAM_;
    }
    if (opts_ptr) {
        NTSTATUS st = 0;
        DWORD ver = 0;
        if (!tt_probe_read_range(opts_ptr, sizeof(DWORD) * 3, &st) || !tt_peek_u32(opts_ptr, &ver) || ver != 2) {
            tt_set_last_error(ERR_INVALID_PARAM_);
            return ERR_INVALID_PARAM_;
        }
    }
    DWORD mask = flags ? flags : 0xFFFFFFFFu;
    notify_entry ne{ notify, tt::handle(notify, TT_OBJ_EVENT), d.name, is_srv, mask, 0 };
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        bool found = false;
        for (auto &n : s.notifies) {
            if (n.event == notify) {
                if (ne.ev_obj) {
                    n.ev_obj = std::move(ne.ev_obj);
                    n.printer = std::move(ne.printer);
                    n.is_server = is_srv;
                    n.watch_flags = mask;
                    n.pending_changes = 0;
                } else {
                    n.watch_flags = mask;
                }
                found = true;
                break;
            }
        }
        if (!found && ne.ev_obj) {
            if (!tt::try_vec_grow(s.notifies, s.notifies.size() + 1)) {
                tt_set_last_error(ERR_NOT_ENOUGH_MEM_);
                return ERR_NOT_ENOUGH_MEM_;
            }
            s.notifies.push_back(std::move(ne));
        }
    }
    tt_set_last_error(ERR_SUCCESS_);
    return ERR_SUCCESS_;
}
static WINAPI BOOL spl_ClusterSplClose(HANDLE h) { return h ? TRUE : (tt_set_last_error(ERR_INVALID_HANDLE_), FALSE); }
static WINAPI BOOL spl_ClusterSplIsAlive(HANDLE h) { return h ? TRUE : (tt_set_last_error(ERR_INVALID_HANDLE_), FALSE); }
static WINAPI BOOL spl_ClusterSplOpen(LPCWSTR srv, LPCWSTR res, HANDLE *ph, LPCWSTR name, LPCWSTR addr)
{
    (void)srv; (void)res; (void)name; (void)addr;
    NTSTATUS st = 0;
    if (!ph || !tt_probe_write_range(ph, sizeof(HANDLE), &st) || !tt_poke(ph, (HANDLE)nullptr)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    tt_set_last_error(ERR_NOT_SUPPORTED_); return FALSE;
}
static WINAPI HANDLE spl_CreatePrinterIC(HANDLE h, void *dm)
{
    (void)dm;
    if (!h) { tt_set_last_error(ERR_INVALID_HANDLE_); return nullptr; }
    return (HANDLE)(ULONG_PTR)0x50494301u;
}
static WINAPI BOOL spl_DeletePrinterIC(HANDLE hic)
{
    if (!hic) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    return TRUE;
}
static WINAPI BOOL spl_PlayGdiScriptOnPrinterIC(HANDLE hic, LPBYTE in_buf, DWORD cb_in, LPBYTE out_buf, DWORD cb_out, DWORD ul)
{
    (void)in_buf; (void)cb_in; (void)out_buf; (void)cb_out; (void)ul;
    if (!hic) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    tt_set_last_error(ERR_NOT_SUPPORTED_); return FALSE;
}
static WINAPI BOOL spl_GetJobAttributes(LPWSTR prn, void *dm, void *attr)
{
    (void)prn;
    struct ATTRIBUTE_INFO_3_ {
        DWORD dwJobNumberOfPagesPerSide;
        DWORD dwDrvNumberOfPagesPerSide;
        DWORD dwNupBorderFlags;
        DWORD dwJobPageOrderFlags;
        DWORD dwDrvPageOrderFlags;
        DWORD dwJobNumberOfCopies;
        DWORD dwDrvNumberOfCopies;
        DWORD dwColorOptimization;
        short dmPrintQuality;
        short dmYResolution;
    };
    static_assert(sizeof(ATTRIBUTE_INFO_3_) == 36, "ATTRIBUTE_INFO_3");
    NTSTATUS st = 0;
    if (!attr || !tt_probe_write_range(attr, sizeof(ATTRIBUTE_INFO_3_), &st)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    ATTRIBUTE_INFO_3_ info = {};
    info.dwJobNumberOfPagesPerSide = 1;
    info.dwDrvNumberOfPagesPerSide = 1;
    info.dwJobNumberOfCopies = 1;
    info.dwDrvNumberOfCopies = 1;
    info.dmPrintQuality = 600;
    info.dmYResolution = 600;
    tt_devmodew parsed = {};
    if (dm && read_devmode_safe(dm, true, &parsed)) {
        if ((parsed.dmFields & 0x00000100u /* DM_COPIES */) && parsed.dmCopies > 0) {
            info.dwJobNumberOfCopies = (DWORD)parsed.dmCopies;
            info.dwDrvNumberOfCopies = (DWORD)parsed.dmCopies;
        }
        if ((parsed.dmFields & 0x00000800u /* DM_COLOR */) && parsed.dmColor == 2)
            info.dwColorOptimization = 1;
        if (parsed.dmFields & 0x00000400u /* DM_PRINTQUALITY */)
            info.dmPrintQuality = parsed.dmPrintQuality;
        if (parsed.dmFields & 0x00002000u /* DM_YRESOLUTION */)
            info.dmYResolution = parsed.dmYResolution;
    }
    if (!tt_poke_copy(attr, &info, sizeof(info))) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    tt_set_last_error(ERR_SUCCESS_);
    return TRUE;
}
static WINAPI BOOL spl_GetNetworkId(HKEY key, LPWSTR out_id)
{
    (void)key;
    NTSTATUS st = 0;
    WCHAR nul = 0;
    if (!out_id || !tt_probe_write_range(out_id, sizeof(WCHAR), &st) || !tt_poke_copy(out_id, &nul, sizeof(WCHAR))) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL spl_PartialReplyPrinterChangeNotification(HANDLE h, void *info)
{
    (void)info;
    return h ? TRUE : (tt_set_last_error(ERR_INVALID_HANDLE_), FALSE);
}
static WINAPI void spl_PrinterHandleRundown(HANDLE h) { if (h) spl_ClosePrinter(h); }
static WINAPI BOOL spl_ProvidorFindClosePrinterChangeNotification(HANDLE h)
{
    return tt_FindClosePrinterChangeNotification(h);
}
static WINAPI BOOL spl_ProvidorFindFirstPrinterChangeNotification(HANDLE h, DWORD flags, DWORD opts, HANDLE notify, void *opts_ptr, void *pv)
{
    (void)flags; (void)opts; (void)notify; (void)opts_ptr; (void)pv;
    return h ? TRUE : (tt_set_last_error(ERR_INVALID_HANDLE_), FALSE);
}
static WINAPI BOOL spl_RemoteFindFirstPrinterChangeNotification(HANDLE h, DWORD flags, DWORD opts, LPWSTR local, DWORD prn_local, DWORD cb_buf, LPBYTE buf)
{
    (void)h; (void)flags; (void)opts; (void)local; (void)prn_local; (void)cb_buf; (void)buf;
    tt_set_last_error(ERR_NOT_SUPPORTED_); return FALSE;
}
static WINAPI BOOL spl_ReplyClosePrinter(HANDLE h) { return h ? TRUE : (tt_set_last_error(ERR_INVALID_HANDLE_), FALSE); }
static WINAPI BOOL spl_ReplyOpenPrinter(LPWSTR name, HANDLE *ph, DWORD type, DWORD cb_buf, LPBYTE buf)
{
    (void)name; (void)type; (void)cb_buf; (void)buf;
    NTSTATUS st = 0;
    if (!ph || !tt_probe_write_range(ph, sizeof(HANDLE), &st) || !tt_poke(ph, (HANDLE)nullptr)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    tt_set_last_error(ERR_NOT_SUPPORTED_); return FALSE;
}
static WINAPI BOOL spl_ReplyPrinterChangeNotification(HANDLE h, DWORD flags, LPDWORD res, void *info)
{
    (void)flags; (void)info;
    NTSTATUS st = 0;
    if (res && tt_probe_write_range(res, sizeof(DWORD), &st)) (void)tt_poke(res, (DWORD)0);
    return h ? TRUE : (tt_set_last_error(ERR_INVALID_HANDLE_), FALSE);
}
static WINAPI BOOL spl_RouterFindFirstPrinterChangeNotification(HANDLE h, DWORD flags, DWORD opts, HANDLE notify, void *opts_ptr, void *pv)
{
    (void)flags; (void)opts; (void)notify; (void)opts_ptr; (void)pv;
    return h ? TRUE : (tt_set_last_error(ERR_INVALID_HANDLE_), FALSE);
}
static WINAPI BOOL spl_RouterFindNextPrinterChangeNotification(HANDLE h, DWORD flags, LPDWORD change, void *opts_ptr, void **info)
{
    (void)flags; (void)opts_ptr;
    NTSTATUS st = 0;
    if (change && tt_probe_write_range(change, sizeof(DWORD), &st)) (void)tt_poke(change, (DWORD)0);
    if (info && tt_probe_write_range(info, sizeof(void *), &st)) (void)tt_poke(info, (void *)nullptr);
    return h ? TRUE : (tt_set_last_error(ERR_INVALID_HANDLE_), FALSE);
}
static WINAPI BOOL spl_RouterRefreshPrinterChangeNotification(HANDLE h, DWORD color, void *opts_ptr, void **info)
{
    (void)color; (void)opts_ptr;
    NTSTATUS st = 0;
    if (info && tt_probe_write_range(info, sizeof(void *), &st)) (void)tt_poke(info, (void *)nullptr);
    return h ? TRUE : (tt_set_last_error(ERR_INVALID_HANDLE_), FALSE);
}
static WINAPI BOOL spl_RouterReplyPrinter(HANDLE h, DWORD notify, DWORD cb_buf, LPBYTE buf, DWORD color, DWORD flags)
{
    (void)notify; (void)cb_buf; (void)buf; (void)color; (void)flags;
    return h ? TRUE : (tt_set_last_error(ERR_INVALID_HANDLE_), FALSE);
}
static WINAPI BOOL spl_SplCloseSpoolFileHandle(HANDLE h)
{
    if (!h) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    UI("kernel32", CloseHandle, BOOL (WINAPI *)(HANDLE));
    return CloseHandle_ ? CloseHandle_(h) : TRUE;
}
static WINAPI HANDLE spl_SplCommitSpoolData(HANDLE hp, HANDLE hsf, DWORD cb_commit, DWORD lvl, LPBYTE info, DWORD cb_info, DWORD flags)
{
    (void)cb_commit; (void)lvl; (void)info; (void)cb_info; (void)flags;
    if (!hp || !hsf) { tt_set_last_error(ERR_INVALID_HANDLE_); return nullptr; }
    return hsf;
}
static WINAPI BOOL spl_SplGetSpoolFileInfo(HANDLE hp, HANDLE hproc, DWORD lvl, LPBYTE info, DWORD cb_info, LPDWORD need)
{
    (void)hproc; (void)lvl; (void)info; (void)cb_info;
    NTSTATUS st = 0;
    if (need && tt_probe_write_range(need, sizeof(DWORD), &st)) (void)tt_poke(need, (DWORD)0);
    tt_set_last_error(hp ? ERR_NOT_SUPPORTED_ : ERR_INVALID_HANDLE_);
    return FALSE;
}
static WINAPI BOOL spl_SplProcessPnPEvent(DWORD ev_type, DWORD cb_data, LPBYTE data)
{
    if (ev_type == 0) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    NTSTATUS st = 0;
    if (cb_data && (!data || !tt_probe_read_range(data, cb_data, &st))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    ensure_spooler_defaults();
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        s.pnp_generation++;
    }
    tt_ext_notify_printer_change(nullptr, 0x00000001u | 0x00000002u /* PRINTER_CHANGE_ADD_PRINTER | SET_PRINTER */);
    tt_set_last_error(ERR_SUCCESS_);
    return TRUE;
}
static WINAPI BOOL spl_SplReadPrinter(HANDLE h, LPBYTE *buf, DWORD cb)
{
    (void)cb;
    NTSTATUS st = 0;
    if (!h) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    if (!buf || !tt_probe_write_range(buf, sizeof(LPBYTE), &st) || !tt_poke(buf, (LPBYTE)nullptr)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    tt_set_last_error(ERR_NOT_SUPPORTED_); return FALSE;
}
static WINAPI HANDLE spl_SplRegisterForDeviceEvents(HANDLE h, void *guid, void *cb)
{
    (void)guid; (void)cb;
    if (!h) { tt_set_last_error(ERR_INVALID_HANDLE_); return nullptr; }
    return (HANDLE)(ULONG_PTR)0x53444501u;
}
static WINAPI BOOL spl_SplUnregisterForDeviceEvents(HANDLE h)
{
    return h ? TRUE : (tt_set_last_error(ERR_INVALID_HANDLE_), FALSE);
}
static WINAPI BOOL spl_SpoolerFindClosePrinterChangeNotification(HANDLE h)
{
    return tt_FindClosePrinterChangeNotification(h);
}
static WINAPI BOOL spl_SpoolerFindFirstPrinterChangeNotification(HANDLE h, DWORD flags, DWORD opts, HANDLE notify, void *opts_ptr, void *pv, LPDWORD color, void *cond)
{
    (void)flags; (void)opts; (void)notify; (void)opts_ptr; (void)pv; (void)cond;
    NTSTATUS st = 0;
    if (color && tt_probe_write_range(color, sizeof(DWORD), &st)) (void)tt_poke(color, (DWORD)0);
    return h ? TRUE : (tt_set_last_error(ERR_INVALID_HANDLE_), FALSE);
}
static WINAPI BOOL spl_SpoolerFindNextPrinterChangeNotification(HANDLE h, LPDWORD change, void *opts_ptr, void **info)
{
    return tt_FindNextPrinterChangeNotification(h, change, opts_ptr, info);
}
static WINAPI BOOL spl_UpdateBufferSize(HANDLE h, DWORD type, LPBYTE *buf, DWORD cb_old, DWORD cb_new, LPDWORD cb_out)
{
    (void)h; (void)type;
    NTSTATUS st = 0;
    LPBYTE cur_buf = nullptr;
    if (!buf || !tt_probe_write_range(buf, sizeof(LPBYTE), &st) || !tt_peek_ptr(buf, (void **)&cur_buf)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    void *nb = spl_ReallocSplMem(cur_buf, cb_old, cb_new);
    if (!nb) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE; }
    if (!tt_poke(buf, (LPBYTE)nb)) {
        tt_DllFreeSplMem(nb);
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    if (cb_out && tt_probe_write_range(cb_out, sizeof(DWORD), &st)) (void)tt_poke(cb_out, cb_new);
    return TRUE;
}
static WINAPI DWORD spl_UpdatePrinterRegAll(HANDLE h, LPCWSTR key, LPCWSTR val, BOOL b)
{
    (void)key; (void)val; (void)b;
    return h ? ERR_SUCCESS_ : ERR_INVALID_HANDLE_;
}
static WINAPI DWORD spl_UpdatePrinterRegUser(HKEY root, LPCWSTR subkey, LPCWSTR prn, LPCWSTR val, DWORD flags)
{
    if (!root) return ERR_INVALID_HANDLE_;
    tt_wstr pname;
    if (!read_wstr_nonempty(prn, pname))
        return ERR_INVALID_PARAM_;
    tt_wstr sk;
    if (subkey) {
        if (!read_wstr_opt(subkey, sk)) return ERR_INVALID_PARAM_;
    } else {
        sk = w_of(u"User");
    }
    tt_wstr vn;
    if (val) {
        if (!read_wstr_opt(val, vn)) return ERR_INVALID_PARAM_;
    } else {
        vn = w_of(u"Flags");
    }
    reg_value rv;
    rv.type = 4 /* REG_DWORD */;
    if (!rv.set_bytes(&flags, sizeof(DWORD))) return ERR_NOT_ENOUGH_MEM_;
    tt_wstr lp = lower_w(pname), lsk = lower_w(sk), lvn = lower_w(vn);
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        if (!reg_set_locked(s, lp, lsk, sk, lvn, std::move(vn), std::move(rv)))
            return ERR_NOT_ENOUGH_MEM_;
    }
    tt_ext_notify_printer_change(pname.c_str(), 0x00000002u /* PRINTER_CHANGE_SET_PRINTER */);
    return ERR_SUCCESS_;
}
static WINAPI BOOL spl_bGetDevModePerUser(HKEY root, LPCWSTR prn, void **dm)
{
    NTSTATUS st = 0;
    if (!dm || !tt_probe_write_range(dm, sizeof(void *), &st) || !tt_poke(dm, (void *)nullptr)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    if (!root) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    tt_wstr pname;
    if (!read_wstr_nonempty(prn, pname)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    tt_wstr key = lower_w(pname);
    tt_devmodew copy = {};
    bool found = false;
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        auto it = s.user_devmodes.find(key);
        if (it != s.user_devmodes.end()) { copy = it->second; found = true; }
    }
    if (!found) { tt_set_last_error(ERR_FILE_NOT_FOUND_); return FALSE; }
    void *out = tt_DllAllocSplMem(sizeof(tt_devmodew));
    if (!out) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE; }
    memcpy(out, &copy, sizeof(copy));
    if (!tt_poke(dm, out)) {
        tt_DllFreeSplMem(out);
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL spl_bSetDevModePerUser(HKEY root, LPCWSTR prn, void *dm)
{
    if (!root) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    tt_wstr pname;
    if (!read_wstr_nonempty(prn, pname)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    tt_wstr key = lower_w(pname);
    if (!dm) {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        s.user_devmodes.erase(key);
    } else {
        tt_devmodew parsed = {};
        if (!read_devmode_safe(dm, true, &parsed)) {
            tt_set_last_error(ERR_INVALID_PARAM_);
            return FALSE;
        }
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        auto it = s.user_devmodes.find(key);
        if (it != s.user_devmodes.end()) {
            it->second = parsed;
        } else {
            if (!try_tree_insert_probe(s.user_devmodes, wstr_alloc_bytes(key))) {
                tt_set_last_error(ERR_NOT_ENOUGH_MEM_);
                return FALSE;
            }
            s.user_devmodes.emplace(std::move(key), parsed);
        }
    }
    tt_ext_notify_printer_change(pname.c_str(), 0x00000002u /* PRINTER_CHANGE_SET_PRINTER */);
    tt_set_last_error(ERR_SUCCESS_);
    return TRUE;
}

/* ================================================================== localspl extensions (+61 -> 63/63) */

static WINAPI HANDLE lspl_SplCreateSpooler(LPWSTR name, DWORD lvl, void *init, void *opts)
{
    (void)name; (void)lvl; (void)init; (void)opts;
    ensure_spooler_defaults();
    return (HANDLE)(ULONG_PTR)0x4C535001u;
}
static WINAPI BOOL lspl_SplCloseSpooler(HANDLE hs) { return hs ? TRUE : (tt_set_last_error(ERR_INVALID_HANDLE_), FALSE); }
static WINAPI BOOL lspl_SplDeleteSpooler(HANDLE hs) { return hs ? TRUE : (tt_set_last_error(ERR_INVALID_HANDLE_), FALSE); }
static WINAPI BOOL lspl_SplOpenPrinter(LPWSTR name, HANDLE *ph, void *def, HANDLE hs, void *client, DWORD flags)
{
    (void)hs; (void)client; (void)flags;
    return spl_OpenPrinterW(name, ph, def);
}
static WINAPI BOOL lspl_SplClosePrinter(HANDLE h) { return spl_ClosePrinter(h); }
static WINAPI BOOL lspl_SplResetPrinter(HANDLE h, void *def) { return tt_ResetPrinterW(h, def); }
static WINAPI HANDLE lspl_SplAddPrinter(LPWSTR name, DWORD lvl, LPBYTE prn, HANDLE hs, void *client, DWORD flags)
{
    (void)hs; (void)client; (void)flags;
    return tt_AddPrinterW(name, lvl, prn);
}
static WINAPI BOOL lspl_SplDeletePrinter(HANDLE h) { return tt_DeletePrinter(h); }
static WINAPI BOOL lspl_SplEnumPrinters(DWORD flags, LPWSTR name, DWORD lvl, LPBYTE buf, DWORD cb, LPDWORD need, LPDWORD ret, HANDLE hs)
{
    (void)hs;
    return spl_EnumPrintersW(flags, name, lvl, buf, cb, need, ret);
}
static WINAPI BOOL lspl_SplGetPrinter(HANDLE h, DWORD lvl, LPBYTE buf, DWORD cb, LPDWORD need)
{
    return spl_GetPrinterW(h, lvl, buf, cb, need);
}
static WINAPI BOOL lspl_SplSetPrinter(HANDLE h, DWORD lvl, LPBYTE buf, DWORD cmd)
{
    return tt_SetPrinterW(h, lvl, buf, cmd);
}
static WINAPI BOOL lspl_SplAddForm(HANDLE h, DWORD lvl, LPBYTE form) { return tt_AddFormW(h, lvl, form); }
static WINAPI BOOL lspl_SplDeleteForm(HANDLE h, LPWSTR name) { return tt_DeleteFormW(h, name); }
static WINAPI BOOL lspl_SplEnumForms(HANDLE h, DWORD lvl, LPBYTE buf, DWORD cb, LPDWORD need, LPDWORD ret)
{
    return spl_EnumFormsW(h, lvl, buf, cb, need, ret);
}
static WINAPI BOOL lspl_SplGetForm(HANDLE h, LPWSTR name, DWORD lvl, LPBYTE buf, DWORD cb, LPDWORD need)
{
    return spl_GetFormW(h, name, lvl, buf, cb, need);
}
static WINAPI BOOL lspl_SplSetForm(HANDLE h, LPWSTR name, DWORD lvl, LPBYTE form) { return tt_SetFormW(h, name, lvl, form); }
static WINAPI BOOL lspl_SplAddMonitor(LPWSTR name, DWORD lvl, LPBYTE mon, HANDLE hs) { (void)hs; return tt_AddMonitorW(name, lvl, mon); }
static WINAPI BOOL lspl_SplDeleteMonitor(LPWSTR name, LPWSTR env, LPWSTR mon, HANDLE hs) { (void)hs; return tt_DeleteMonitorW(name, env, mon); }
static WINAPI BOOL lspl_SplEnumMonitors(LPWSTR name, DWORD lvl, LPBYTE buf, DWORD cb, LPDWORD need, LPDWORD ret, HANDLE hs)
{
    (void)hs;
    return tt_EnumMonitorsW(name, lvl, buf, cb, need, ret);
}
static WINAPI BOOL lspl_SplMonitorIsInstalled(LPWSTR mon_name)
{
    if (!mon_name) return FALSE;
    tt_wstr target = read_str_arg(mon_name, true);
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    s.init_defaults_locked();
    for (const auto &m : s.monitors) if (tt_ws_same_name(m.name, target.c_str())) return TRUE;
    return FALSE;
}
static WINAPI BOOL lspl_SplAddPort(LPWSTR name, HWND hwnd, LPWSTR mon) { return tt_AddPortW(name, hwnd, mon); }
static WINAPI BOOL lspl_SplAddPortEx(LPWSTR name, DWORD lvl, LPBYTE buf, LPWSTR mon, HANDLE hs) { (void)hs; return tt_AddPortExW(name, lvl, buf, mon); }
static WINAPI BOOL lspl_SplDeletePort(LPWSTR name, HWND hwnd, LPWSTR port) { return tt_DeletePortW(name, hwnd, port); }
static WINAPI BOOL lspl_SplEnumPorts(LPWSTR name, DWORD lvl, LPBYTE buf, DWORD cb, LPDWORD need, LPDWORD ret, HANDLE hs)
{
    (void)hs;
    return tt_EnumPortsW(name, lvl, buf, cb, need, ret);
}
static WINAPI BOOL lspl_SplReenumeratePorts(HANDLE hs)
{
    if (!hs || hs == INVALID_HANDLE_VALUE) {
        tt_set_last_error(ERR_INVALID_HANDLE_);
        return FALSE;
    }
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        s.init_defaults_locked();
    }
    tt_ext_notify_printer_change(nullptr, 0x00100000u /* PRINTER_CHANGE_ADD_PORT */);
    tt_set_last_error(ERR_SUCCESS_);
    return TRUE;
}
static WINAPI BOOL lspl_SplAddPrintProcessor(LPWSTR name, LPWSTR env, LPWSTR path, LPWSTR proc, HANDLE hs)
{
    (void)hs;
    return tt_AddPrintProcessorW(name, env, path, proc);
}
static WINAPI BOOL lspl_SplDeletePrintProcessor(LPWSTR name, LPWSTR env, LPWSTR proc, HANDLE hs)
{
    (void)hs;
    return tt_DeletePrintProcessorW(name, env, proc);
}
static WINAPI BOOL lspl_SplEnumPrintProcessors(LPWSTR name, LPWSTR env, DWORD lvl, LPBYTE buf, DWORD cb, LPDWORD need, LPDWORD ret, HANDLE hs)
{
    (void)hs;
    return tt_EnumPrintProcessorsW(name, env, lvl, buf, cb, need, ret);
}
static WINAPI BOOL lspl_SplEnumPrintProcessorDatatypes(LPWSTR name, LPWSTR proc, DWORD lvl, LPBYTE buf, DWORD cb, LPDWORD need, LPDWORD ret, HANDLE hs)
{
    (void)hs;
    return tt_EnumPrintProcessorDatatypesW(name, proc, lvl, buf, cb, need, ret);
}
static WINAPI BOOL lspl_SplGetPrintProcessorDirectory(LPWSTR name, LPWSTR env, DWORD lvl, LPBYTE buf, DWORD cb, LPDWORD need, HANDLE hs)
{
    (void)hs;
    return tt_GetPrintProcessorDirectoryW(name, env, lvl, buf, cb, need);
}
static WINAPI BOOL lspl_SplAddPrinterDriverEx(LPWSTR name, DWORD lvl, LPBYTE drv, DWORD flags, HANDLE hs, DWORD copy_flags)
{
    (void)hs; (void)copy_flags;
    return tt_AddPrinterDriverExW(name, lvl, drv, flags);
}
static WINAPI BOOL lspl_SplDeletePrinterDriverEx(LPWSTR name, LPWSTR env, LPWSTR drv, DWORD flags, DWORD ver, HANDLE hs)
{
    (void)hs;
    return tt_DeletePrinterDriverExW(name, env, drv, flags, ver);
}
static WINAPI BOOL lspl_SplGetPrinterDriver(HANDLE h, LPWSTR env, DWORD lvl, LPBYTE buf, DWORD cb, LPDWORD need)
{
    return spl_GetPrinterDriverW(h, env, lvl, buf, cb, need);
}
static WINAPI BOOL lspl_SplGetPrinterDriverDirectory(LPWSTR name, LPWSTR env, DWORD lvl, LPBYTE buf, DWORD cb, LPDWORD need, HANDLE hs)
{
    (void)hs;
    return tt_GetPrinterDriverDirectoryW(name, env, lvl, buf, cb, need);
}
static WINAPI BOOL lspl_SplGetPrinterDriverEx(HANDLE h, LPWSTR env, DWORD lvl, LPBYTE buf, DWORD cb, LPDWORD need,
                                              DWORD cmaj, DWORD cmin, LPDWORD smaj, LPDWORD smin)
{
    return spl_GetPrinterDriverExW(h, env, lvl, buf, cb, need, cmaj, cmin, smaj, smin);
}
static WINAPI BOOL lspl_SplGetDriverDir(LPWSTR buf, DWORD cb, HANDLE hs)
{
    (void)hs;
    DWORD need = 0;
    return get_spool_dir_impl(nullptr, nullptr, 1, (LPBYTE)buf, cb, &need, u"DRIVERS", true, false);
}
static WINAPI DWORD lspl_SplGetPrinterData(HANDLE h, LPWSTR val, LPDWORD type, LPBYTE data, DWORD cb, LPDWORD need)
{
    return tt_GetPrinterDataW(h, val, type, data, cb, need);
}
static WINAPI DWORD lspl_SplSetPrinterData(HANDLE h, LPWSTR val, DWORD type, LPBYTE data, DWORD cb)
{
    return tt_SetPrinterDataW(h, val, type, data, cb);
}
static WINAPI DWORD lspl_SplGetPrinterDataEx(HANDLE h, LPCWSTR key, LPCWSTR val, LPDWORD type, LPBYTE data, DWORD cb, LPDWORD need)
{
    return tt_GetPrinterDataExW(h, key, val, type, data, cb, need);
}
static WINAPI DWORD lspl_SplSetPrinterDataEx(HANDLE h, LPCWSTR key, LPCWSTR val, DWORD type, LPBYTE data, DWORD cb)
{
    return tt_SetPrinterDataExW(h, key, val, type, data, cb);
}
static WINAPI DWORD lspl_SplEnumPrinterDataEx(HANDLE h, LPCWSTR key, LPBYTE vals, DWORD cb, LPDWORD need, LPDWORD ret)
{
    return tt_EnumPrinterDataExW(h, key, vals, cb, need, ret);
}
static WINAPI DWORD lspl_SplEnumPrinterKey(HANDLE h, LPCWSTR key, LPWSTR subkey, DWORD cb, LPDWORD need)
{
    return tt_EnumPrinterKeyW(h, key, subkey, cb, need);
}
static WINAPI DWORD lspl_SplDeletePrinterKey(HANDLE h, LPCWSTR key)
{
    return spl_DeletePrinterKeyW(h, key);
}
static WINAPI BOOL lspl_SplGetPrinterExtra(HANDLE h, void **extra)
{
    NTSTATUS st = 0;
    if (!h) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    if (!extra || !tt_probe_write_range(extra, sizeof(void *), &st) || !tt_poke(extra, (void *)nullptr)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL lspl_SplSetPrinterExtra(HANDLE h, void *extra)
{
    (void)extra;
    return h ? TRUE : (tt_set_last_error(ERR_INVALID_HANDLE_), FALSE);
}
static WINAPI BOOL lspl_SplGetPrinterExtraEx(HANDLE h, void **extra) { return lspl_SplGetPrinterExtra(h, extra); }
static WINAPI BOOL lspl_SplSetPrinterExtraEx(HANDLE h, void *extra) { return lspl_SplSetPrinterExtra(h, extra); }
static WINAPI BOOL lspl_SplXcvData(HANDLE h, LPCWSTR name, LPBYTE inb, DWORD cbin, LPBYTE outb, DWORD cbout, LPDWORD need, LPDWORD status)
{
    return tt_XcvDataW(h, name, inb, cbin, outb, cbout, need, status);
}
static WINAPI void lspl_SplBroadcastChange(HANDLE h, DWORD msg, WPARAM wp, LPARAM lp)
{
    tt_printer_desc d;
    bool is_srv = false;
    if (h && tt_ws_is_valid_handle(h, &is_srv, &d, nullptr))
        tt_ext_notify_printer_change(is_srv ? nullptr : d.name.c_str(), 0x00000002u /* PRINTER_CHANGE_SET_PRINTER */);
    if (msg != 0) {
        typedef BOOL (WINAPI *snm_t)(HWND, UINT, WPARAM, LPARAM);
        static void *slot_;
        auto pSnm = (snm_t)tt_cached_builtin(&slot_, "user32", "SendNotifyMessageW");
        if (pSnm) pSnm((HWND)(ULONG_PTR)0xFFFFu /* HWND_BROADCAST */, (UINT)msg, wp, lp);
    }
}
static WINAPI void lspl_SplConfigChange(HANDLE h, DWORD flags)
{
    bool is_srv = false;
    tt_printer_desc d;
    if (!tt_ws_is_valid_handle(h, &is_srv, &d, nullptr)) return;
    tt_ext_notify_printer_change(is_srv ? nullptr : d.name.c_str(), flags ? flags : 0x00000002u /* PRINTER_CHANGE_SET_PRINTER */);
}
static WINAPI BOOL lspl_SplCopyFileEvent(HANDLE h, LPCWSTR key, DWORD ev) { (void)key; (void)ev; return h ? TRUE : FALSE; }
static WINAPI BOOL lspl_SplCopyNumberOfFiles(DWORD cnt, LPCWSTR *files, LPCWSTR src, LPCWSTR dst)
{
    if (cnt == 0) { tt_set_last_error(ERR_SUCCESS_); return TRUE; }
    if (!files || !non_empty_wstr(src) || !non_empty_wstr(dst)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    NTSTATUS st = 0;
    size_t arr_bytes = 0;
    if (!tt::checked_mul<size_t>(cnt, sizeof(LPCWSTR), &arr_bytes) ||
        !tt_probe_read_range(files, arr_bytes, &st)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    tt_wstr sdir = read_str_arg(src, true), ddir = read_str_arg(dst, true);
    if (sdir.empty() || ddir.empty()) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    if (sdir.back() != '\\' && sdir.back() != '/') sdir.push_back('\\');
    if (ddir.back() != '\\' && ddir.back() != '/') ddir.push_back('\\');
    for (DWORD i = 0; i < cnt; i++) {
        LPCWSTR fname = nullptr;
        tt_wstr wfname;
        if (!tt_peek_ptr(files + i, (void **)&fname) || !read_wstr_nonempty(fname, wfname)) {
            tt_set_last_error(ERR_INVALID_PARAM_);
            return FALSE;
        }
        tt_wstr sp = sdir + wfname;
        tt_wstr dp = ddir + wfname;
        if (!tt_copy_file_over(sp.c_str(), dp.c_str(), FALSE)) return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL lspl_SplDriverEvent(LPWSTR name, int ev, DWORD flags, LPARAM lp)
{
    (void)flags; (void)lp;
    tt_wstr pname;
    if (!read_wstr_nonempty(name, pname) || ev <= 0) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    DWORD chg = 0x00000002u /* PRINTER_CHANGE_SET_PRINTER */;
    if (ev == 1 || ev == 3) chg = 0x00000001u /* PRINTER_CHANGE_ADD_PRINTER */;
    else if (ev == 2 || ev == 4) chg = 0x00000004u /* PRINTER_CHANGE_DELETE_PRINTER */;
    tt_ext_notify_printer_change(pname.c_str(), chg);
    tt_set_last_error(ERR_SUCCESS_);
    return TRUE;
}
static WINAPI HMODULE lspl_SplLoadLibraryTheCopyFileModule(LPCWSTR dll) { return spl_load_driver(dll); }
static WINAPI void lspl_PrintProcLogEvent(DWORD type, DWORD id, LPCWSTR s1, LPCWSTR s2)
{
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        s.logged_events++;
    }
    if (__builtin_expect(tt_debug, 0)) {
        tt_wstr w1 = read_str_arg(s1, true);
        tt_wstr w2 = read_str_arg(s2, true);
        std::string a1 = tt_ws_to_acp(w1);
        std::string a2 = tt_ws_to_acp(w2);
        TT_TRACE("localspl: PrintProcLogEvent type=%u id=0x%x s1='%s' s2='%s'\n",
                 (unsigned)type, (unsigned)id, a1.c_str(), a2.c_str());
    }
}

/* ================================================================== printui extensions (+20 -> 21/21) */

static WINAPI BOOL pui_ConstructPrinterFriendlyName(LPCWSTR prn_name, LPWSTR buf, LPDWORD pcch)
{
    NTSTATUS st = 0;
    tt_wstr staged;
    DWORD cap = 0;
    if (!prn_name || !read_wstr_opt(prn_name, staged) ||
        !pcch || !tt_probe_write_range(pcch, sizeof(DWORD), &st) || !tt_peek_u32(pcch, &cap)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    if (staged.size() >= (size_t)UINT32_MAX) { tt_set_last_error(ERR_NOT_ENOUGH_MEM_); return FALSE; }
    size_t len = staged.size() + 1;
    if (!tt_poke(pcch, (DWORD)len)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    if (!buf || cap < len) { tt_set_last_error(ERR_INSUFF_BUF_); return FALSE; }
    size_t bytes = 0;
    if (!tt::checked_mul<size_t>(len, sizeof(WCHAR), &bytes) ||
        !tt_probe_write_range(buf, bytes, &st) ||
        !tt_poke_copy(buf, staged.c_str(), bytes)) {
        tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL pui_ConnectToPrinterPropertyPage(HWND hwnd, DWORD flags)
{
    if (flags & ~0xFFFFu) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    if (hwnd) {
        typedef BOOL (WINAPI *iw_t)(HWND);
        static void *slot_;
        auto pIw = (iw_t)tt_cached_builtin(&slot_, "user32", "IsWindow");
        if (pIw && !pIw(hwnd)) {
            tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
            return FALSE;
        }
    }
    tt_set_last_error(ERR_CANCELLED_);
    return FALSE;
}
static WINAPI LONG pui_DocumentPropertiesWrap(HWND hwnd, HANDLE h, LPWSTR dev, void *dm_out, void *dm_in, DWORD mode)
{
    auto fn = (LONG (WINAPI *)(HWND, HANDLE, LPWSTR, void *, void *, DWORD))WS_API("winspool.drv", "DocumentPropertiesW");
    return fn ? fn(hwnd, h, dev, dm_out, dm_in, mode) : -1;
}
static WINAPI DWORD pui_PnPInterface(DWORD cmd, void *ctx)
{
    NTSTATUS st = 0;
    if (cmd == 0 || !ctx || !tt_probe_read_range(ctx, sizeof(DWORD), &st))
        return ERR_INVALID_PARAM_;
    ensure_spooler_defaults();
    return ERR_NOT_SUPPORTED_;
}
static WINAPI BOOL pui_PrintNotifyTray_Init(void) { return TRUE; }
static WINAPI BOOL pui_PrintNotifyTray_Exit(void) { return TRUE; }
static WINAPI BOOL pui_PrinterPropPageProvider(void *info, void *add_fn, LPARAM lp)
{
    (void)lp;
    struct sp_psp_req_ { DWORD cbSize; DWORD PageRequested; HANDLE DeviceInfoSet; void *DeviceInfoData; };
    NTSTATUS st = 0;
    sp_psp_req_ req = {};
    if (!info || !tt_probe_read_range(info, sizeof(sp_psp_req_), &st) || !tt_peek_copy(&req, info, sizeof(req))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    if (!add_fn || !tt_mem_readable(add_fn, 1)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    if (req.cbSize < sizeof(sp_psp_req_) || req.PageRequested != 1 /* SPPSR_ENUM_ADV_DEVICE_PROPERTIES */) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    tt_set_last_error(ERR_SUCCESS_);
    return TRUE;
}
static WINAPI HRESULT pui_RegisterPrintNotify(LPCWSTR prn, void *guid, void *cb, void *filter, void *opts, HANDLE *ph)
{
    (void)prn; (void)guid; (void)cb; (void)filter; (void)opts;
    NTSTATUS st = 0;
    if (ph && tt_probe_write_range(ph, sizeof(HANDLE), &st)) (void)tt_poke(ph, (HANDLE)nullptr);
    return SPL_E_NOTIMPL_;
}
static WINAPI HRESULT pui_UnregisterPrintNotify(HANDLE h) { return h ? SPL_S_OK_ : (HRESULT)0x80070057u; }
[[gnu::noinline]] static WINAPI INT pui_ShowErrorMessageHR(HINSTANCE hinst, HWND hwnd, LPCWSTR title, LPCWSTR msg, HRESULT hr, UINT type)
{
    (void)hinst;
    if (hwnd) {
        typedef BOOL (WINAPI *iw_t)(HWND);
        static void *slot_;
        auto pIw = (iw_t)tt_cached_builtin(&slot_, "user32", "IsWindow");
        if (pIw && !pIw(hwnd)) {
            tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
            return 0;
        }
    }
    tt_wstr wt, wm;
    if ((title && !read_wstr_opt(title, wt)) ||
        (msg && !read_wstr_opt(msg, wm))) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return 0;
    }
    if (__builtin_expect(tt_debug, 0)) {
        std::string at = title ? tt_ws_to_acp(wt) : std::string();
        std::string am = msg ? tt_ws_to_acp(wm) : std::string();
        TT_TRACE("printui: ShowErrorMessageHR hr=0x%08x title='%s' msg='%s'\n", (unsigned)hr, at.c_str(), am.c_str());
    }
    return (INT)ws_default_msgbox_result(type);
}
static WINAPI INT pui_ShowErrorMessageSC(HINSTANCE hinst, HWND hwnd, LPCWSTR title, LPCWSTR msg, DWORD sc, UINT type)
{
    HRESULT hr = sc ? (HRESULT)(0x80070000u | (sc & 0xFFFFu)) : 0;
    return pui_ShowErrorMessageHR(hinst, hwnd, title, msg, hr, type);
}
static WINAPI BOOL pui_bFolderEnumPrinters(HANDLE hfolder, DWORD lvl, LPBYTE buf, DWORD cb, LPDWORD need, LPDWORD ret)
{
    (void)hfolder;
    return spl_EnumPrintersW(2 /* PRINTER_ENUM_LOCAL */, nullptr, lvl, buf, cb, need, ret);
}
static WINAPI BOOL pui_bFolderGetPrinter(HANDLE hfolder, LPCWSTR name, DWORD lvl, LPBYTE buf, DWORD cb, LPDWORD need)
{
    (void)hfolder;
    if (!name) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    tt::GuestScratch<HANDLE> hp_sc;
    if (!hp_sc) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return FALSE; }
    *hp_sc.get() = nullptr;
    if (!spl_OpenPrinterW((LPWSTR)name, hp_sc.get(), nullptr) || !*hp_sc.get()) return FALSE;
    HANDLE hp = *hp_sc.get();
    BOOL ok = spl_GetPrinterW(hp, lvl, buf, cb, need);
    DWORD e = tt_get_last_error();
    spl_ClosePrinter(hp);
    if (!ok) tt_set_last_error(e);
    return ok;
}
static WINAPI BOOL pui_bFolderRefresh(HANDLE hfolder, BOOL *updated)
{
    (void)hfolder;
    NTSTATUS st = 0;
    if (updated && tt_probe_write_range(updated, sizeof(BOOL), &st)) (void)tt_poke(updated, (BOOL)FALSE);
    return TRUE;
}
static WINAPI BOOL pui_bPrinterSetup(HWND hwnd, UINT action, UINT cch, LPWSTR name, UINT *out_cch, LPCWSTR server)
{
    NTSTATUS st = 0;
    if (action == 0) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    if (hwnd) {
        typedef BOOL (WINAPI *iw_t)(HWND);
        static void *slot_;
        auto pIw = (iw_t)tt_cached_builtin(&slot_, "user32", "IsWindow");
        if (pIw && !pIw(hwnd)) {
            tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
            return FALSE;
        }
    }
    if (!is_local_server(server)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    if (out_cch && !tt_probe_write_range(out_cch, sizeof(UINT), &st)) {
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    if (cch > 0) {
        size_t bytes = 0;
        if (!name || !tt::checked_mul<size_t>(cch, sizeof(WCHAR), &bytes) ||
            !tt_probe_write_range(name, bytes, &st)) {
            tt_set_last_error(ERR_INVALID_USER_BUF_);
            return FALSE;
        }
    }
    if (action == 3 /* MSP_REMOVEPRINTER */ && name) {
        size_t nlen = 0, nbytes = 0;
        if (!tt_peek_len(name, &nlen) || nlen == 0 ||
            nlen == SIZE_MAX || !tt::checked_mul<size_t>(nlen + 1, sizeof(WCHAR), &nbytes)) {
            tt_set_last_error(ERR_INVALID_PARAM_);
            return FALSE;
        }
        WCHAR *name_g = (WCHAR *)tt_heap_alloc(nbytes, false);
        tt::GuestScratch<HANDLE> hp_sc;
        if (!name_g || !hp_sc) {
            if (name_g) tt_heap_free(name_g);
            tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */);
            return FALSE;
        }
        if (!tt_peek_copy(name_g, name, nlen * sizeof(WCHAR))) {
            tt_heap_free(name_g);
            tt_set_last_error(ERR_INVALID_PARAM_);
            return FALSE;
        }
        name_g[nlen] = 0;
        *hp_sc.get() = nullptr;
        BOOL opened = spl_OpenPrinterW(name_g, hp_sc.get(), nullptr);
        DWORD open_err = tt_get_last_error();
        tt_heap_free(name_g);
        if (!opened || !*hp_sc.get()) { tt_set_last_error(open_err); return FALSE; }
        HANDLE hp = *hp_sc.get();
        BOOL ok = tt_DeletePrinter(hp);
        DWORD e = tt_get_last_error();
        spl_ClosePrinter(hp);
        if (!ok) tt_set_last_error(e);
        else if (out_cch && !tt_poke(out_cch, (UINT)0)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
        return ok;
    }
    if (out_cch) (void)tt_poke(out_cch, (UINT)0);
    tt_set_last_error(ERR_CANCELLED_);
    return FALSE;
}
/* the printer windows SHInvokePrinterCommand's PRINTACTION_* open on Windows (shell32 calls these); Titania keeps
 * them in shell32, so these hand the action back. A failure is in the last error (an unknown printer:
 * ERROR_INVALID_PRINTER_NAME; no queue window or server sheet yet: ERROR_NOT_SUPPORTED). */
static void pui_printer_action(HWND hwnd, UINT action, LPCWSTR prn)
{
    typedef BOOL (WINAPI *ipc_t)(HWND, UINT, LPCWSTR, LPCWSTR, BOOL);
    static void *slot_;
    auto ipc = (ipc_t)tt_cached_builtin(&slot_, "shell32", "SHInvokePrinterCommandW");
    if (!ipc) { tt_set_last_error(ERR_NOT_SUPPORTED_); return; }
    ipc(hwnd, action, prn, nullptr, TRUE);
}
static WINAPI void pui_vDocumentDefaults(HWND hwnd, LPCWSTR prn, INT cmd, LPARAM lp) { (void)cmd; (void)lp; pui_printer_action(hwnd, 6 /* PRINTACTION_DOCUMENTDEFAULTS */, prn); }
static WINAPI void pui_vPrinterPropPages(HWND hwnd, LPCWSTR prn, INT cmd, LPARAM lp) { (void)cmd; (void)lp; pui_printer_action(hwnd, 1 /* PRINTACTION_PROPERTIES */, prn); }
static WINAPI void pui_vQueueCreate(HWND hwnd, LPCWSTR prn, INT cmd, LPARAM lp) { (void)cmd; (void)lp; pui_printer_action(hwnd, 0 /* PRINTACTION_OPEN */, prn); }
static WINAPI void pui_vServerPropPages(HWND hwnd, LPCWSTR srv, INT cmd, LPARAM lp) { (void)cmd; (void)lp; pui_printer_action(hwnd, 7 /* PRINTACTION_SERVERPROPERTIES */, srv); }

/* ================================================================== Win26100 winspool.drv extended exports */

struct ws_filetime_ { DWORD dwLowDateTime; DWORD dwHighDateTime; };
struct ws_guid_ { DWORD d1; WORD d2, d3; BYTE d4[8]; };
static_assert(sizeof(ws_guid_) == 16, "GUID must be 16 bytes");

static WINAPI LONG tt_AdvancedSetupDialog(HWND hwnd, HANDLE hinst, void *dm_in, void *dm_out)
{
    (void)hwnd; (void)hinst;
    NTSTATUS st = 0;
    if (dm_in && !tt_probe_read_range(dm_in, offsetof(tt_devmodea, dmFields) + 4, &st)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return -1;
    }
    if (dm_out && !tt_probe_write_range(dm_out, offsetof(tt_devmodea, dmFields) + 4, &st)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return -1;
    }
    if (dm_in && dm_out) {
        WORD sz = 0;
        if (!tt_peek_u16((const uint8_t *)dm_in + offsetof(tt_devmodea, dmSize), &sz)) {
            tt_set_last_error(ERR_INVALID_PARAM_); return -1;
        }
        if (sz > sizeof(tt_devmodea)) sz = sizeof(tt_devmodea);
        if (sz >= offsetof(tt_devmodea, dmFields) + 4 &&
            tt_probe_read_range(dm_in, sz, &st) && tt_probe_write_range(dm_out, sz, &st)) {
            tt_devmodea tmp = {};
            if (!tt_peek_copy(&tmp, dm_in, sz) || !tt_poke_copy(dm_out, &tmp, sz)) {
                tt_set_last_error(ERR_INVALID_PARAM_); return -1;
            }
        }
    }
    return 1 /* IDOK */;
}

/* Win3.x printer setup: the printer's properties dialog, whose OK stores its default DEVMODE (ExtDeviceMode with
 * DM_PROMPT | DM_UPDATE). A failure is in the last error. */
static WINAPI void tt_DeviceMode(HWND hwnd, HANDLE hmod, LPSTR dev, LPSTR port)
{
    (void)hmod; (void)port;
    auto open = (BOOL (WINAPI *)(LPSTR, HANDLE *, void *))WS_API("winspool.drv", "OpenPrinterA");
    if (!dev) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return; }   /* not the print server */
    tt::GuestScratch<HANDLE> hp_sc;
    if (!hp_sc) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return; }
    *hp_sc.get() = nullptr;
    if (!open || !open(dev, hp_sc.get(), nullptr) || !*hp_sc.get()) return;
    HANDLE hp = *hp_sc.get();
    BOOL ok = tt_PrinterProperties(hwnd, hp);
    DWORD e = tt_get_last_error();
    spl_ClosePrinter(hp);
    if (!ok) tt_set_last_error(e);
}

static WINAPI BOOL tt_AddPrinterConnection2W(HWND hwnd, LPCWSTR name, DWORD level, void *info)
{
    (void)hwnd;
    if (!non_empty_wstr(name)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    if (level != 1) { tt_set_last_error(ERR_INVALID_LEVEL_); return FALSE; }
    NTSTATUS st = 0;
    if (!info || !tt_probe_read_range(info, sizeof(DWORD) * 2, &st)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    return tt_AddPrinterConnectionW((LPWSTR)name);
}
static WINAPI BOOL tt_AddPrinterConnection2A(HWND hwnd, LPCSTR name, DWORD level, void *info)
{
    tt_wstr w = read_str_arg(name, false);
    return tt_AddPrinterConnection2W(hwnd, name ? w.c_str() : nullptr, level, info);
}

static WINAPI BOOL tt_CloseSpoolFileHandle(HANDLE hp, HANDLE hsf)
{
    if (!tt_ws_is_valid_handle(hp, nullptr, nullptr, nullptr)) return FALSE;
    return spl_SplCloseSpoolFileHandle(hsf);
}

static WINAPI HANDLE tt_CommitSpoolData(HANDLE hp, HANDLE hsf, DWORD cb_commit)
{
    (void)cb_commit;
    if (!tt_ws_is_valid_handle(hp, nullptr, nullptr, nullptr)) return INVALID_HANDLE_VALUE;
    if (!hsf || hsf == INVALID_HANDLE_VALUE) { tt_set_last_error(ERR_INVALID_HANDLE_); return INVALID_HANDLE_VALUE; }
    return hsf;
}

static WINAPI BOOL tt_ConvertAnsiDevModeToUnicodeDevmode(const void *ansi_dm, void *uni_dm, DWORD uni_sz, DWORD reserved)
{
    (void)reserved;
    NTSTATUS st = 0;
    if (!ansi_dm || !uni_dm) {
        ULONG_PTR info[2] = { ansi_dm ? 1u : 0u, 0 };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    if (uni_sz < sizeof(tt_devmodew)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    if (!tt_probe_read_range(ansi_dm, offsetof(tt_devmodea, dmFields) + 4, &st) ||
        !tt_probe_write_range(uni_dm, sizeof(tt_devmodew), &st)) {
        tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE;
    }
    tt_devmodew out = {};
    if (!read_devmode_safe(ansi_dm, false, &out)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    if (!tt_poke_copy(uni_dm, &out, sizeof(out))) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_ConvertUnicodeDevModeToAnsiDevmode(const void *uni_dm, void *ansi_dm, DWORD ansi_sz, DWORD reserved)
{
    (void)reserved;
    NTSTATUS st = 0;
    if (!uni_dm || !ansi_dm) {
        ULONG_PTR info[2] = { uni_dm ? 1u : 0u, 0 };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        tt_set_last_error(ERR_INVALID_PARAM_);
        return FALSE;
    }
    if (ansi_sz < sizeof(tt_devmodea)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    if (!tt_probe_read_range(uni_dm, offsetof(tt_devmodew, dmFields) + 4, &st) ||
        !tt_probe_write_range(ansi_dm, sizeof(tt_devmodea), &st)) {
        tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE;
    }
    tt_devmodew w = {};
    if (!read_devmode_safe(uni_dm, true, &w)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    tt_devmodea a = {};
    tt_devmode_w_to_a(&w, &a);
    if (!tt_poke_copy(ansi_dm, &a, sizeof(a))) { tt_set_last_error(ERR_INVALID_USER_BUF_); return FALSE; }
    return TRUE;
}

static WINAPI LONG tt_CorePrinterDriverInstalledW(LPCWSTR srv, LPCWSTR env, ws_guid_ drv_guid, ws_filetime_ drv_date, uint64_t drv_ver, BOOL *installed)
{
    (void)drv_guid; (void)drv_date; (void)drv_ver;
    NTSTATUS st = 0;
    if (!installed || !tt_probe_write_range(installed, sizeof(BOOL), &st) || !tt_poke(installed, (BOOL)FALSE))
        return (LONG)0x80070057; /* E_INVALIDARG */
    if (!is_local_server(srv)) return (LONG)(0x80070000u | ERR_INVALID_PRN_NAME_);
    if (!tt_ws_validate_env(env, false)) return (LONG)(0x80070000u | ERR_INVALID_ENV_);
    return 0 /* S_OK */;
}
static WINAPI LONG tt_CorePrinterDriverInstalledA(LPCSTR srv, LPCSTR env, ws_guid_ drv_guid, ws_filetime_ drv_date, uint64_t drv_ver, BOOL *installed)
{
    tt_wstr ws = read_str_arg(srv, false), we = read_str_arg(env, false);
    return tt_CorePrinterDriverInstalledW(srv ? ws.c_str() : nullptr, env ? we.c_str() : nullptr, drv_guid, drv_date, drv_ver, installed);
}

struct PrintPropertyValue_ {
    DWORD ePropertyType;
    union alignas(8) {
        BYTE propertyByte;
        LPWSTR propertyString;
        LONG propertyInt32;
        LONGLONG propertyInt64;
        struct {
            DWORD cbBuf;
            void *pBuf;
        } propertyBlob;
    } value;
};
struct PrintNamedProperty_ {
    LPWSTR propertyName;
    PrintPropertyValue_ propertyValue;
};

static bool fill_job_prop_out(const stored_job_prop &sp, PrintPropertyValue_ &out)
{
    memset(&out, 0, sizeof(out));
    out.ePropertyType = sp.type;
    if (sp.type == 1u /* kPropertyTypeString */) {
        size_t bytes = (sp.str_val.size() + 1) * sizeof(WCHAR);
        WCHAR *p = (WCHAR *)tt_DllAllocSplMem(bytes);
        if (!p) return false;
        memcpy(p, sp.str_val.c_str(), bytes);
        out.value.propertyString = p;
    } else if (sp.type == 2u /* kPropertyTypeInt32 */) {
        out.value.propertyInt32 = (LONG)sp.num_val;
    } else if (sp.type == 3u /* kPropertyTypeInt64 */) {
        out.value.propertyInt64 = (LONGLONG)sp.num_val;
    } else if (sp.type == 4u /* kPropertyTypeByte */) {
        out.value.propertyByte = (BYTE)sp.num_val;
    } else if (sp.type == 6u || sp.type == 7u || sp.type == 10u /* DevMode / SD / Buffer */) {
        out.value.propertyBlob.cbBuf = (DWORD)sp.blob_val.size();
        if (sp.blob_val.size()) {
            void *p = tt_DllAllocSplMem(sp.blob_val.size());
            if (!p) return false;
            memcpy(p, sp.blob_val.data(), sp.blob_val.size());
            out.value.propertyBlob.pBuf = p;
        }
    } else {
        out.value.propertyInt64 = (LONGLONG)sp.num_val;
    }
    return true;
}

class PrintAsyncNotifyChannelImpl final : public tt_winspool_com::IPrintAsyncNotifyChannel_ {
    LONG refs_ = 1;
    tt_wstr printer_lower_;
    GUID schema_{};
    DWORD conv_style_ = 0;
    tt_winspool_com::IPrintAsyncNotifyCallback_ *sender_cb_ = nullptr;
    std::atomic<bool> closed_{ false };
public:
    PrintAsyncNotifyChannelImpl(tt_wstr prn_lo, GUID schema, DWORD style, tt_winspool_com::IPrintAsyncNotifyCallback_ *cb)
        : printer_lower_(std::move(prn_lo)), schema_(schema), conv_style_(style), sender_cb_(cb) {}
    ~PrintAsyncNotifyChannelImpl() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<PrintAsyncNotifyChannelImpl *>(p);
        if (!self || tt_unwind_ending) return;
        auto *cb = self->sender_cb_;
        self->sender_cb_ = nullptr;
        delete self;
        if (cb) tt::com_release_safe(cb);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        auto probe_out_ptr = [](void **p) -> bool {
            return p && tt_mem_writable(p, sizeof(*p)) && tt_probe_out_ptr_ms(p);
        };
        if (!probe_out_ptr(out))
            return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID g{};
        if (!piid || !tt_probe_read_guid_ms(piid, &g)) return E_INVALIDARG;
        if (!memcmp(&g, &IID_IUnknown, sizeof(GUID)) ||
            !memcmp(&g, &tt_winspool_com::IID_IPrintAsyncNotifyChannel_, sizeof(GUID))) {
            void *iface = static_cast<tt_winspool_com::IPrintAsyncNotifyChannel_ *>(this);
            AddRef();
            if (!tt_probe_poke_copy(out, &iface, sizeof(iface))) { Release(); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    std::vector<async_notify_reg *> snapshot_listeners()
    {
        std::vector<async_notify_reg *> list;
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        for (async_notify_reg *reg : s.async_regs) {
            bool prn_ok = reg->printer_lower.empty() || printer_lower_.empty() || reg->printer_lower == printer_lower_;
            bool sch_ok = !memcmp(&reg->schema, &schema_, sizeof(GUID));
            if (prn_ok && sch_ok) {
                if (!tt::try_vec_grow(list, list.size() + 1)) break;
                reg->addref();
                list.push_back(reg);
            }
        }
        return list;
    }
    static void drain_listeners(void *p)
    {
        if (!p || tt_unwind_ending) return;
        auto *v = static_cast<std::vector<async_notify_reg *> *>(p);
        tt::UnwindUndo again(v, drain_listeners);
        while (!v->empty()) {
            async_notify_reg *reg = v->back();
            v->pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (reg) reg->release();
        }
        again.end();
        delete v;
    }
    HRESULT WINAPI SendNotification(tt_winspool_com::IPrintAsyncNotifyDataObject_ *pData) override
    {
        if (closed_.load(std::memory_order_acquire))
            return (HRESULT)0x80040008u; /* CHANNEL_ALREADY_CLOSED */
        if (!pData || !tt_probe_com_slots(pData, { 3, 4 }, true))
            return E_INVALIDARG;
        tt::SelfPin<PrintAsyncNotifyChannelImpl> self_pin(this);
        auto *listeners = new (std::nothrow) std::vector<async_notify_reg *>(snapshot_listeners());
        if (!listeners) return E_OUTOFMEMORY;
        tt::UnwindUndo list_undo(listeners, drain_listeners);
        for (async_notify_reg *reg : *listeners) {
            if (reg->cb && tt_probe_com_slots(reg->cb, { 3 }, true)) {
                tt::AppCall app;
                reg->cb->OnEventNotify(this, pData);
            }
        }
        list_undo.end();
        drain_listeners(listeners);
        return S_OK;
    }
    HRESULT WINAPI CloseChannel(tt_winspool_com::IPrintAsyncNotifyDataObject_ *pData) override
    {
        if (pData && !tt_probe_com_slots(pData, { 3, 4 }, true))
            return E_INVALIDARG;
        if (closed_.exchange(true, std::memory_order_acq_rel))
            return (HRESULT)0x80040008u; /* CHANNEL_ALREADY_CLOSED */
        tt::SelfPin<PrintAsyncNotifyChannelImpl> self_pin(this);
        auto *listeners = new (std::nothrow) std::vector<async_notify_reg *>(snapshot_listeners());
        if (!listeners) return E_OUTOFMEMORY;
        tt::UnwindUndo list_undo(listeners, drain_listeners);
        for (async_notify_reg *reg : *listeners) {
            if (reg->cb && tt_probe_com_slots(reg->cb, { 4 }, true)) {
                tt::AppCall app;
                reg->cb->ChannelClosed(this, pData);
            }
        }
        list_undo.end();
        drain_listeners(listeners);
        return S_OK;
    }
};

static WINAPI LONG tt_CreatePrintAsyncNotifyChannel(LPCWSTR name, const ws_guid_ *type, DWORD user_filter, DWORD conv_style, void *cb, void **out_ch)
{
    (void)user_filter;
    NTSTATUS st = 0;
    if (!out_ch || !tt_probe_write_range(out_ch, sizeof(void *), &st) || !tt_poke(out_ch, (void *)nullptr)) return (LONG)0x80070057;
    GUID g{};
    if (!type || !tt_probe_read_range(type, sizeof(GUID), &st) || !tt_peek_copy(&g, type, sizeof(g))) return (LONG)0x80070057;
    if (conv_style > 1u) return (LONG)0x80070057;
    auto *cb_if = static_cast<tt_winspool_com::IPrintAsyncNotifyCallback_ *>(cb);
    if (cb_if) {
        if (!tt_probe_com_slots(cb_if, { 3, 4 }, true)) return (LONG)0x80070057;
        tt::AppCall app;
        cb_if->AddRef();
    }
    tt_wstr prn_lo = name ? lower_w(read_str_arg(name, true)) : tt_wstr{};
    auto *ch = new (std::nothrow) PrintAsyncNotifyChannelImpl(std::move(prn_lo), g, conv_style, cb_if);
    if (!ch) {
        if (cb_if) tt::com_release_safe(cb_if);
        return (LONG)0x8007000Eu; /* E_OUTOFMEMORY */
    }
    void *iface = static_cast<tt_winspool_com::IPrintAsyncNotifyChannel_ *>(ch);
    if (!tt_probe_write_range(out_ch, sizeof(void *), &st) || !tt_poke(out_ch, iface)) {
        ch->Release();
        return (LONG)0x80070057;
    }
    return 0 /* S_OK */;
}

static WINAPI DWORD tt_DeleteJobNamedProperty(HANDLE hp, DWORD job_id, LPCWSTR name)
{
    bool is_srv = false;
    tt_printer_desc d{};
    if (!tt_ws_is_valid_handle(hp, &is_srv, &d, nullptr)) return ERR_INVALID_HANDLE_;
    if (is_srv) return ERR_INVALID_PARAM_;
    if (!non_empty_wstr(name)) return ERR_INVALID_PARAM_;
    tt_wstr pname = lower_w(read_str_arg(name, true));
    std::pair<tt_wstr, DWORD> jkey{ lower_w(d.name), job_id };
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    auto it = s.job_props.find(jkey);
    if (it == s.job_props.end()) return ERR_FILE_NOT_FOUND_;
    auto pit = it->second.find(pname);
    if (pit == it->second.end()) return ERR_FILE_NOT_FOUND_;
    it->second.erase(pit);
    if (it->second.empty()) s.job_props.erase(it);
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_DeletePrinterDataA(HANDLE hp, LPSTR val_name)
{
    tt_wstr w = read_str_arg(val_name, false);
    return spl_DeletePrinterDataW(hp, val_name ? &w[0] : nullptr);
}

static WINAPI LONG tt_DeletePrinterDriverPackageW(LPCWSTR srv, LPCWSTR inf_path, LPCWSTR env)
{
    if (!non_empty_wstr(inf_path)) return (LONG)0x80070057;
    if (!is_local_server(srv)) return (LONG)(0x80070000u | ERR_INVALID_PRN_NAME_);
    if (!tt_ws_validate_env(env, false)) return (LONG)(0x80070000u | ERR_INVALID_ENV_);
    return (LONG)(0x80070000u | ERR_FILE_NOT_FOUND_);
}
static WINAPI LONG tt_DeletePrinterDriverPackageA(LPCSTR srv, LPCSTR inf_path, LPCSTR env)
{
    tt_wstr ws = read_str_arg(srv, false), wi = read_str_arg(inf_path, false), we = read_str_arg(env, false);
    return tt_DeletePrinterDriverPackageW(srv ? ws.c_str() : nullptr, inf_path ? wi.c_str() : nullptr, env ? we.c_str() : nullptr);
}

static WINAPI DWORD tt_DeletePrinterKeyA(HANDLE hp, LPCSTR key_name)
{
    tt_wstr w = read_str_arg(key_name, false);
    return spl_DeletePrinterKeyW(hp, key_name ? w.c_str() : nullptr);
}

static WINAPI BOOL tt_DevQueryPrint(HANDLE hp, void *dm, DWORD *res_id)
{
    (void)dm;
    if (!tt_ws_is_valid_handle(hp, nullptr, nullptr, nullptr)) return FALSE;
    NTSTATUS st = 0;
    if (res_id && tt_probe_write_range(res_id, sizeof(DWORD), &st)) (void)tt_poke(res_id, (DWORD)0);
    return TRUE;
}

static WINAPI BOOL tt_DevQueryPrintEx(void *dqp_info)
{
    NTSTATUS st = 0;
    if (!dqp_info || !tt_probe_read_range(dqp_info, sizeof(DWORD) * 4, &st)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    return TRUE;
}

static WINAPI LONG tt_DevicePropertySheets(void *psui_info, LPARAM lp)
{
    (void)lp;
    if (!psui_info) { tt_set_last_error(ERR_INVALID_PARAM_); return -1; }
    return 0;
}

static WINAPI int tt_DocumentEvent(HANDLE hp, HANDLE hdc, int esc, ULONG cb_in, void *in, ULONG cb_out, void *out)
{
    (void)hdc; (void)esc; (void)cb_in; (void)in; (void)cb_out; (void)out;
    if (!hp) return -1 /* DOCUMENTEVENT_FAILURE */;
    return 0 /* DOCUMENTEVENT_UNSUPPORTED */;
}

static WINAPI LONG tt_DocumentPropertySheets(void *psui_info, LPARAM lp)
{
    (void)lp;
    if (!psui_info) { tt_set_last_error(ERR_INVALID_PARAM_); return -1; }
    return 0;
}

static WINAPI void tt_FreePrintPropertyValue(void *val);

static WINAPI DWORD tt_EnumJobNamedProperties(HANDLE hp, DWORD job_id, DWORD *cnt, void **props)
{
    NTSTATUS st = 0;
    if (!cnt || !props || !tt_probe_write_range(cnt, sizeof(DWORD), &st) || !tt_probe_write_range(props, sizeof(void *), &st) ||
        !tt_poke(cnt, (DWORD)0) || !tt_poke(props, (void *)nullptr))
        return ERR_INVALID_PARAM_;
    bool is_srv = false;
    tt_printer_desc d{};
    if (!tt_ws_is_valid_handle(hp, &is_srv, &d, nullptr)) return ERR_INVALID_HANDLE_;
    if (is_srv) return ERR_INVALID_PARAM_;
    std::vector<std::shared_ptr<stored_job_prop>> snap;
    std::pair<tt_wstr, DWORD> jkey{ lower_w(d.name), job_id };
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        auto it = s.job_props.find(jkey);
        if (it != s.job_props.end()) {
            if (!tt::try_vec_grow(snap, it->second.size())) return ERR_NOT_ENOUGH_MEM_;
            for (const auto &kv : it->second) snap.push_back(kv.second);
        }
    }
    if (snap.empty()) return ERR_SUCCESS_;
    size_t arr_bytes = 0;
    if (!tt::checked_mul(snap.size(), sizeof(PrintNamedProperty_), &arr_bytes)) return ERR_NOT_ENOUGH_MEM_;
    auto *arr = (PrintNamedProperty_ *)tt_DllAllocSplMem(arr_bytes);
    if (!arr) return ERR_NOT_ENOUGH_MEM_;
    memset(arr, 0, arr_bytes);
    for (size_t i = 0; i < snap.size(); i++) {
        size_t nbytes = (snap[i]->orig_name.size() + 1) * sizeof(WCHAR);
        WCHAR *nm = (WCHAR *)tt_DllAllocSplMem(nbytes);
        if (!nm || !fill_job_prop_out(*snap[i], arr[i].propertyValue)) {
            if (nm) tt_DllFreeSplMem(nm);
            for (size_t j = 0; j < i; j++) {
                tt_DllFreeSplMem(arr[j].propertyName);
                tt_FreePrintPropertyValue(&arr[j].propertyValue);
            }
            tt_DllFreeSplMem(arr);
            return ERR_NOT_ENOUGH_MEM_;
        }
        memcpy(nm, snap[i]->orig_name.c_str(), nbytes);
        arr[i].propertyName = nm;
    }
    if (!tt_poke(cnt, (DWORD)snap.size()) || !tt_poke(props, (void *)arr)) {
        (void)tt_poke(cnt, (DWORD)0);
        for (size_t j = 0; j < snap.size(); j++) {
            tt_DllFreeSplMem(arr[j].propertyName);
            tt_FreePrintPropertyValue(&arr[j].propertyValue);
        }
        tt_DllFreeSplMem(arr);
        return ERR_INVALID_PARAM_;
    }
    return ERR_SUCCESS_;
}

static WINAPI void tt_FreePrintPropertyValue(void *val)
{
    NTSTATUS st = 0;
    PrintPropertyValue_ pv{};
    if (!val || !tt_probe_write_range(val, sizeof(PrintPropertyValue_), &st) || !tt_peek_copy(&pv, val, sizeof(pv))) return;
    if (pv.ePropertyType == 1u /* kPropertyTypeString */ && pv.value.propertyString)
        tt_DllFreeSplMem(pv.value.propertyString);
    else if ((pv.ePropertyType == 6u || pv.ePropertyType == 7u || pv.ePropertyType == 10u) && pv.value.propertyBlob.pBuf)
        tt_DllFreeSplMem(pv.value.propertyBlob.pBuf);
    (void)tt_poke_zero(val, sizeof(PrintPropertyValue_));
}

static WINAPI void tt_FreePrintNamedPropertyArray(DWORD cnt, void **props)
{
    if (!props) return;
    NTSTATUS st = 0;
    void *arr_raw = nullptr;
    if (!tt_probe_write_range(props, sizeof(void *), &st) || !tt_peek_ptr(props, &arr_raw)) return;
    auto *arr = static_cast<PrintNamedProperty_ *>(arr_raw);
    if (arr) {
        size_t bytes = 0;
        if (cnt && tt::checked_mul((size_t)cnt, sizeof(PrintNamedProperty_), &bytes) &&
            tt_probe_write_range(arr, bytes, &st)) {
            for (DWORD i = 0; i < cnt; i++) {
                void *nm = nullptr;
                if (tt_peek_ptr(&arr[i].propertyName, &nm) && nm) tt_DllFreeSplMem(nm);
                tt_FreePrintPropertyValue(&arr[i].propertyValue);
            }
        }
        tt_DllFreeSplMem(arr);
    }
    (void)tt_poke(props, (void *)nullptr);
}

static WINAPI LONG tt_GetCorePrinterDriversW(LPCWSTR srv, LPCWSTR env, LPCWSTR deps, DWORD cnt, void *out_drvs)
{
    (void)deps; (void)out_drvs;
    if (!is_local_server(srv)) return (LONG)(0x80070000u | ERR_INVALID_PRN_NAME_);
    if (!tt_ws_validate_env(env, false)) return (LONG)(0x80070000u | ERR_INVALID_ENV_);
    if (cnt && !out_drvs) return (LONG)0x80070057;
    return (LONG)(0x80070000u | ERR_FILE_NOT_FOUND_);
}
static WINAPI LONG tt_GetCorePrinterDriversA(LPCSTR srv, LPCSTR env, LPCSTR deps, DWORD cnt, void *out_drvs)
{
    tt_wstr ws = read_str_arg(srv, false), we = read_str_arg(env, false), wd = read_str_arg(deps, false);
    return tt_GetCorePrinterDriversW(srv ? ws.c_str() : nullptr, env ? we.c_str() : nullptr, deps ? wd.c_str() : nullptr, cnt, out_drvs);
}

static WINAPI DWORD tt_GetJobNamedPropertyValue(HANDLE hp, DWORD job_id, LPCWSTR name, void *val)
{
    bool is_srv = false;
    tt_printer_desc d{};
    if (!tt_ws_is_valid_handle(hp, &is_srv, &d, nullptr)) return ERR_INVALID_HANDLE_;
    if (is_srv) return ERR_INVALID_PARAM_;
    NTSTATUS st = 0;
    if (!non_empty_wstr(name) || !val || !tt_probe_write_range(val, sizeof(PrintPropertyValue_), &st))
        return ERR_INVALID_PARAM_;
    tt_wstr pname = lower_w(read_str_arg(name, true));
    std::pair<tt_wstr, DWORD> jkey{ lower_w(d.name), job_id };
    std::shared_ptr<stored_job_prop> found;
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        auto it = s.job_props.find(jkey);
        if (it != s.job_props.end()) {
            auto pit = it->second.find(pname);
            if (pit != it->second.end()) found = pit->second;
        }
    }
    if (!found) return ERR_FILE_NOT_FOUND_;
    PrintPropertyValue_ out{};
    if (!fill_job_prop_out(*found, out)) return ERR_NOT_ENOUGH_MEM_;
    if (!tt_poke_copy(val, &out, sizeof(out))) {
        if (out.ePropertyType == 1u && out.value.propertyString) tt_DllFreeSplMem(out.value.propertyString);
        else if ((out.ePropertyType == 6u || out.ePropertyType == 7u || out.ePropertyType == 10u) && out.value.propertyBlob.pBuf)
            tt_DllFreeSplMem(out.value.propertyBlob.pBuf);
        return ERR_INVALID_PARAM_;
    }
    return ERR_SUCCESS_;
}

static WINAPI BOOL tt_GetPrintExecutionData(void *data)
{
    struct print_exec_data_ { DWORD context; DWORD client_pid; };
    NTSTATUS st = 0;
    if (!data || !tt_probe_write_range(data, sizeof(print_exec_data_), &st)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    UI("kernel32", GetCurrentProcessId, DWORD (WINAPI *)(void));
    print_exec_data_ d = { 0 /* PRINT_EXECUTION_CONTEXT_APPLICATION */, GetCurrentProcessId_ ? GetCurrentProcessId_() : 0 };
    if (!tt_poke_copy(data, &d, sizeof d)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    return TRUE;
}

static WINAPI LONG tt_GetPrintOutputInfo(HWND hwnd, LPCWSTR prn, HANDLE *ph_file, LPWSTR *ppsz_out)
{
    (void)hwnd;
    NTSTATUS st = 0;
    if (ph_file && tt_probe_write_range(ph_file, sizeof(HANDLE), &st)) (void)tt_poke(ph_file, (HANDLE)nullptr);
    if (ppsz_out && tt_probe_write_range(ppsz_out, sizeof(LPWSTR), &st)) (void)tt_poke(ppsz_out, (LPWSTR)nullptr);
    if (!non_empty_wstr(prn) || !ph_file || !ppsz_out) return (LONG)0x80070057; /* E_INVALIDARG */
    return (LONG)0x80004001; /* E_NOTIMPL */
}

static WINAPI BOOL tt_GetPrinterDriver2W(HWND hwnd, HANDLE hp, LPWSTR env, DWORD lvl, LPBYTE buf, DWORD cb, LPDWORD need)
{
    (void)hwnd;
    return spl_GetPrinterDriverW(hp, env, lvl, buf, cb, need);
}
static WINAPI BOOL tt_GetPrinterDriver2A(HWND hwnd, HANDLE hp, LPSTR env, DWORD lvl, LPBYTE buf, DWORD cb, LPDWORD need)
{
    (void)hwnd;
    UI("winspool.drv", GetPrinterDriverA, BOOL (WINAPI *)(HANDLE, LPSTR, DWORD, LPBYTE, DWORD, LPDWORD));
    if (!GetPrinterDriverA_) { tt_set_last_error(ERR_NOT_SUPPORTED_); return FALSE; }
    return GetPrinterDriverA_(hp, env, lvl, buf, cb, need);
}

static WINAPI LONG tt_GetPrinterDriverPackagePathW(LPCWSTR srv, LPCWSTR env, LPCWSTR lang, LPCWSTR pkg_id, LPWSTR cab, DWORD cch, LPDWORD req)
{
    (void)lang; (void)cab; (void)cch;
    NTSTATUS st = 0;
    if (req && tt_probe_write_range(req, sizeof(DWORD), &st)) (void)tt_poke(req, (DWORD)0);
    if (!non_empty_wstr(pkg_id)) return (LONG)0x80070057;
    if (!is_local_server(srv)) return (LONG)(0x80070000u | ERR_INVALID_PRN_NAME_);
    if (!tt_ws_validate_env(env, false)) return (LONG)(0x80070000u | ERR_INVALID_ENV_);
    return (LONG)(0x80070000u | ERR_FILE_NOT_FOUND_);
}
static WINAPI LONG tt_GetPrinterDriverPackagePathA(LPCSTR srv, LPCSTR env, LPCSTR lang, LPCSTR pkg_id, LPSTR cab, DWORD cch, LPDWORD req)
{
    tt_wstr ws = read_str_arg(srv, false), we = read_str_arg(env, false), wl = read_str_arg(lang, false), wp = read_str_arg(pkg_id, false);
    (void)cab; (void)cch;
    return tt_GetPrinterDriverPackagePathW(srv ? ws.c_str() : nullptr, env ? we.c_str() : nullptr,
                                           lang ? wl.c_str() : nullptr, pkg_id ? wp.c_str() : nullptr, nullptr, 0, req);
}

static WINAPI LONG tt_InstallPrinterDriverFromPackageW(LPCWSTR srv, LPCWSTR inf_path, LPCWSTR drv_name, LPCWSTR env, DWORD flags)
{
    (void)flags;
    if (!non_empty_wstr(drv_name)) return (LONG)0x80070057;
    if (!is_local_server(srv)) return (LONG)(0x80070000u | ERR_INVALID_PRN_NAME_);
    if (!tt_ws_validate_env(env, false)) return (LONG)(0x80070000u | ERR_INVALID_ENV_);
    (void)inf_path;
    return (LONG)(0x80070000u | ERR_FILE_NOT_FOUND_);
}
static WINAPI LONG tt_InstallPrinterDriverFromPackageA(LPCSTR srv, LPCSTR inf_path, LPCSTR drv_name, LPCSTR env, DWORD flags)
{
    tt_wstr ws = read_str_arg(srv, false), wi = read_str_arg(inf_path, false), wd = read_str_arg(drv_name, false), we = read_str_arg(env, false);
    return tt_InstallPrinterDriverFromPackageW(srv ? ws.c_str() : nullptr, inf_path ? wi.c_str() : nullptr,
                                               drv_name ? wd.c_str() : nullptr, env ? we.c_str() : nullptr, flags);
}

static WINAPI DWORD tt_PrinterMessageBoxA(HANDLE hp, DWORD err, HWND hwnd, LPSTR text, LPSTR caption, DWORD type)
{
    tt_wstr wt = read_str_arg(text, false), wc = read_str_arg(caption, false);
    return spl_PrinterMessageBoxW(hp, err, hwnd, text ? &wt[0] : nullptr, caption ? &wc[0] : nullptr, type);
}

static WINAPI BOOL tt_QueryColorProfile(HANDLE hp, void *dm, ULONG mode, void *buf, ULONG *cb, DWORD *flags)
{
    (void)dm; (void)mode; (void)buf;
    NTSTATUS st = 0;
    if (cb && tt_probe_write_range(cb, sizeof(ULONG), &st)) (void)tt_poke(cb, (ULONG)0);
    if (flags && tt_probe_write_range(flags, sizeof(DWORD), &st)) (void)tt_poke(flags, (DWORD)0);
    if (!tt_ws_is_valid_handle(hp, nullptr, nullptr, nullptr)) return FALSE;
    tt_set_last_error(ERR_FILE_NOT_FOUND_);
    return FALSE;
}

static WINAPI DWORD tt_QueryRemoteFonts(HANDLE hp, void *pufi, ULONG cufi)
{
    (void)pufi; (void)cufi;
    if (!tt_ws_is_valid_handle(hp, nullptr, nullptr, nullptr)) return 0;
    return 0;
}

static WINAPI BOOL tt_QuerySpoolMode(HANDLE hp, DWORD *opts, ULONG *ver)
{
    if (!tt_ws_is_valid_handle(hp, nullptr, nullptr, nullptr)) return FALSE;
    NTSTATUS st = 0;
    if (!opts || !ver || !tt_probe_write_range(opts, sizeof(DWORD), &st) || !tt_probe_write_range(ver, sizeof(ULONG), &st) ||
        !tt_poke(opts, (DWORD)0) || !tt_poke(ver, (ULONG)0)) {
        tt_set_last_error(ERR_INVALID_PARAM_); return FALSE;
    }
    return TRUE;
}

static WINAPI LONG tt_UnRegisterForPrintAsyncNotifications(HANDLE hreg);

static WINAPI LONG tt_RegisterForPrintAsyncNotifications(LPCWSTR name, const ws_guid_ *type, DWORD user_filter, DWORD conv_style, void *cb, HANDLE *ph_notify)
{
    NTSTATUS st = 0;
    if (!ph_notify || !tt_probe_write_range(ph_notify, sizeof(HANDLE), &st) || !tt_poke(ph_notify, (HANDLE)nullptr)) return (LONG)0x80070057;
    GUID schema{};
    if (!type || !tt_probe_read_range(type, sizeof(GUID), &st) || !tt_peek_copy(&schema, type, sizeof(GUID))) return (LONG)0x80070057;
    if (conv_style > 1u) return (LONG)0x80070057;
    auto *cb_if = static_cast<tt_winspool_com::IPrintAsyncNotifyCallback_ *>(cb);
    if (!cb_if || !tt_probe_com_slots(cb_if, { 3, 4 }, true)) return (LONG)0x80070057;
    { tt::AppCall app; cb_if->AddRef(); }
    auto *reg = new (std::nothrow) async_notify_reg();
    if (!reg) { tt::com_release_safe(cb_if); return (LONG)0x8007000E; }
    reg->cb = cb_if;
    reg->printer_lower = name ? lower_w(read_str_arg(name, true)) : tt_wstr{};
    reg->schema = schema;
    reg->user_filter = user_filter;
    reg->conv_style = conv_style;
    HANDLE h = nullptr;
    bool pushed = false;
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        if (tt::try_vec_grow(s.async_regs, s.async_regs.size() + 1)) {
            h = (HANDLE)s.next_async_reg_id++;
            reg->handle = h;
            s.async_regs.push_back(reg);
            pushed = true;
        }
    }
    if (!pushed) { reg->release(); return (LONG)0x8007000E; }
    if (!tt_probe_write_range(ph_notify, sizeof(h), &st) || !tt_poke(ph_notify, h)) {
        tt_UnRegisterForPrintAsyncNotifications(h);
        return (LONG)0x80070057;
    }
    return 0 /* S_OK */;
}

static WINAPI LONG tt_ReportJobProcessingProgress(HANDLE hp, ULONG job_id, DWORD op, DWORD prog)
{
    (void)job_id; (void)op; (void)prog;
    if (!tt_ws_is_valid_handle(hp, nullptr, nullptr, nullptr)) return (LONG)(0x80070000u | ERR_INVALID_HANDLE_);
    return 0 /* S_OK */;
}

static WINAPI DWORD tt_SetJobNamedProperty(HANDLE hp, DWORD job_id, const void *prop)
{
    bool is_srv = false;
    tt_printer_desc d{};
    if (!tt_ws_is_valid_handle(hp, &is_srv, &d, nullptr)) return ERR_INVALID_HANDLE_;
    if (is_srv) return ERR_INVALID_PARAM_;
    NTSTATUS st = 0;
    PrintNamedProperty_ p{};
    if (!prop || !tt_probe_read_range(prop, sizeof(PrintNamedProperty_), &st) || !tt_peek_copy(&p, prop, sizeof(p)))
        return ERR_INVALID_PARAM_;
    tt_wstr orig_name;
    if (!read_wstr_nonempty(p.propertyName, orig_name)) return ERR_INVALID_PARAM_;
    auto sp = tt::try_make_shared<stored_job_prop>();
    if (!sp) return ERR_NOT_ENOUGH_MEM_;
    sp->orig_name = std::move(orig_name);
    sp->type = p.propertyValue.ePropertyType;
    if (sp->type == 1u /* kPropertyTypeString */) {
        if (p.propertyValue.value.propertyString) {
            size_t len = 0, bytes = 0;
            if (!tt_peek_len(p.propertyValue.value.propertyString, &len)) return ERR_INVALID_PARAM_;
            if (!tt::checked_mul(len, sizeof(WCHAR), &bytes) || !tt::try_str_reset_resize(sp->str_val, len))
                return ERR_NOT_ENOUGH_MEM_;
            if (bytes && !tt_peek_copy(&sp->str_val[0], p.propertyValue.value.propertyString, bytes))
                return ERR_INVALID_PARAM_;
        }
    } else if (sp->type == 2u) {
        sp->num_val = p.propertyValue.value.propertyInt32;
    } else if (sp->type == 3u) {
        sp->num_val = p.propertyValue.value.propertyInt64;
    } else if (sp->type == 4u) {
        sp->num_val = p.propertyValue.value.propertyByte;
    } else if (sp->type == 6u || sp->type == 7u || sp->type == 10u) {
        DWORD cb = p.propertyValue.value.propertyBlob.cbBuf;
        const void *pb = p.propertyValue.value.propertyBlob.pBuf;
        if (cb > 0) {
            if (!pb || !tt_probe_read_range(pb, cb, &st)) return ERR_INVALID_PARAM_;
            if (!sp->blob_val.resize(cb)) return ERR_NOT_ENOUGH_MEM_;
            if (!tt_peek_copy(sp->blob_val.data(), pb, cb)) return ERR_INVALID_PARAM_;
        }
    } else if (sp->type >= 1u && sp->type <= 10u) {
        sp->num_val = p.propertyValue.value.propertyInt64;
    } else {
        return ERR_INVALID_PARAM_;
    }
    tt_wstr key_name = lower_w(sp->orig_name);
    std::pair<tt_wstr, DWORD> jkey{ lower_w(d.name), job_id };
    spooler_state &s = S();
    tt::SysvScopedLock g(s.mu);
    auto oit = s.job_props.find(jkey);
    size_t need = 0;
    auto add_need = [&](size_t x) noexcept -> bool { return tt::checked_add(need, x, &need); };
    if (oit == s.job_props.end() &&
        (!add_need(sizeof(decltype(s.job_props)::value_type) + 64u) || !add_need(wstr_alloc_bytes(jkey.first))))
        return ERR_NOT_ENOUGH_MEM_;
    bool need_inner = (oit == s.job_props.end() || oit->second.find(key_name) == oit->second.end());
    if (need_inner &&
        (!add_need(sizeof(decltype(oit->second)::value_type) + 64u) || !add_need(wstr_alloc_bytes(key_name))))
        return ERR_NOT_ENOUGH_MEM_;
    if (need && !tt::try_alloc_probe(need)) return ERR_NOT_ENOUGH_MEM_;
    s.job_props[std::move(jkey)][std::move(key_name)] = std::move(sp);
    return ERR_SUCCESS_;
}

static WINAPI BOOL tt_SetPortA(LPSTR name, LPSTR port_name, DWORD lvl, LPBYTE port_info)
{
    if (name && !tt_mem_readable(name, 1)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    tt_wstr wn = read_str_arg(name, false);
    if (!is_local_server(name ? &wn[0] : nullptr)) { tt_set_last_error(ERR_INVALID_PRN_NAME_); return FALSE; }
    NTSTATUS st = 0;
    if (!port_name || !tt_probe_read_range(port_name, 1, &st)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    tt_wstr wp = read_str_arg(port_name, false);
    return set_port_impl(name ? &wn[0] : nullptr, &wp[0], lvl, port_info, false);
}

static WINAPI BOOL tt_SetSplwow64AppCompat(DWORD flags)
{
    (void)flags;
    return TRUE;
}

static WINAPI BOOL tt_SpoolerDevQueryPrintW(HANDLE hp, void *dm, DWORD *res_id, LPWSTR disp_name, DWORD cch_disp)
{
    (void)dm;
    if (!tt_ws_is_valid_handle(hp, nullptr, nullptr, nullptr)) return FALSE;
    NTSTATUS st = 0;
    if (res_id && tt_probe_write_range(res_id, sizeof(DWORD), &st)) (void)tt_poke(res_id, (DWORD)0);
    WCHAR nul = 0;
    if (disp_name && cch_disp && tt_probe_write_range(disp_name, sizeof(WCHAR), &st)) (void)tt_poke_copy(disp_name, &nul, sizeof(WCHAR));
    return TRUE;
}

static WINAPI BOOL tt_SpoolerPrinterEvent(LPWSTR prn_name, INT evt, DWORD flags, LPARAM lp, void *res)
{
    (void)evt; (void)flags; (void)lp; (void)res;
    if (!non_empty_wstr(prn_name)) { tt_set_last_error(ERR_INVALID_PARAM_); return FALSE; }
    return TRUE;
}

static WINAPI LONG tt_UnRegisterForPrintAsyncNotifications(HANDLE hreg)
{
    if (!hreg) return (LONG)0x80070057;
    async_notify_reg *dropped = nullptr;
    {
        spooler_state &s = S();
        tt::SysvScopedLock g(s.mu);
        for (size_t i = 0; i < s.async_regs.size(); i++) {
            if (s.async_regs[i]->handle == hreg) {
                dropped = s.async_regs[i];
                s.async_regs.erase(s.async_regs.begin() + (long)i);
                break;
            }
        }
    }
    if (!dropped) return (LONG)0x8004000Du /* NOT_REGISTERED */;
    dropped->release();
    return 0 /* S_OK */;
}

/* ================================================================== Export tables */

static WINAPI BOOL tt_winspool_ord_stub(void) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }

TT_EXPORTS("winspool.drv", winspool_ext,
    { "ADVANCEDSETUPDIALOG", (void *)tt_AdvancedSetupDialog },
    TT_X(AddFormA), TT_X(AddFormW),
    TT_X(AddMonitorA), TT_X(AddMonitorW),
    TT_X(AddPortA), TT_X(AddPortExA), TT_X(AddPortExW), TT_X(AddPortW),
    TT_X(AddPrintProcessorA), TT_X(AddPrintProcessorW),
    TT_X(AddPrintProvidorA), TT_X(AddPrintProvidorW),
    TT_X(AddPrinterA), TT_X(AddPrinterConnection2A), TT_X(AddPrinterConnection2W),
    TT_X(AddPrinterConnectionA), TT_X(AddPrinterConnectionW),
    TT_X(AddPrinterDriverA), TT_X(AddPrinterDriverExA), TT_X(AddPrinterDriverExW), TT_X(AddPrinterDriverW),
    TT_X(AddPrinterW), TT_X(AdvancedDocumentPropertiesA), TT_X(AdvancedSetupDialog),
    TT_X(CloseSpoolFileHandle), TT_X(CommitSpoolData),
    TT_X(ConfigurePortA), TT_X(ConfigurePortW), TT_X(ConnectToPrinterDlg),
    TT_X(ConvertAnsiDevModeToUnicodeDevmode), TT_X(ConvertUnicodeDevModeToAnsiDevmode),
    TT_X(CorePrinterDriverInstalledA), TT_X(CorePrinterDriverInstalledW),
    TT_X(CreatePrintAsyncNotifyChannel),
    { "CreatePrinterIC", (void *)spl_CreatePrinterIC },
    { "DEVICECAPABILITIES", (void *)tt_DeviceCapabilities },
    { "DEVICEMODE", (void *)tt_DeviceMode },
    TT_X(DeleteFormA), TT_X(DeleteFormW),
    TT_X(DeleteJobNamedProperty),
    TT_X(DeleteMonitorA), TT_X(DeleteMonitorW),
    TT_X(DeletePortA), TT_X(DeletePortW),
    TT_X(DeletePrintProcessorA), TT_X(DeletePrintProcessorW),
    TT_X(DeletePrintProvidorA), TT_X(DeletePrintProvidorW),
    TT_X(DeletePrinter), TT_X(DeletePrinterConnectionA), TT_X(DeletePrinterConnectionW),
    TT_X(DeletePrinterDataA), TT_X(DeletePrinterDataExA), TT_X(DeletePrinterDataExW),
    { "DeletePrinterDataW", (void *)spl_DeletePrinterDataW },
    TT_X(DeletePrinterDriverA), TT_X(DeletePrinterDriverExA), TT_X(DeletePrinterDriverExW),
    TT_X(DeletePrinterDriverPackageA), TT_X(DeletePrinterDriverPackageW), TT_X(DeletePrinterDriverW),
    { "DeletePrinterIC", (void *)spl_DeletePrinterIC },
    TT_X(DeletePrinterKeyA),
    { "DeletePrinterKeyW", (void *)spl_DeletePrinterKeyW },
    TT_X(DevQueryPrint), TT_X(DevQueryPrintEx),
    TT_X(DeviceCapabilities), TT_X(DeviceMode), TT_X(DevicePropertySheets),
    TT_X(DocumentEvent), TT_X(DocumentPropertySheets),
    { "EXTDEVICEMODE", (void *)tt_ExtDeviceMode },
    TT_X(EnumJobNamedProperties),
    TT_X(EnumJobsA), TT_X(EnumJobsW),
    TT_X(EnumMonitorsA), TT_X(EnumMonitorsW),
    TT_X(EnumPortsA), TT_X(EnumPortsW),
    TT_X(EnumPrintProcessorDatatypesA), TT_X(EnumPrintProcessorDatatypesW),
    TT_X(EnumPrintProcessorsA), TT_X(EnumPrintProcessorsW),
    TT_X(EnumPrinterDataA), TT_X(EnumPrinterDataExA), TT_X(EnumPrinterDataExW), TT_X(EnumPrinterDataW),
    TT_X(EnumPrinterDriversA), TT_X(EnumPrinterDriversW),
    TT_X(EnumPrinterKeyA), TT_X(EnumPrinterKeyW),
    TT_X(ExtDeviceMode),
    TT_X(FindClosePrinterChangeNotification), TT_X(FindFirstPrinterChangeNotification),
    TT_X(FindNextPrinterChangeNotification),
    { "FlushPrinter", (void *)spl_FlushPrinter },
    TT_X(FreePrintNamedPropertyArray), TT_X(FreePrintPropertyValue),
    TT_X(FreePrinterNotifyInfo),
    TT_X(GetCorePrinterDriversA), TT_X(GetCorePrinterDriversW),
    TT_X(GetJobA), TT_X(GetJobNamedPropertyValue), TT_X(GetJobW),
    TT_X(GetPrintExecutionData), TT_X(GetPrintOutputInfo),
    TT_X(GetPrintProcessorDirectoryA), TT_X(GetPrintProcessorDirectoryW),
    TT_X(GetPrinterDataA), TT_X(GetPrinterDataExA), TT_X(GetPrinterDataExW), TT_X(GetPrinterDataW),
    TT_X(GetPrinterDriver2A), TT_X(GetPrinterDriver2W),
    TT_X(GetPrinterDriverDirectoryA), TT_X(GetPrinterDriverDirectoryW),
    TT_X(GetPrinterDriverPackagePathA), TT_X(GetPrinterDriverPackagePathW),
    TT_X(GetSpoolFileHandle),
    TT_X(InstallPrinterDriverFromPackageA), TT_X(InstallPrinterDriverFromPackageW),
    TT_X(PerfClose), TT_X(PerfCollect), TT_X(PerfOpen),
    { "PlayGdiScriptOnPrinterIC", (void *)spl_PlayGdiScriptOnPrinterIC },
    TT_X(PrinterMessageBoxA),
    { "PrinterMessageBoxW", (void *)spl_PrinterMessageBoxW },
    TT_X(PrinterProperties),
    TT_X(QueryColorProfile), TT_X(QueryRemoteFonts), TT_X(QuerySpoolMode),
    TT_X(ReadPrinter),
    TT_X(RegisterForPrintAsyncNotifications), TT_X(ReportJobProcessingProgress),
    TT_X(ResetPrinterA), TT_X(ResetPrinterW),
    TT_X(SeekPrinter),
    { "SetAllocFailCount", (void *)spl_SetAllocFailCount },
    TT_X(SetFormA), TT_X(SetFormW),
    TT_X(SetJobA), TT_X(SetJobNamedProperty), TT_X(SetJobW),
    TT_X(SetPortA), { "SetPortW", (void *)spl_SetPortW },
    TT_X(SetPrinterA), TT_X(SetPrinterDataA), TT_X(SetPrinterDataExA), TT_X(SetPrinterDataExW), TT_X(SetPrinterDataW), TT_X(SetPrinterW),
    TT_X(SetSplwow64AppCompat),
    { "SplDriverUnloadComplete", (void *)spl_SplDriverUnloadComplete },
    TT_X(SpoolerDevQueryPrintW), TT_X(SpoolerInit), TT_X(SpoolerPrinterEvent),
    TT_X(StartDocDlgA), TT_X(StartDocDlgW),
    TT_X(UnRegisterForPrintAsyncNotifications),
    TT_X(UploadPrinterDriverPackageA), TT_X(UploadPrinterDriverPackageW),
    { "WaitForPrinterChange", (void *)spl_WaitForPrinterChange },
    TT_X(XcvDataW),
    { "#100", (void *)tt_winspool_ord_stub },
    { "#205", (void *)spl_SplReadPrinter }, { "#206", (void *)tt_winspool_ord_stub },
    { "#207", (void *)spl_AddPerMachineConnectionW }, { "#208", (void *)tt_winspool_ord_stub },
    { "#209", (void *)spl_DeletePerMachineConnectionW }, { "#210", (void *)tt_winspool_ord_stub },
    { "#211", (void *)spl_EnumPerMachineConnectionsW }, { "#212", (void *)spl_load_driver },
    { "#213", (void *)spl_refcnt_load_driver }, { "#214", (void *)spl_refcnt_unload_driver }, { "#215", (void *)spl_force_unload_driver },
    { "#216", (void *)tt_winspool_ord_stub }, { "#217", (void *)tt_winspool_ord_stub }, { "#218", (void *)tt_winspool_ord_stub },
    { "#219", (void *)tt_winspool_ord_stub }, { "#220", (void *)tt_winspool_ord_stub }, { "#221", (void *)tt_winspool_ord_stub },
    { "#222", (void *)tt_winspool_ord_stub }, { "#223", (void *)tt_winspool_ord_stub }, { "#224", (void *)tt_winspool_ord_stub },
    { "#226", (void *)tt_winspool_ord_stub }, { "#227", (void *)tt_winspool_ord_stub }, { "#228", (void *)tt_winspool_ord_stub },
    { "#229", (void *)tt_winspool_ord_stub }, { "#230", (void *)tt_winspool_ord_stub }, { "#231", (void *)tt_winspool_ord_stub },
    { "#233", (void *)tt_winspool_ord_stub }, { "#234", (void *)tt_winspool_ord_stub },
    { "#250", (void *)tt_winspool_ord_stub }, { "#251", (void *)tt_winspool_ord_stub }, { "#252", (void *)tt_winspool_ord_stub },
    { "#253", (void *)tt_winspool_ord_stub }, { "#254", (void *)tt_winspool_ord_stub }, { "#255", (void *)tt_winspool_ord_stub },
    { "#256", (void *)tt_winspool_ord_stub }, { "#257", (void *)tt_winspool_ord_stub }, { "#258", (void *)tt_winspool_ord_stub },
    { "#259", (void *)tt_winspool_ord_stub }, { "#260", (void *)tt_winspool_ord_stub }, { "#261", (void *)tt_winspool_ord_stub },
    { "#262", (void *)tt_winspool_ord_stub },
    { "#338", (void *)tt_winspool_ord_stub }, { "#339", (void *)tt_winspool_ord_stub }, { "#340", (void *)tt_winspool_ord_stub },
    { "#361", (void *)tt_winspool_ord_stub }, { "#362", (void *)tt_winspool_ord_stub }, { "#363", (void *)tt_winspool_ord_stub },
    { "#364", (void *)tt_winspool_ord_stub }, { "#365", (void *)tt_winspool_ord_stub }, { "#367", (void *)tt_winspool_ord_stub },
    { "#368", (void *)tt_winspool_ord_stub },
    { "#400", (void *)tt_winspool_ord_stub }, { "#401", (void *)tt_winspool_ord_stub }, { "#402", (void *)tt_winspool_ord_stub },
    { "#403", (void *)tt_winspool_ord_stub }, { "#404", (void *)tt_winspool_ord_stub }, { "#405", (void *)tt_winspool_ord_stub },
    { "#406", (void *)tt_winspool_ord_stub })

TT_EXPORTS("spoolss", spoolss_mod,
    { "AbortPrinter", (void *)spl_AbortPrinter },
    { "AddFormW", (void *)tt_AddFormW },
    { "AddJobW", (void *)spl_AddJobW },
    { "AddMonitorW", (void *)tt_AddMonitorW },
    { "AddPerMachineConnectionW", (void *)spl_AddPerMachineConnectionW },
    { "AddPortExW", (void *)tt_AddPortExW },
    { "AddPortW", (void *)tt_AddPortW },
    { "AddPrintProcessorW", (void *)tt_AddPrintProcessorW },
    { "AddPrintProvidorW", (void *)tt_AddPrintProvidorW },
    { "AddPrinterConnectionW", (void *)tt_AddPrinterConnectionW },
    { "AddPrinterDriverExW", (void *)tt_AddPrinterDriverExW },
    { "AddPrinterDriverW", (void *)tt_AddPrinterDriverW },
    { "AddPrinterExW", (void *)spl_AddPrinterExW },
    { "AddPrinterW", (void *)tt_AddPrinterW },
    TT_X(AllocSplStr),
    { "AppendPrinterNotifyInfoData", (void *)spl_AppendPrinterNotifyInfoData },
    TT_X(BuildOtherNamesFromMachineName),
    { "CallDrvDevModeConversion", (void *)spl_CallDrvDevModeConversion },
    { "CallRouterFindFirstPrinterChangeNotification", (void *)spl_CallRouterFindFirstPrinterChangeNotification },
    { "ClosePrinter", (void *)spl_ClosePrinter },
    { "ClusterSplClose", (void *)spl_ClusterSplClose },
    { "ClusterSplIsAlive", (void *)spl_ClusterSplIsAlive },
    { "ClusterSplOpen", (void *)spl_ClusterSplOpen },
    { "ConfigurePortW", (void *)tt_ConfigurePortW },
    { "CreatePrinterIC", (void *)spl_CreatePrinterIC },
    { "DbgGetPointers", (void *)spl_DbgGetPointers },
    { "DeleteFormW", (void *)tt_DeleteFormW },
    { "DeleteMonitorW", (void *)tt_DeleteMonitorW },
    { "DeletePerMachineConnectionW", (void *)spl_DeletePerMachineConnectionW },
    { "DeletePortW", (void *)tt_DeletePortW },
    { "DeletePrintProcessorW", (void *)tt_DeletePrintProcessorW },
    { "DeletePrintProvidorW", (void *)tt_DeletePrintProvidorW },
    { "DeletePrinter", (void *)tt_DeletePrinter },
    { "DeletePrinterConnectionW", (void *)tt_DeletePrinterConnectionW },
    { "DeletePrinterDataExW", (void *)tt_DeletePrinterDataExW },
    { "DeletePrinterDataW", (void *)spl_DeletePrinterDataW },
    { "DeletePrinterDriverExW", (void *)tt_DeletePrinterDriverExW },
    { "DeletePrinterDriverW", (void *)tt_DeletePrinterDriverW },
    { "DeletePrinterIC", (void *)spl_DeletePrinterIC },
    { "DeletePrinterKeyW", (void *)spl_DeletePrinterKeyW },
    TT_X(DllAllocSplMem),
    TT_X(DllFreeSplMem),
    TT_X(DllFreeSplStr),
    { "EndDocPrinter", (void *)spl_EndDocPrinter },
    { "EndPagePrinter", (void *)spl_EndPagePrinter },
    { "EnumFormsW", (void *)spl_EnumFormsW },
    { "EnumJobsW", (void *)tt_EnumJobsW },
    { "EnumMonitorsW", (void *)tt_EnumMonitorsW },
    { "EnumPerMachineConnectionsW", (void *)spl_EnumPerMachineConnectionsW },
    { "EnumPortsW", (void *)tt_EnumPortsW },
    { "EnumPrintProcessorDatatypesW", (void *)tt_EnumPrintProcessorDatatypesW },
    { "EnumPrintProcessorsW", (void *)tt_EnumPrintProcessorsW },
    { "EnumPrinterDataExW", (void *)tt_EnumPrinterDataExW },
    { "EnumPrinterDataW", (void *)tt_EnumPrinterDataW },
    { "EnumPrinterDriversW", (void *)tt_EnumPrinterDriversW },
    { "EnumPrinterKeyW", (void *)tt_EnumPrinterKeyW },
    { "EnumPrintersW", (void *)spl_EnumPrintersW },
    { "FindClosePrinterChangeNotification", (void *)tt_FindClosePrinterChangeNotification },
    { "FlushPrinter", (void *)spl_FlushPrinter },
    { "FormatPrinterForRegistryKey", (void *)spl_FormatPrinterForRegistryKey },
    { "FormatRegistryKeyForPrinter", (void *)spl_FormatRegistryKeyForPrinter },
    { "FreeOtherNames", (void *)spl_FreeOtherNames },
    { "GetClientUserHandle", (void *)spl_GetClientUserHandle },
    { "GetFormW", (void *)spl_GetFormW },
    { "GetJobAttributes", (void *)spl_GetJobAttributes },
    { "GetJobW", (void *)tt_GetJobW },
    { "GetNetworkId", (void *)spl_GetNetworkId },
    { "GetPrintProcessorDirectoryW", (void *)tt_GetPrintProcessorDirectoryW },
    { "GetPrinterDataExW", (void *)tt_GetPrinterDataExW },
    { "GetPrinterDataW", (void *)tt_GetPrinterDataW },
    { "GetPrinterDriverDirectoryW", (void *)spl_GetPrinterDriverDirectoryW },
    { "GetPrinterDriverExW", (void *)spl_GetPrinterDriverExW },
    { "GetPrinterDriverW", (void *)spl_GetPrinterDriverW },
    { "GetPrinterW", (void *)spl_GetPrinterW },
    TT_X(ImpersonatePrinterClient),
    TT_X(InitializeRouter),
    TT_X(IsLocalCall),
    { "IsNamedPipeRpcCall", (void *)spl_IsNamedPipeRpcCall },
    { "LoadDriver", (void *)spl_LoadDriver },
    { "LoadDriverFiletoConvertDevmode", (void *)spl_LoadDriverFiletoConvertDevmode },
    { "MIDL_user_allocate1", (void *)spl_MIDL_user_allocate1 },
    { "MIDL_user_free1", (void *)spl_MIDL_user_free1 },
    { "MarshallDownStructure", (void *)spl_MarshallDownStructure },
    { "MarshallUpStructure", (void *)spl_MarshallUpStructure },
    { "OldGetPrinterDriverW", (void *)spl_GetPrinterDriverW },
    { "OpenPrinterExW", (void *)spl_OpenPrinterExW },
    { "OpenPrinterPortW", (void *)spl_OpenPrinterPortW },
    { "OpenPrinterW", (void *)spl_OpenPrinterW },
    { "PackStrings", (void *)spl_PackStrings },
    { "PartialReplyPrinterChangeNotification", (void *)spl_PartialReplyPrinterChangeNotification },
    { "PlayGdiScriptOnPrinterIC", (void *)spl_PlayGdiScriptOnPrinterIC },
    { "PrinterHandleRundown", (void *)spl_PrinterHandleRundown },
    { "PrinterMessageBoxW", (void *)spl_PrinterMessageBoxW },
    { "ProvidorFindClosePrinterChangeNotification", (void *)spl_ProvidorFindClosePrinterChangeNotification },
    { "ProvidorFindFirstPrinterChangeNotification", (void *)spl_ProvidorFindFirstPrinterChangeNotification },
    { "ReadPrinter", (void *)tt_ReadPrinter },
    { "ReallocSplMem", (void *)spl_ReallocSplMem },
    { "ReallocSplStr", (void *)spl_ReallocSplStr },
    { "RemoteFindFirstPrinterChangeNotification", (void *)spl_RemoteFindFirstPrinterChangeNotification },
    { "ReplyClosePrinter", (void *)spl_ReplyClosePrinter },
    { "ReplyOpenPrinter", (void *)spl_ReplyOpenPrinter },
    { "ReplyPrinterChangeNotification", (void *)spl_ReplyPrinterChangeNotification },
    { "ResetPrinterW", (void *)tt_ResetPrinterW },
    TT_X(RevertToPrinterSelf),
    { "RouterAllocPrinterNotifyInfo", (void *)spl_RouterAllocPrinterNotifyInfo },
    { "RouterFindFirstPrinterChangeNotification", (void *)spl_RouterFindFirstPrinterChangeNotification },
    { "RouterFindNextPrinterChangeNotification", (void *)spl_RouterFindNextPrinterChangeNotification },
    { "RouterFreePrinterNotifyInfo", (void *)spl_RouterFreePrinterNotifyInfo },
    { "RouterRefreshPrinterChangeNotification", (void *)spl_RouterRefreshPrinterChangeNotification },
    { "RouterReplyPrinter", (void *)spl_RouterReplyPrinter },
    { "ScheduleJob", (void *)spl_ScheduleJob },
    { "SeekPrinter", (void *)tt_SeekPrinter },
    { "SetAllocFailCount", (void *)spl_SetAllocFailCount },
    { "SetFormW", (void *)tt_SetFormW },
    { "SetJobW", (void *)tt_SetJobW },
    { "SetPortW", (void *)spl_SetPortW },
    { "SetPrinterDataExW", (void *)tt_SetPrinterDataExW },
    { "SetPrinterDataW", (void *)tt_SetPrinterDataW },
    { "SetPrinterW", (void *)tt_SetPrinterW },
    { "SplCloseSpoolFileHandle", (void *)spl_SplCloseSpoolFileHandle },
    { "SplCommitSpoolData", (void *)spl_SplCommitSpoolData },
    { "SplDriverUnloadComplete", (void *)spl_SplDriverUnloadComplete },
    { "SplGetSpoolFileInfo", (void *)spl_SplGetSpoolFileInfo },
    TT_X(SplInitializeWinSpoolDrv),
    TT_X(SplIsUpgrade),
    { "SplProcessPnPEvent", (void *)spl_SplProcessPnPEvent },
    { "SplReadPrinter", (void *)spl_SplReadPrinter },
    { "SplRegisterForDeviceEvents", (void *)spl_SplRegisterForDeviceEvents },
    { "SplStartPhase2Init", (void *)spl_SplStartPhase2Init },
    { "SplUnregisterForDeviceEvents", (void *)spl_SplUnregisterForDeviceEvents },
    { "SpoolerFindClosePrinterChangeNotification", (void *)spl_SpoolerFindClosePrinterChangeNotification },
    { "SpoolerFindFirstPrinterChangeNotification", (void *)spl_SpoolerFindFirstPrinterChangeNotification },
    { "SpoolerFindNextPrinterChangeNotification", (void *)spl_SpoolerFindNextPrinterChangeNotification },
    { "SpoolerFreePrinterNotifyInfo", (void *)spl_RouterFreePrinterNotifyInfo },
    TT_X(SpoolerHasInitialized),
    { "SpoolerInit", (void *)tt_SpoolerInit },
    { "StartDocPrinterW", (void *)spl_StartDocPrinterW },
    { "StartPagePrinter", (void *)spl_StartPagePrinter },
    { "UnloadDriver", (void *)spl_UnloadDriver },
    { "UnloadDriverFile", (void *)spl_UnloadDriverFile },
    { "UpdateBufferSize", (void *)spl_UpdateBufferSize },
    { "UpdatePrinterRegAll", (void *)spl_UpdatePrinterRegAll },
    { "UpdatePrinterRegUser", (void *)spl_UpdatePrinterRegUser },
    TT_X(WaitForSpoolerInitialization),
    { "WaitForPrinterChange", (void *)spl_WaitForPrinterChange },
    { "WritePrinter", (void *)spl_WritePrinter },
    { "XcvDataW", (void *)tt_XcvDataW },
    { "bGetDevModePerUser", (void *)spl_bGetDevModePerUser },
    { "bSetDevModePerUser", (void *)spl_bSetDevModePerUser },
    { "pszDbgAllocMsgA", (void *)spl_pszDbgAllocMsgA },
    { "vDbgLogError", (void *)spl_vDbgLogError })

TT_EXPORTS("localspl", localspl_mod,
    { "ClosePrintProcessor", (void *)tt_ClosePrintProcessor },
    { "ControlPrintProcessor", (void *)tt_ControlPrintProcessor },
    { "EnumPrintProcessorDatatypesW", (void *)tt_EnumPrintProcessorDatatypesW },
    { "GetPrintProcessorCapabilities", (void *)tt_GetPrintProcessorCapabilities },
    TT_X(InitializePrintMonitor),
    TT_X(InitializePrintProvidor),
    { "OpenPrintProcessor", (void *)tt_OpenPrintProcessor },
    { "PrintDocumentOnPrintProcessor", (void *)tt_PrintDocumentOnPrintProcessor },
    { "PrintProcLogEvent", (void *)lspl_PrintProcLogEvent },
    { "SplAddForm", (void *)lspl_SplAddForm },
    { "SplAddMonitor", (void *)lspl_SplAddMonitor },
    { "SplAddPort", (void *)lspl_SplAddPort },
    { "SplAddPortEx", (void *)lspl_SplAddPortEx },
    { "SplAddPrintProcessor", (void *)lspl_SplAddPrintProcessor },
    { "SplAddPrinter", (void *)lspl_SplAddPrinter },
    { "SplAddPrinterDriverEx", (void *)lspl_SplAddPrinterDriverEx },
    { "SplBroadcastChange", (void *)lspl_SplBroadcastChange },
    { "SplClosePrinter", (void *)lspl_SplClosePrinter },
    { "SplCloseSpooler", (void *)lspl_SplCloseSpooler },
    { "SplConfigChange", (void *)lspl_SplConfigChange },
    { "SplCopyFileEvent", (void *)lspl_SplCopyFileEvent },
    { "SplCopyNumberOfFiles", (void *)lspl_SplCopyNumberOfFiles },
    { "SplCreateSpooler", (void *)lspl_SplCreateSpooler },
    { "SplDeleteForm", (void *)lspl_SplDeleteForm },
    { "SplDeleteMonitor", (void *)lspl_SplDeleteMonitor },
    { "SplDeletePort", (void *)lspl_SplDeletePort },
    { "SplDeletePrintProcessor", (void *)lspl_SplDeletePrintProcessor },
    { "SplDeletePrinter", (void *)lspl_SplDeletePrinter },
    { "SplDeletePrinterDriverEx", (void *)lspl_SplDeletePrinterDriverEx },
    { "SplDeletePrinterKey", (void *)lspl_SplDeletePrinterKey },
    { "SplDeleteSpooler", (void *)lspl_SplDeleteSpooler },
    { "SplDriverEvent", (void *)lspl_SplDriverEvent },
    { "SplEnumForms", (void *)lspl_SplEnumForms },
    { "SplEnumMonitors", (void *)lspl_SplEnumMonitors },
    { "SplEnumPorts", (void *)lspl_SplEnumPorts },
    { "SplEnumPrintProcessorDatatypes", (void *)lspl_SplEnumPrintProcessorDatatypes },
    { "SplEnumPrintProcessors", (void *)lspl_SplEnumPrintProcessors },
    { "SplEnumPrinterDataEx", (void *)lspl_SplEnumPrinterDataEx },
    { "SplEnumPrinterKey", (void *)lspl_SplEnumPrinterKey },
    { "SplEnumPrinters", (void *)lspl_SplEnumPrinters },
    { "SplGetDriverDir", (void *)lspl_SplGetDriverDir },
    { "SplGetForm", (void *)lspl_SplGetForm },
    { "SplGetPrintProcessorDirectory", (void *)lspl_SplGetPrintProcessorDirectory },
    { "SplGetPrinter", (void *)lspl_SplGetPrinter },
    { "SplGetPrinterData", (void *)lspl_SplGetPrinterData },
    { "SplGetPrinterDataEx", (void *)lspl_SplGetPrinterDataEx },
    { "SplGetPrinterDriver", (void *)lspl_SplGetPrinterDriver },
    { "SplGetPrinterDriverDirectory", (void *)lspl_SplGetPrinterDriverDirectory },
    { "SplGetPrinterDriverEx", (void *)lspl_SplGetPrinterDriverEx },
    { "SplGetPrinterExtra", (void *)lspl_SplGetPrinterExtra },
    { "SplGetPrinterExtraEx", (void *)lspl_SplGetPrinterExtraEx },
    { "SplLoadLibraryTheCopyFileModule", (void *)lspl_SplLoadLibraryTheCopyFileModule },
    { "SplMonitorIsInstalled", (void *)lspl_SplMonitorIsInstalled },
    { "SplOpenPrinter", (void *)lspl_SplOpenPrinter },
    { "SplReenumeratePorts", (void *)lspl_SplReenumeratePorts },
    { "SplResetPrinter", (void *)lspl_SplResetPrinter },
    { "SplSetForm", (void *)lspl_SplSetForm },
    { "SplSetPrinter", (void *)lspl_SplSetPrinter },
    { "SplSetPrinterData", (void *)lspl_SplSetPrinterData },
    { "SplSetPrinterDataEx", (void *)lspl_SplSetPrinterDataEx },
    { "SplSetPrinterExtra", (void *)lspl_SplSetPrinterExtra },
    { "SplSetPrinterExtraEx", (void *)lspl_SplSetPrinterExtraEx },
    { "SplXcvData", (void *)lspl_SplXcvData })

TT_EXPORTS("winprint", winprint_mod,
    TT_X(ClosePrintProcessor),
    TT_X(ControlPrintProcessor),
    { "EnumPrintProcessorDatatypesW", (void *)tt_EnumPrintProcessorDatatypesW },
    TT_X(GetPrintProcessorCapabilities),
    TT_X(OpenPrintProcessor),
    TT_X(PrintDocumentOnPrintProcessor))

TT_EXPORTS("localui", localui_mod,
    TT_X(InitializePrintMonitorUI))

TT_EXPORTS("printui", printui_mod,
    { "ConnectToPrinterDlg", (void *)tt_ConnectToPrinterDlg },
    { "ConnectToPrinterPropertyPage", (void *)pui_ConnectToPrinterPropertyPage },
    { "ConstructPrinterFriendlyName", (void *)pui_ConstructPrinterFriendlyName },
    { "DocumentPropertiesWrap", (void *)pui_DocumentPropertiesWrap },
    { "PnPInterface", (void *)pui_PnPInterface },
    { "PrintNotifyTray_Exit", (void *)pui_PrintNotifyTray_Exit },
    { "PrintNotifyTray_Init", (void *)pui_PrintNotifyTray_Init },
    TT_X(PrintUIEntryW),
    { "PrinterPropPageProvider", (void *)pui_PrinterPropPageProvider },
    { "RegisterPrintNotify", (void *)pui_RegisterPrintNotify },
    { "ShowErrorMessageHR", (void *)pui_ShowErrorMessageHR },
    { "ShowErrorMessageSC", (void *)pui_ShowErrorMessageSC },
    { "UnregisterPrintNotify", (void *)pui_UnregisterPrintNotify },
    { "bFolderEnumPrinters", (void *)pui_bFolderEnumPrinters },
    { "bFolderGetPrinter", (void *)pui_bFolderGetPrinter },
    { "bFolderRefresh", (void *)pui_bFolderRefresh },
    { "bPrinterSetup", (void *)pui_bPrinterSetup },
    { "vDocumentDefaults", (void *)pui_vDocumentDefaults },
    { "vPrinterPropPages", (void *)pui_vPrinterPropPages },
    { "vQueueCreate", (void *)pui_vQueueCreate },
    { "vServerPropPages", (void *)pui_vServerPropPages })
