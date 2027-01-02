/*
 * WMI (wbemprox): CLSID_WbemLocator -> IWbemLocator::ConnectServer -> IWbemServices with
 * ExecQuery (WQL), CreateInstanceEnum and GetObject -> IEnumWbemClassObject -> IWbemClassObject.
 *
 * Programs use WMI mostly to read hardware facts (games and anti-cheat build "hardware IDs" from
 * Win32_BaseBoard, Win32_Processor, Win32_DiskDrive, ...). The classes below are filled from
 * Linux: DMI (/sys/class/dmi/id), CPUID, /sys/block, /sys/class/net, /sys/class/drm, sysinfo.
 * DMI serials and the product UUID are readable only by root on most systems; they fall back to
 * stable values derived from /etc/machine-id, so an ID stays the same across runs of a machine.
 *
 * WQL: SELECT * | prop[, prop...] FROM class [WHERE prop = 'x' | prop = n | prop <> ... [AND ...]].
 * Unknown classes give WBEM_E_INVALID_CLASS; other namespaces than root\cimv2 (and root\wmi,
 * root\SecurityCenter2, which are empty here) give WBEM_E_INVALID_NAMESPACE.
 * Value types follow WMI: strings and uint64 as VT_BSTR, uint16 and (u)int32 as VT_I4, sint8/16 VT_I2, booleans VT_BOOL.
 */
#include "wmi_internal.h"
#define TT_BL_CACHED(dll, name) ({ static void *tt_bl_slot_ = nullptr; tt_cached_builtin(&tt_bl_slot_, "" dll, "" name); })
#include "util/c_locale.h"
#include "util/call_refs.h"
#include "util/fiber_tls.h"
#include "util/com_box.h"
#include "util/fd_io.h"
#include "util/rwlock.h"
#include "util/filetime.h"
#include "util/guest_copy.h"
#include "util/host_clock.h"
#include "util/io_threads.h"
#include "util/keep_errno.h"
#include "util/time64.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/plain_lock.h"
#include "util/proc_numbers.h"
#include "util/readlink_str.h"
#include "util/reg_list.h"
#include "util/retire_drain.h"
#include "util/stack_room.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/try_shared.h"
#include "util/tpm.h"
#include "util/win_id.h"
#include "util/sysv_lock.h"
#include "util/com_publish.h"
#include "com_server.h"
#include "proclist.h"
#include "user.h"
#include "fingerprint.h"
#include "print.h"
#include "display.h"
#include "iphlpapi_shared.h"
#include <pthread.h>
#include <signal.h>
#include <unistd.h>
#include <algorithm>
#include <cmath>
#include <new>
#include <set>
#include <deque>
#include <cpuid.h>
#include <dirent.h>
#include <fcntl.h>
#include <errno.h>
#include <locale.h>
#include <stdarg.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysinfo.h>
#include <time.h>
#include <wctype.h>
#include <memory>
#include <string>
#include <vector>
extern __thread bool tt_spawn_no_job;   /* spawn.cpp */

using namespace ttwmi;

/* ------------------------------------------------------------------ data model */

namespace {
template <class T>
__attribute__((always_inline)) static inline bool wmi_poke_ptr(T **dst, T *v)
{
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(dst), const_cast<void *>(static_cast<const void *>(v)));
}
__attribute__((always_inline)) static inline bool wmi_poke_u32(void *dst, uint32_t v)
{
    return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(dst), v);
}
static HRESULT wmi_guest_get(IWbemClassObject *obj, const char16_t *name, size_t len, VARIANT *out)
{
    struct GetBuf { VARIANT v; WCHAR name[1]; };
    auto *buf = static_cast<GetBuf *>(tt_heap_alloc(offsetof(GetBuf, name) + (len + 1) * sizeof(WCHAR), false));
    if (!buf) return E_OUTOFMEMORY;
    tt_VariantInit(&buf->v);
    memcpy(buf->name, name, len * sizeof(WCHAR));
    buf->name[len] = 0;
    tt::UnwindUndo u_buf(buf, tt_heap_free);
    HRESULT hr;
    { tt::AppCall app; hr = obj->Get(buf->name, 0, &buf->v, nullptr, nullptr); }
    *out = buf->v;
    u_buf.end();
    tt_heap_free(buf);
    return hr;
}
template <size_t N>
static HRESULT wmi_guest_get(IWbemClassObject *obj, const char16_t (&name)[N], VARIANT *out)
{
    return wmi_guest_get(obj, name, N - 1, out);
}
static HRESULT wmi_guest_get_u8(IWbemClassObject *obj, const std::string &name, VARIANT *out)
{
    struct GetBuf { VARIANT v; WCHAR name[1]; };
    GetBuf *buf = nullptr;
    {
        std::u16string pn = tt_utf8_to_u16(name);
        buf = static_cast<GetBuf *>(tt_heap_alloc(offsetof(GetBuf, name) + (pn.size() + 1) * sizeof(WCHAR), false));
        if (!buf) return E_OUTOFMEMORY;
        tt_VariantInit(&buf->v);
        memcpy(buf->name, pn.data(), pn.size() * sizeof(WCHAR));
        buf->name[pn.size()] = 0;
    }
    tt::UnwindUndo u_buf(buf, tt_heap_free);
    HRESULT hr;
    { tt::AppCall app; hr = obj->Get(buf->name, 0, &buf->v, nullptr, nullptr); }
    *out = buf->v;
    u_buf.end();
    tt_heap_free(buf);
    return hr;
}
template <size_t N>
static HRESULT wmi_guest_ctx_get(IWbemContext *ctx, const char16_t (&name)[N], VARIANT *out)
{
    struct GetBuf { VARIANT v; WCHAR name[N]; };
    auto *buf = static_cast<GetBuf *>(tt_heap_alloc(sizeof(GetBuf), false));
    if (!buf) return E_OUTOFMEMORY;
    tt_VariantInit(&buf->v);
    memcpy(buf->name, name, N * sizeof(WCHAR));
    tt::UnwindUndo u_buf(buf, tt_heap_free);
    HRESULT hr;
    { tt::AppCall app; hr = ctx->GetValue(buf->name, 0, &buf->v); }
    *out = buf->v;
    u_buf.end();
    tt_heap_free(buf);
    return hr;
}
struct VarBox {
    VARIANT v;
    VarBox() { tt_VariantInit(&v); }
    explicit VarBox(VARIANT &&own) noexcept : v(own) { tt_VariantInit(&own); }
    VarBox(const VarBox &) = delete;
    VarBox &operator=(const VarBox &) = delete;
    ~VarBox() { tt_VariantClear(&v); }
    static std::shared_ptr<const VarBox> copy_of(const VARIANT &src)
    {
        VARIANT c; tt_VariantInit(&c);
        tt_VariantCopy(&c, &src);
        auto sp = tt::try_make_shared<const VarBox>(std::move(c));
        if (!sp) tt_VariantClear(&c);
        return sp;
    }
    static std::shared_ptr<const VarBox> take(VARIANT &own)
    {
        auto sp = tt::try_make_shared<const VarBox>(std::move(own));
        if (!sp) { VARIANT tmp = own; tt_VariantInit(&own); tt_VariantClear(&tmp); }
        return sp;
    }
};
struct qual_item {
    std::string name;
    std::shared_ptr<const VarBox> val;
    LONG flavor = WBEM_FLAVOR_ORIGIN_PROPAGATED;
    qual_item() = default;
    qual_item(std::string n, const VARIANT &v, LONG fl) : name(std::move(n)), val(VarBox::copy_of(v)), flavor(fl) {}
    qual_item(std::string n, std::shared_ptr<const VarBox> v, LONG fl) : name(std::move(n)), val(std::move(v)), flavor(fl) {}
};
struct prop {
    std::string name;
    int cim;
    std::string s;
    long long n = 0;
    bool null = false;
    double d = 0.0;
    std::vector<qual_item> quals;
    LONG handle = 0;
    bool quals_init = false;
    std::vector<uint8_t> bytes;    /* CIM_UINT8 | CIM_FLAG_ARRAY */
    std::vector<int32_t> i32s;     /* CIM_UINT16 | CIM_FLAG_ARRAY, CIM_UINT32 | CIM_FLAG_ARRAY */
    std::vector<std::string> strs; /* CIM_STRING | CIM_FLAG_ARRAY */
};
struct method_def {
    std::string name;
    std::string origin;
    bool has_in = false;
    bool has_out = false;
    std::vector<prop> in_props;
    std::vector<prop> out_props;
};
struct object {
    std::string cls;
    std::string superclass;
    std::string ns = "ROOT\\CIMV2";
    LONG genus = WBEM_GENUS_INSTANCE;
    std::vector<prop> props;
    std::vector<qual_item> quals;
    bool quals_init = false;
    std::vector<method_def> methods;
    bool methods_init = false;
    bool null_server = false;      /* projected SELECT without __SERVER/__PATH */
    std::string relpath_override;  /* preserves __RELPATH across projected SELECT queries */
};
std::vector<unsigned char> smbios_table();
}
static void add_s(object &o, const char *n, const std::string &v, int cim = CIM_STRING) { o.props.push_back({ n, cim, v, 0, false, 0.0, {}, 0, false, {}, {}, {} }); }
static void add_u64(object &o, const char *n, unsigned long long v) { o.props.push_back({ n, CIM_UINT64, std::to_string(v), (long long)v, false, 0.0, {}, 0, false, {}, {}, {} }); }
static void add_i(object &o, const char *n, long long v, int cim = CIM_UINT32) { o.props.push_back({ n, cim, "", v, false, 0.0, {}, 0, false, {}, {}, {} }); }
static void add_r32(object &o, const char *n, float v) { o.props.push_back({ n, CIM_REAL32, "", 0, false, (double)v, {}, 0, false, {}, {}, {} }); }
static void add_b(object &o, const char *n, bool v) { o.props.push_back({ n, CIM_BOOLEAN, "", v ? 1 : 0, false, 0.0, {}, 0, false, {}, {}, {} }); }
static void add_null(object &o, const char *n, int cim = CIM_STRING) { o.props.push_back({ n, cim, "", 0, true, 0.0, {}, 0, false, {}, {}, {} }); }
static void add_u8_arr(object &o, const char *n, std::vector<uint8_t> v) { o.props.push_back({ n, CIM_UINT8 | CIM_FLAG_ARRAY, "", 0, false, 0.0, {}, 0, false, std::move(v), {}, {} }); }
static void add_u16_arr(object &o, const char *n, std::vector<int32_t> v) { o.props.push_back({ n, CIM_UINT16 | CIM_FLAG_ARRAY, "", 0, false, 0.0, {}, 0, false, {}, std::move(v), {} }); }
static void add_i32_arr(object &o, const char *n, std::vector<int32_t> v, int cim = CIM_SINT32 | CIM_FLAG_ARRAY) { o.props.push_back({ n, cim, "", 0, false, 0.0, {}, 0, false, {}, std::move(v), {} }); }
static void add_s_arr(object &o, const char *n, std::vector<std::string> v) { o.props.push_back({ n, CIM_STRING | CIM_FLAG_ARRAY, "", 0, false, 0.0, {}, 0, false, {}, {}, std::move(v) }); }
static void add_u16_str(object &o, const char *n, const char *ascii)
{
    std::vector<int32_t> v;
    for (const char *p = ascii; p && *p; p++) v.push_back((unsigned char)*p);
    v.push_back(0);
    add_u16_arr(o, n, std::move(v));
}
static void add_id_qual(prop &p, LONG id)
{
    VARIANT v;
    tt_VariantInit(&v);
    v.vt = VT_I4;
    v.lVal = id;
    LONG fl = WBEM_FLAVOR_FLAG_PROPAGATE_TO_INSTANCE | WBEM_FLAVOR_NOT_OVERRIDABLE | WBEM_FLAVOR_ORIGIN_PROPAGATED;
    p.quals.emplace_back("ID", v, fl);
}
static bool try_add_null(object &o, const char *n, int cim = CIM_STRING) noexcept
{
    size_t len = strlen(n);
    std::string nm;
    if (!tt::try_str_reserve(nm, len) || !tt::try_vec_grow(o.props, o.props.size() + 1u)) return false;
    nm.assign(n, len);
    o.props.push_back({ std::move(nm), cim, "", 0, true, 0.0, {}, 0, false, {}, {}, {} });
    return true;
}
static bool try_add_id_qual(prop &p, LONG id) noexcept
{
    if (!tt::try_vec_grow(p.quals, p.quals.size() + 1u)) return false;
    VARIANT v;
    tt_VariantInit(&v);
    v.vt = VT_I4;
    v.lVal = id;
    LONG fl = WBEM_FLAVOR_FLAG_PROPAGATE_TO_INSTANCE | WBEM_FLAVOR_NOT_OVERRIDABLE | WBEM_FLAVOR_ORIGIN_PROPAGATED;
    p.quals.emplace_back("ID", v, fl);
    return true;
}
static bool try_init_params_obj(object &o) noexcept
{
    o = object{};
    if (!tt::try_str_reserve(o.cls, 12u)) return false;
    o.cls.assign("__PARAMETERS", 12u);
    o.genus = WBEM_GENUS_CLASS;
    return true;
}
static bool try_add_param(object &o, const char *n, int cim, LONG id = -1) noexcept
{
    if (!try_add_null(o, n, cim)) return false;
    if (id >= 0 && !try_add_id_qual(o.props.back(), id)) return false;
    return true;
}
static inline bool ieq_c(const char *a, const char *b) noexcept { return strcasecmp(a, b) == 0; }
/* Returns 1 on match, 0 on unknown method, -1 on OOM. */
static int build_method_sigs(const std::string &cls, const char *method,
                             object &in_obj, bool &has_in, object &out_obj, bool &has_out) noexcept
{
    has_in = false;
    has_out = false;
    if (ieq(cls, "Win32_Service")) {
        if (ieq_c(method, "StartService") || ieq_c(method, "StopService") ||
            ieq_c(method, "PauseService") || ieq_c(method, "ResumeService")) {
            if (!try_init_params_obj(out_obj) || !try_add_param(out_obj, "ReturnValue", CIM_UINT32)) return -1;
            has_out = true;
            return 1;
        }
        if (ieq_c(method, "ChangeStartMode")) {
            if (!try_init_params_obj(in_obj) || !try_add_param(in_obj, "StartMode", CIM_STRING, 0) ||
                !try_init_params_obj(out_obj) || !try_add_param(out_obj, "ReturnValue", CIM_UINT32))
                return -1;
            has_in = true;
            has_out = true;
            return 1;
        }
        return 0;
    }
    if (ieq(cls, "StdRegProv")) {
        if (ieq_c(method, "CreateKey") || ieq_c(method, "DeleteKey") ||
            ieq_c(method, "GetStringValue") || ieq_c(method, "GetExpandedStringValue") ||
            ieq_c(method, "GetDWORDValue") || ieq_c(method, "GetQWORDValue") ||
            ieq_c(method, "GetBinaryValue") || ieq_c(method, "GetMultiStringValue") ||
            ieq_c(method, "SetStringValue") || ieq_c(method, "SetExpandedStringValue") ||
            ieq_c(method, "SetDWORDValue") || ieq_c(method, "SetQWORDValue") ||
            ieq_c(method, "SetBinaryValue") || ieq_c(method, "SetMultiStringValue") ||
            ieq_c(method, "DeleteValue") || ieq_c(method, "CheckAccess") ||
            ieq_c(method, "EnumKey") || ieq_c(method, "EnumValues")) {
            if (!try_init_params_obj(out_obj) || !try_init_params_obj(in_obj) ||
                !try_add_param(in_obj, "hDefKey", CIM_UINT32, 0) ||
                !try_add_param(in_obj, "sSubKeyName", CIM_STRING, 1))
                return -1;
            if (ieq_c(method, "CheckAccess")) {
                if (!try_add_param(in_obj, "uRequired", CIM_UINT32, 2)) return -1;
            } else if (!ieq_c(method, "CreateKey") && !ieq_c(method, "DeleteKey") &&
                       !ieq_c(method, "EnumKey") && !ieq_c(method, "EnumValues")) {
                if (!try_add_param(in_obj, "sValueName", CIM_STRING, 2)) return -1;
                if (ieq_c(method, "SetStringValue") || ieq_c(method, "SetExpandedStringValue")) {
                    if (!try_add_param(in_obj, "sValue", CIM_STRING, 3)) return -1;
                } else if (ieq_c(method, "SetDWORDValue")) {
                    if (!try_add_param(in_obj, "uValue", CIM_UINT32, 3)) return -1;
                } else if (ieq_c(method, "SetQWORDValue")) {
                    if (!try_add_param(in_obj, "uValue", CIM_UINT64, 3)) return -1;
                } else if (ieq_c(method, "SetBinaryValue")) {
                    if (!try_add_param(in_obj, "uValue", CIM_UINT8 | CIM_FLAG_ARRAY, 3)) return -1;
                } else if (ieq_c(method, "SetMultiStringValue")) {
                    if (!try_add_param(in_obj, "sValue", CIM_STRING | CIM_FLAG_ARRAY, 3)) return -1;
                }
            }
            has_in = true;
            if (ieq_c(method, "GetStringValue") || ieq_c(method, "GetExpandedStringValue")) {
                if (!try_add_param(out_obj, "sValue", CIM_STRING)) return -1;
            } else if (ieq_c(method, "GetDWORDValue")) {
                if (!try_add_param(out_obj, "uValue", CIM_UINT32)) return -1;
            } else if (ieq_c(method, "GetQWORDValue")) {
                if (!try_add_param(out_obj, "uValue", CIM_UINT64)) return -1;
            } else if (ieq_c(method, "GetBinaryValue")) {
                if (!try_add_param(out_obj, "uValue", CIM_UINT8 | CIM_FLAG_ARRAY)) return -1;
            } else if (ieq_c(method, "GetMultiStringValue")) {
                if (!try_add_param(out_obj, "sValue", CIM_STRING | CIM_FLAG_ARRAY)) return -1;
            } else if (ieq_c(method, "EnumKey")) {
                if (!try_add_param(out_obj, "sNames", CIM_STRING | CIM_FLAG_ARRAY)) return -1;
            } else if (ieq_c(method, "EnumValues")) {
                if (!try_add_param(out_obj, "sNames", CIM_STRING | CIM_FLAG_ARRAY) ||
                    !try_add_param(out_obj, "Types", CIM_SINT32 | CIM_FLAG_ARRAY))
                    return -1;
            } else if (ieq_c(method, "CheckAccess")) {
                if (!try_add_param(out_obj, "bGranted", CIM_BOOLEAN)) return -1;
            }
            if (!try_add_param(out_obj, "ReturnValue", CIM_UINT32)) return -1;
            has_out = true;
            return 1;
        }
        return 0;
    }
    if (ieq(cls, "__SystemSecurity")) {
        if (ieq_c(method, "GetSD")) {
            if (!try_init_params_obj(out_obj) ||
                !try_add_param(out_obj, "SD", CIM_UINT8 | CIM_FLAG_ARRAY, 0) ||
                !try_add_param(out_obj, "ReturnValue", CIM_UINT32))
                return -1;
            has_out = true;
            return 1;
        }
        return 0;
    }
    if (ieq(cls, "SystemRestore")) {
        if (ieq_c(method, "Enable") || ieq_c(method, "Disable")) {
            if (!try_init_params_obj(in_obj) || !try_add_param(in_obj, "Drive", CIM_STRING, 0) ||
                !try_init_params_obj(out_obj) || !try_add_param(out_obj, "ReturnValue", CIM_UINT32))
                return -1;
            has_in = true;
            has_out = true;
            return 1;
        }
        return 0;
    }
    if (!ieq(cls, "Win32_Process")) return 0;
    if (ieq_c(method, "Create")) {
        if (!try_init_params_obj(out_obj) || !try_init_params_obj(in_obj) ||
            !try_add_param(in_obj, "CommandLine", CIM_STRING, 0) ||
            !try_add_param(in_obj, "CurrentDirectory", CIM_STRING, 1) ||
            !try_add_param(in_obj, "ProcessStartupInformation", CIM_OBJECT, 2) ||
            !try_add_param(out_obj, "ProcessId", CIM_UINT32, 3) ||
            !try_add_param(out_obj, "ReturnValue", CIM_UINT32))
            return -1;
        has_in = true;
        has_out = true;
        return 1;
    }
    if (ieq_c(method, "GetOwner")) {
        if (!try_init_params_obj(out_obj) ||
            !try_add_param(out_obj, "User", CIM_STRING, 0) ||
            !try_add_param(out_obj, "Domain", CIM_STRING, 1) ||
            !try_add_param(out_obj, "ReturnValue", CIM_UINT32))
            return -1;
        has_out = true;
        return 1;
    }
    if (ieq_c(method, "GetOwnerSid")) {
        if (!try_init_params_obj(out_obj) ||
            !try_add_param(out_obj, "Sid", CIM_STRING, 0) ||
            !try_add_param(out_obj, "ReturnValue", CIM_UINT32))
            return -1;
        has_out = true;
        return 1;
    }
    if (ieq_c(method, "Terminate")) {
        if (!try_init_params_obj(out_obj) || !try_init_params_obj(in_obj) ||
            !try_add_param(in_obj, "Reason", CIM_UINT32, 0) ||
            !try_add_param(out_obj, "ReturnValue", CIM_UINT32))
            return -1;
        has_in = true;
        has_out = true;
        return 1;
    }
    return 0;
}
struct MethodNameSpan {
    const char *const *p;
    size_t n;
    const char *const *begin() const noexcept { return p; }
    const char *const *end() const noexcept { return p + n; }
};
static MethodNameSpan builtin_method_names(const std::string &cls) noexcept
{
    static constexpr const char *const kProc[] = { "Create", "Terminate", "GetOwner", "GetOwnerSid" };
    static constexpr const char *const kSvc[]  = { "StartService", "StopService", "PauseService", "ResumeService", "ChangeStartMode" };
    static constexpr const char *const kReg[]  = {
        "CreateKey", "DeleteKey", "GetStringValue", "GetExpandedStringValue",
        "GetDWORDValue", "GetQWORDValue", "GetBinaryValue", "GetMultiStringValue",
        "SetStringValue", "SetExpandedStringValue", "SetDWORDValue", "SetQWORDValue",
        "SetBinaryValue", "SetMultiStringValue", "DeleteValue", "CheckAccess",
        "EnumKey", "EnumValues"
    };
    static constexpr const char *const kSec[]  = { "GetSD" };
    static constexpr const char *const kRest[] = { "Enable", "Disable" };
    if (ieq(cls, "Win32_Process"))    return { kProc, sizeof(kProc) / sizeof(kProc[0]) };
    if (ieq(cls, "Win32_Service"))    return { kSvc,  sizeof(kSvc)  / sizeof(kSvc[0]) };
    if (ieq(cls, "StdRegProv"))       return { kReg,  sizeof(kReg)  / sizeof(kReg[0]) };
    if (ieq(cls, "__SystemSecurity")) return { kSec,  sizeof(kSec)  / sizeof(kSec[0]) };
    if (ieq(cls, "SystemRestore"))    return { kRest, sizeof(kRest) / sizeof(kRest[0]) };
    return { nullptr, 0 };
}
static const prop *find_prop(const object &o, const std::string &n) { for (auto &p : o.props) if (ieq(p.name, n)) return &p; return nullptr; }
static prop *find_prop_mut(object &o, const std::string &n) { for (auto &p : o.props) if (ieq(p.name, n)) return &p; return nullptr; }

static const char *primary_key_prop(const std::string &cls)
{
    if (ieq(cls, "Win32_Processor") || ieq(cls, "Win32_DiskDrive") || ieq(cls, "Win32_LogicalDisk") ||
        ieq(cls, "Win32_NetworkAdapter") || ieq(cls, "Win32_VideoController") || ieq(cls, "Win32_SoundDevice") ||
        ieq(cls, "Win32_PointingDevice") || ieq(cls, "Win32_Keyboard") || ieq(cls, "Win32_DesktopMonitor") ||
        ieq(cls, "Win32_DiskPartition") || ieq(cls, "Win32_Volume") || ieq(cls, "Win32_MotherboardDevice") ||
        ieq(cls, "Win32_USBController") || ieq(cls, "Win32_USBHub") || ieq(cls, "Win32_PnPEntity") ||
        ieq(cls, "Win32_Printer") || ieq(cls, "Win32_Bus"))
        return "DeviceID";
    if (ieq(cls, "Win32_BaseBoard") || ieq(cls, "Win32_PhysicalMedia") || ieq(cls, "Win32_PhysicalMemory") ||
        ieq(cls, "Win32_PhysicalMemoryArray") || ieq(cls, "Win32_SystemEnclosure"))
        return "Tag";
    if (ieq(cls, "Win32_WinSAT")) return "TimeTaken";
    if (ieq(cls, "Win32_BIOS") || ieq(cls, "Win32_ComputerSystem") || ieq(cls, "Win32_OperatingSystem") ||
        ieq(cls, "Win32_SystemDriver") || ieq(cls, "Win32_PageFileUsage") ||
        ieq(cls, "Win32_PerfFormattedData_PerfOS_Processor") || ieq(cls, "Win32_PerfFormattedData_PerfOS_Memory"))
        return "Name";
    if (ieq(cls, "Win32_NetworkAdapterConfiguration")) return "Index";
    if (ieq(cls, "Win32_IP4RouteTable")) return "Destination";
    if (ieq(cls, "Win32_Process")) return "Handle";
    if (ieq(cls, "MSSmBios_RawSMBiosTables") || ieq(cls, "WmiMonitorID") ||
        ieq(cls, "WmiMonitorBasicDisplayParams") || ieq(cls, "MSAcpi_ThermalZoneTemperature"))
        return "InstanceName";
    if (ieq(cls, "Win32_DeviceGuard")) return "InstanceIdentifier";
    if (ieq(cls, "MSFT_Disk") || ieq(cls, "MSFT_Partition") || ieq(cls, "MSFT_PhysicalDisk")) return "ObjectId";
    return nullptr;
}

static bool is_key_prop(const std::string &cls, const std::string &name)
{
    if (ieq(cls, "Win32_Processor") || ieq(cls, "Win32_DiskDrive") || ieq(cls, "Win32_LogicalDisk") ||
        ieq(cls, "Win32_NetworkAdapter") || ieq(cls, "Win32_VideoController") || ieq(cls, "Win32_SoundDevice") ||
        ieq(cls, "Win32_PointingDevice") || ieq(cls, "Win32_Keyboard") || ieq(cls, "Win32_DesktopMonitor") ||
        ieq(cls, "Win32_DiskPartition") || ieq(cls, "Win32_Volume") || ieq(cls, "Win32_MotherboardDevice") ||
        ieq(cls, "Win32_USBController") || ieq(cls, "Win32_USBHub") || ieq(cls, "Win32_PnPEntity") ||
        ieq(cls, "Win32_Printer") || ieq(cls, "Win32_Bus"))
        return ieq(name, "DeviceID");
    if (ieq(cls, "Win32_BaseBoard") || ieq(cls, "Win32_PhysicalMedia") || ieq(cls, "Win32_PhysicalMemoryArray") ||
        ieq(cls, "Win32_SystemEnclosure"))
        return ieq(name, "Tag");
    if (ieq(cls, "Win32_WinSAT")) return ieq(name, "TimeTaken");
    if (ieq(cls, "Win32_PhysicalMemory")) return ieq(name, "Tag");
    if (ieq(cls, "Win32_BIOS") || ieq(cls, "Win32_ComputerSystem") || ieq(cls, "Win32_OperatingSystem") ||
        ieq(cls, "Win32_SystemDriver") || ieq(cls, "Win32_PageFileUsage") ||
        ieq(cls, "Win32_PerfFormattedData_PerfOS_Processor") || ieq(cls, "Win32_PerfFormattedData_PerfOS_Memory"))
        return ieq(name, "Name");
    if (ieq(cls, "Win32_ComputerSystemProduct"))
        return ieq(name, "IdentifyingNumber") || ieq(name, "Name") || ieq(name, "Version");
    if (ieq(cls, "Win32_NetworkAdapterConfiguration")) return ieq(name, "Index");
    if (ieq(cls, "Win32_IP4RouteTable"))
        return ieq(name, "Destination") || ieq(name, "Mask") || ieq(name, "NextHop") || ieq(name, "InterfaceIndex");
    if (ieq(cls, "Win32_Process")) return ieq(name, "Handle");
    if (ieq(cls, "MSSmBios_RawSMBiosTables") || ieq(cls, "WmiMonitorID") ||
        ieq(cls, "WmiMonitorBasicDisplayParams") || ieq(cls, "MSAcpi_ThermalZoneTemperature"))
        return ieq(name, "InstanceName");
    if (ieq(cls, "Win32_DiskDriveToDiskPartition") || ieq(cls, "Win32_LogicalDiskToPartition"))
        return ieq(name, "Antecedent") || ieq(name, "Dependent");
    if (ieq(cls, "Win32_NetworkAdapterSetting")) return ieq(name, "Element") || ieq(name, "Setting");
    if (ieq(cls, "Win32_DeviceGuard")) return ieq(name, "InstanceIdentifier");
    if (ieq(cls, "MSFT_Disk") || ieq(cls, "MSFT_Partition") || ieq(cls, "MSFT_PhysicalDisk")) return ieq(name, "ObjectId");
    return false;
}

/* __DERIVATION of the built-in classes (nearest superclass first) and the properties their CIM
 * superclasses define: a class object reports those with WBEM_FLAVOR_ORIGIN_PROPAGATED, its own
 * with WBEM_FLAVOR_ORIGIN_LOCAL (Win11 26100). Space-separated lists. */
static const struct { const char *cls, *chain; } kWmiDerivation[] = {
    { "CIM_LogicalElement", "CIM_ManagedSystemElement" },
    { "CIM_LogicalDevice", "CIM_LogicalElement CIM_ManagedSystemElement" },
    { "CIM_OperatingSystem", "CIM_LogicalElement CIM_ManagedSystemElement" },
    { "CIM_Processor", "CIM_LogicalDevice CIM_LogicalElement CIM_ManagedSystemElement" },
    { "CIM_System", "CIM_LogicalElement CIM_ManagedSystemElement" },
    { "CIM_ComputerSystem", "CIM_System CIM_LogicalElement CIM_ManagedSystemElement" },
    { "CIM_UnitaryComputerSystem", "CIM_ComputerSystem CIM_System CIM_LogicalElement CIM_ManagedSystemElement" },
    { "CIM_Process", "CIM_LogicalElement CIM_ManagedSystemElement" },
    { "CIM_StorageExtent", "CIM_LogicalDevice CIM_LogicalElement CIM_ManagedSystemElement" },
    { "CIM_LogicalDisk", "CIM_StorageExtent CIM_LogicalDevice CIM_LogicalElement CIM_ManagedSystemElement" },
    { "Win32_OperatingSystem", "CIM_OperatingSystem CIM_LogicalElement CIM_ManagedSystemElement" },
    { "Win32_Processor", "CIM_Processor CIM_LogicalDevice CIM_LogicalElement CIM_ManagedSystemElement" },
    { "Win32_ComputerSystem", "CIM_UnitaryComputerSystem CIM_ComputerSystem CIM_System CIM_LogicalElement CIM_ManagedSystemElement" },
    { "Win32_Bus", "CIM_LogicalDevice CIM_LogicalElement CIM_ManagedSystemElement" },
    { "Win32_Process", "CIM_Process CIM_LogicalElement CIM_ManagedSystemElement" },
    { "Win32_LogicalDisk", "CIM_LogicalDisk CIM_StorageExtent CIM_LogicalDevice CIM_LogicalElement CIM_ManagedSystemElement" },
};
static const struct { const char *cls, *props; } kCimProps[] = {
    { "CIM_ManagedSystemElement", "Caption Description InstallDate Name Status" },
    { "CIM_LogicalDevice", "Availability ConfigManagerErrorCode ConfigManagerUserConfig CreationClassName DeviceID ErrorCleared "
                           "ErrorDescription LastErrorCode PNPDeviceID PowerManagementCapabilities PowerManagementSupported "
                           "StatusInfo SystemCreationClassName SystemName" },
    { "CIM_OperatingSystem", "CreationClassName CSCreationClassName CSName CurrentTimeZone Distributed FreePhysicalMemory "
                             "FreeSpaceInPagingFiles FreeVirtualMemory LastBootUpTime LocalDateTime MaxNumberOfProcesses "
                             "MaxProcessMemorySize NumberOfLicensedUsers NumberOfProcesses NumberOfUsers OSType "
                             "OtherTypeDescription SizeStoredInPagingFiles TotalSwapSpaceSize TotalVirtualMemorySize "
                             "TotalVisibleMemorySize Version" },
    { "CIM_Processor", "AddressWidth CurrentClockSpeed DataWidth Family LoadPercentage MaxClockSpeed OtherFamilyDescription "
                       "Role Stepping UniqueId UpgradeMethod" },
    { "CIM_System", "CreationClassName NameFormat PrimaryOwnerContact PrimaryOwnerName Roles" },
    { "CIM_UnitaryComputerSystem", "InitialLoadInfo LastLoadInfo PowerManagementCapabilities PowerManagementSupported "
                                   "PowerState ResetCapability" },
    { "CIM_Process", "CreationClassName CreationDate CSCreationClassName CSName ExecutionState Handle KernelModeTime "
                     "OSCreationClassName OSName Priority TerminationDate UserModeTime WorkingSetSize" },
    { "CIM_StorageExtent", "Access BlockSize ErrorMethodology NumberOfBlocks Purpose" },
    { "CIM_LogicalDisk", "FreeSpace Size" },
};
static bool word_in(const char *list, const std::string &w)
{
    for (const char *p = list;;) {
        const char *sp = strchr(p, ' ');
        size_t n = sp ? (size_t)(sp - p) : strlen(p);
        if (n == w.size() && !strncasecmp(p, w.c_str(), n)) return true;
        if (!sp) return false;
        p = sp + 1;
    }
}
static std::vector<std::string> class_derivation(const object &o)
{
    std::vector<std::string> d;
    const std::string *base = &o.cls;
    if (!o.superclass.empty()) { d.push_back(o.superclass); base = &o.superclass; }   /* SpawnDerivedClass */
    for (const auto &e : kWmiDerivation) {
        if (!ieq(*base, e.cls)) continue;
        for (const char *p = e.chain;;) {
            const char *sp = strchr(p, ' ');
            d.emplace_back(p, sp ? (size_t)(sp - p) : strlen(p));
            if (!sp) break;
            p = sp + 1;
        }
        break;
    }
    return d;
}
static LONG class_prop_flavor(const object &o, const std::string &name)
{
    if (o.genus != WBEM_GENUS_CLASS || !o.superclass.empty()) return WBEM_FLAVOR_ORIGIN_PROPAGATED;
    for (const std::string &c : class_derivation(o))
        for (const auto &e : kCimProps)
            if (ieq(c, e.cls) && word_in(e.props, name)) return WBEM_FLAVOR_ORIGIN_PROPAGATED;
    return WBEM_FLAVOR_ORIGIN_LOCAL;
}
static std::string escape_wmi_str(const std::string &s)
{
    std::string out; out.reserve(s.size() + 4);
    for (char c : s) { if (c == '\\' || c == '"') out += '\\'; out += c; }
    return out;
}
static std::string make_relpath(const object &o)
{
    if (o.cls.empty()) return "";
    if (o.genus == WBEM_GENUS_CLASS) return o.cls;
    if (!o.relpath_override.empty()) return o.relpath_override;
    bool has_key_schema = primary_key_prop(o.cls) != nullptr;
    bool missing_key = false;
    std::string keys;
    for (const prop &p : o.props) {
        if (!is_key_prop(o.cls, p.name)) continue;
        has_key_schema = true;
        if (p.null) { missing_key = true; continue; }
        if (!keys.empty()) keys += ",";
        keys += p.name + "=";
        if (p.cim == CIM_STRING || p.cim == CIM_DATETIME || p.cim == CIM_REFERENCE)
            keys += "\"" + escape_wmi_str(p.s) + "\"";
        else if (p.cim == CIM_UINT64) keys += p.s;
        else keys += std::to_string(p.n);
    }
    if (has_key_schema) return (keys.empty() || missing_key) ? "" : o.cls + "." + keys;
    return keys.empty() ? o.cls + "=@" : o.cls + "." + keys;
}

/* identity values: src/fingerprint.cpp (docs/arch/identity.md); cache immutable boot-time DMI strings */
using tt_fp::machine_hash;
static pthread_rwlock_t g_dmi_lock = PTHREAD_RWLOCK_INITIALIZER;
static std::unordered_map<std::string, std::string> *g_dmi_cache = nullptr;
static std::unordered_map<std::string, std::string> *g_serial_cache = nullptr;
static std::string dmi(const char *field)
{
    if (!field) return {};
    std::string key(field);
    {
        tt::SysvScopedRdLock l(g_dmi_lock);
        if (g_dmi_cache) {
            auto it = g_dmi_cache->find(key);
            if (it != g_dmi_cache->end()) return it->second;
        }
    }
    std::string val = tt_fp::dmi(field);
    std::string val_copy;
    if (tt::try_str_reserve(val_copy, val.size())) {
        val_copy = val;
        tt::SysvScopedWrLock l(g_dmi_lock);
        if (!g_dmi_cache) g_dmi_cache = new (std::nothrow) std::unordered_map<std::string, std::string>();
        if (g_dmi_cache) {
            auto it = g_dmi_cache->find(key);
            if (it != g_dmi_cache->end()) it->second = std::move(val_copy);
            else if (tt::try_hash_insert_probe(*g_dmi_cache)) g_dmi_cache->emplace(std::move(key), std::move(val_copy));
        }
    }
    return val;
}
static std::string serial_or(const char *field, const char *salt)
{
    if (!field || !salt) return {};
    std::string key = std::string(field) + "|" + salt;
    {
        tt::SysvScopedRdLock l(g_dmi_lock);
        if (g_serial_cache) {
            auto it = g_serial_cache->find(key);
            if (it != g_serial_cache->end()) return it->second;
        }
    }
    std::string val = tt_fp::serial_or(field, salt);
    std::string val_copy;
    if (tt::try_str_reserve(val_copy, val.size())) {
        val_copy = val;
        tt::SysvScopedWrLock l(g_dmi_lock);
        if (!g_serial_cache) g_serial_cache = new (std::nothrow) std::unordered_map<std::string, std::string>();
        if (g_serial_cache) {
            auto it = g_serial_cache->find(key);
            if (it != g_serial_cache->end()) it->second = std::move(val_copy);
            else if (tt::try_hash_insert_probe(*g_serial_cache)) g_serial_cache->emplace(std::move(key), std::move(val_copy));
        }
    }
    return val;
}
static std::string hexs(uint64_t v, int digits) { return tt_fp::hex(v, digits); }
static std::string machine_uuid() { return tt_fp::system_uuid(); }
static std::string hostname_upper() { return tt_fp::computer_name(); }
static std::string cpu_vendor()
{
    unsigned a, b, c, d;
    if (!__get_cpuid(0, &a, &b, &c, &d)) return "";
    char v[13]; memcpy(v, &b, 4); memcpy(v + 4, &d, 4); memcpy(v + 8, &c, 4); v[12] = 0;
    return v;
}
static std::string cpu_brand()
{
    std::string s = tt_fp::cpu_brand();
    return s.empty() ? cpu_vendor() : s;
}
extern unsigned tt_topo_cores(void), tt_topo_cache_kb(int level);   /* kernel32_sysinfo.cpp: GetLogicalProcessorInformation's */
static std::string wmi_date(const std::string &mmddyyyy)   /* BIOS date "MM/DD/YYYY" -> CIM datetime */
{
    int m = 1, d = 1, y = 2020;
    if (sscanf(mmddyyyy.c_str(), "%d/%d/%d", &m, &d, &y) != 3) return "20200101000000.000000+000";
    char b[32]; snprintf(b, sizeof b, "%04d%02d%02d000000.000000+000", y, m, d);
    return b;
}

/* Windows NT\CurrentVersion values of the prefix */
static std::string reg_nt_sz(const char16_t *v)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    typedef LONG (WINAPI *get_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
    auto get = (get_t)TT_BL_CACHED("advapi32", "RegGetValueW");
    if (!get) return "";
    WCHAR sbo[128] = {};
    WCHAR *b = sbo;
    std::vector<WCHAR> heap_b;
    DWORD n = sizeof sbo;
    LONG rc = get((HANDLE)(ULONG_PTR)0x80000002, (const WCHAR *)u"Software\\Microsoft\\Windows NT\\CurrentVersion",
                  (const WCHAR *)v, 0x2 | 0x10000 /* RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY */, nullptr, b, &n);
    while (rc == 234 /* ERROR_MORE_DATA */ && n > 0) {
        uint64_t want_wchars = ((uint64_t)n + sizeof(WCHAR) - 1u) / sizeof(WCHAR) + 1u;
        if (want_wchars > (uint64_t)UINT32_MAX / sizeof(WCHAR) || want_wchars > (uint64_t)SIZE_MAX / sizeof(WCHAR) ||
            !tt::try_vec_grow(heap_b, (size_t)want_wchars)) return "";
        heap_b.assign((size_t)want_wchars, 0);
        b = heap_b.data();
        n = (DWORD)(want_wchars * sizeof(WCHAR));
        rc = get((HANDLE)(ULONG_PTR)0x80000002, (const WCHAR *)u"Software\\Microsoft\\Windows NT\\CurrentVersion",
                 (const WCHAR *)v, 0x2 | 0x10000 /* RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY */, nullptr, b, &n);
    }
    if (rc) return "";
    return u8(b);
}
static long long reg_nt_dword(const char16_t *v)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    typedef LONG (WINAPI *get_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
    DWORD d = 0, n = sizeof d;
    if (((get_t)TT_BL_CACHED("advapi32", "RegGetValueW"))((HANDLE)(ULONG_PTR)0x80000002, (const WCHAR *)u"Software\\Microsoft\\Windows NT\\CurrentVersion",
                                                              (const WCHAR *)v, 0x10 | 0x10000 /* RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY */, nullptr, &d, &n)) return -1;
    return d;
}
alignas(8) static uint64_t wmi_stat_kept = 0;
static long long boot_time()   /* /proc/stat btime (constant since boot) */
{
    static std::atomic<long long> cached{-2};
    long long v = cached.load(std::memory_order_acquire);
    if (v != -2) return v;
    tt::KeepErrno ke;
    tt::ProcReadBuf buf;
    long long t = -1;
    if (buf.read(tt_proc_kept_fd(&wmi_stat_kept, "/proc/stat"))) {
        const char *p = buf.data, *end = buf.data + buf.len;
        while (p < end) {
            const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
            size_t len = nl ? (size_t)(nl - p) : (size_t)(end - p);
            if (len > 6 && !memcmp(p, "btime ", 6)) { t = strtoll(p + 6, nullptr, 10); break; }
            p = nl ? nl + 1 : end;
        }
    }
    if (t >= 0) cached.store(t, std::memory_order_release);
    return t;
}
static std::string cim_time(long long unix_utc)   /* CIM datetime in UTC ("+000") */
{
    if (unix_utc < 0) return "20200101000000.000000+000";
    int64_t days = unix_utc / 86400LL;
    int64_t sod = unix_utc % 86400LL;
    int64_t y = 1970; int m = 1, d = 1;
    tt_civil_from_days(days, &y, &m, &d);
    char b[48];
    snprintf(b, sizeof b, "%04lld%02d%02d%02lld%02lld%02lld.000000+000",
             (long long)y, m, d, (long long)(sod / 3600LL), (long long)((sod % 3600LL) / 60LL), (long long)(sod % 60LL));
    return b;
}
static std::string cim_time_local(long long unix_sec, long long usec)   /* CIM DMTF datetime in local time ("YYYYMMDDHHMMSS.ffffff±OOO") */
{
    if (unix_sec < 0) { unix_sec = (long long)time(nullptr); usec = 0; }
    if (usec < 0) usec = 0;
    if (usec > 999999) usec = 999999;
    int32_t off_sec = tt_local_offset((int64_t)unix_sec);
    int64_t lsec = (int64_t)unix_sec + (int64_t)off_sec;
    int64_t days = lsec >= 0 ? lsec / 86400LL : (lsec - 86399LL) / 86400LL;
    int64_t sod = lsec - days * 86400LL;
    int64_t y = 1970; int m = 1, d = 1;
    tt_civil_from_days(days, &y, &m, &d);
    long off_min = off_sec / 60;
    char sign = off_min < 0 ? '-' : '+';
    long abs_min = off_min < 0 ? -off_min : off_min;
    if (abs_min > 999) abs_min = 999;
    char b[48];
    snprintf(b, sizeof b, "%04lld%02d%02d%02lld%02lld%02lld.%06lld%c%03ld",
             (long long)y, m, d, (long long)(sod / 3600LL), (long long)((sod % 3600LL) / 60LL), (long long)(sod % 60LL),
             usec, sign, abs_min);
    return b;
}
static std::string ft_creation_date(uint64_t ft)
{
    if (ft >= TT_FT_EPOCH_100NS) {
        uint64_t us = (ft - TT_FT_EPOCH_100NS) / 10ull;
        return cim_time_local((long long)(us / 1000000ull), (long long)(us % 1000000ull));
    }
    return cim_time_local((long long)time(nullptr), 0);
}
static std::string proc_creation_date(DWORD pid)
{
    extern uint64_t tt_proclist_create_time_ft(DWORD pid);
    return ft_creation_date(tt_proclist_create_time_ft(pid));
}

/* Win32_Processor.LoadPercentage: the share of non-idle time of all CPUs (/proc/stat's first line) since the query
 * before (Windows: "averaged to the last second"); a process's first query: since boot (no wait for a second sample:
 * every query of the class collects the value, also one that does not select it) */
static bool cpu_times(unsigned long long *total, unsigned long long *idle)
{
    tt::KeepErrno ke;
    int fd = tt_proc_kept_fd(&wmi_stat_kept, "/proc/stat");
    if (fd < 0) return false;
    char buf[512];
    ssize_t r = tt_pread_some(fd, buf, sizeof(buf) - 1, 0);
    if (r <= 0) return false;
    buf[r] = '\0';
    unsigned long long v[8] = {};
    int n = sscanf(buf, "cpu %llu %llu %llu %llu %llu %llu %llu %llu", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7]);
    if (n < 4) return false;
    *total = 0;
    for (unsigned long long x : v) *total += x;
    *idle = v[3] + v[4];   /* idle + iowait */
    return true;
}
static pthread_mutex_t load_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned long long load_last_total, load_last_idle;
static unsigned load_last_pct;
static unsigned cpu_load_percent()
{
    unsigned long long total = 0, idle = 0;
    bool ok = cpu_times(&total, &idle);
    tt::SysvScopedLock lk2(load_lock);
    if (ok && total > load_last_total && idle >= load_last_idle) {   /* (no tick since: the value before) */
        unsigned long long dt = total - load_last_total, di = idle - load_last_idle;
        load_last_pct = di >= dt ? 0 : (unsigned)(((dt - di) * 100 + dt / 2) / dt);
        load_last_total = total; load_last_idle = idle;
    }
    return load_last_pct;
}

/* The memory modules (SMBIOS type 17) as systemd's udev reads them into /run/udev/data/+dmi:id, readable by every user (the
 * table itself, /sys/firmware/dmi/tables/DMI, only by root); empty slots left out, "Not Specified" (no string) as "" */
namespace { struct dimm { std::string locator, bank, mfg, part, serial, form, type; uint64_t size = 0; unsigned speed = 0, conf_speed = 0; }; }
static std::vector<dimm> memory_devices_uncached()
{
    tt::KeepErrno ke;
    std::vector<dimm> r;
    /* a regular udev db file of sane size only: O_NONBLOCK so a FIFO there cannot block the open */
    std::string udev_p = tt_fp::host_path("/run/udev/data/+dmi:id");
    int fd;
    do { fd = open(udev_p.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
    struct stat st;
    if (fd >= 0 && (fstat(fd, &st) || !S_ISREG(st.st_mode))) { close(fd); fd = -1; }
    FILE *f = fd >= 0 ? fdopen(fd, "r") : nullptr;
    if (!f) { if (fd >= 0) close(fd); return r; }
    std::string line;
    std::vector<std::pair<uint64_t, dimm>> entries;
    std::unordered_map<uint64_t, size_t> slot_of;
    static const char pfx[] = "E:MEMORY_DEVICE_";
    auto set_str = [](std::string &dst, const char *v, size_t vn) {
        if (vn == 13 && !memcmp(v, "Not Specified", 13)) { dst.clear(); return; }
        if (!tt::try_str_reserve(dst, vn)) return;
        dst.assign(v, vn);
    };
    while (tt_getline_str(f, line)) {
        while (!line.empty() && (line.back() == '\n' || line.back() == '\r')) line.pop_back();
        if (line.size() <= sizeof(pfx) - 1 || memcmp(line.c_str(), pfx, sizeof(pfx) - 1) != 0) continue;
        const char *p = line.c_str() + (sizeof(pfx) - 1);
        if (*p < '0' || *p > '9') continue;
        errno = 0;
        char *end = nullptr;
        unsigned long long idx_ull = strtoull(p, &end, 10);
        if (errno == ERANGE || !end || *end != '_') continue;
        const char *kv = end + 1;
        const char *eq = strchr(kv, '=');
        if (!eq) continue;
        const size_t klen = (size_t)(eq - kv);
        const char *val = eq + 1;
        const size_t vlen = strlen(val);
        uint64_t idx = (uint64_t)idx_ull;
        auto it = slot_of.find(idx);
        size_t pos;
        if (it == slot_of.end()) {
            if (!tt::try_vec_grow(entries, entries.size() + 1u)) break;
            if (!tt::try_hash_insert_probe(slot_of)) break;
            pos = entries.size();
            entries.push_back({ idx, {} });
            slot_of.emplace(idx, pos);
        } else {
            pos = it->second;
        }
        dimm &d = entries[pos].second;
        if (klen == 4 && !memcmp(kv, "SIZE", 4)) d.size = strtoull(val, nullptr, 10);
        else if (klen == 7 && !memcmp(kv, "LOCATOR", 7)) set_str(d.locator, val, vlen);
        else if (klen == 12 && !memcmp(kv, "BANK_LOCATOR", 12)) set_str(d.bank, val, vlen);
        else if (klen == 12 && !memcmp(kv, "MANUFACTURER", 12)) set_str(d.mfg, val, vlen);
        else if (klen == 11 && !memcmp(kv, "PART_NUMBER", 11)) set_str(d.part, val, vlen);
        else if (klen == 13 && !memcmp(kv, "SERIAL_NUMBER", 13)) set_str(d.serial, val, vlen);
        else if (klen == 11 && !memcmp(kv, "FORM_FACTOR", 11)) set_str(d.form, val, vlen);
        else if (klen == 4 && !memcmp(kv, "TYPE", 4)) set_str(d.type, val, vlen);
        else if (klen == 9 && !memcmp(kv, "SPEED_MTS", 9)) d.speed = (unsigned)strtoul(val, nullptr, 10);
        else if (klen == 20 && !memcmp(kv, "CONFIGURED_SPEED_MTS", 20)) d.conf_speed = (unsigned)strtoul(val, nullptr, 10);
    }
    fclose(f);
    std::sort(entries.begin(), entries.end(),
              [](const std::pair<uint64_t, dimm> &a, const std::pair<uint64_t, dimm> &b) { return a.first < b.first; });
    size_t keep = 0;
    for (const auto &e : entries) if (e.second.size) keep++;
    if (keep && tt::try_vec_grow(r, keep)) {
        for (auto &e : entries) if (e.second.size) r.push_back(std::move(e.second));
    }
    return r;
}
static pthread_once_t g_mem_devs_once = PTHREAD_ONCE_INIT;
static std::vector<dimm> *g_mem_devs_cache = nullptr;
static void memory_devices_init() { g_mem_devs_cache = new (std::nothrow) std::vector<dimm>(memory_devices_uncached()); }
static std::vector<dimm> memory_devices()
{
    pthread_once(&g_mem_devs_once, memory_devices_init);
    return g_mem_devs_cache ? *g_mem_devs_cache : memory_devices_uncached();
}
/* the modules Win32_PhysicalMemory and SMBIOS type 17 report alike: memory_devices() (bug: Manufacturer and PartNumber
 * always "", a sandbox's sign), without them one module of all memory; what a module does not say: "Unknown" strings,
 * Windows' default locators, a serial from the machine id, 3200 MT/s */
static std::vector<dimm> memory_modules(uint64_t total)
{
    std::vector<dimm> ds = memory_devices();
    if (ds.empty()) ds.push_back({});
    for (size_t i = 0; i < ds.size(); i++) {
        dimm &d = ds[i];
        std::string n = std::to_string(i);
        if (!d.size) d.size = total;
        if (d.mfg.empty()) d.mfg = "Unknown";
        if (d.part.empty()) d.part = "Unknown";
        if (d.serial.empty()) d.serial = hexs(machine_hash(i ? ("ram" + n).c_str() : "ram"), 8);
        if (d.bank.empty()) d.bank = "BANK " + n;
        if (d.locator.empty()) d.locator = "DIMM " + n;
        if (!d.speed) d.speed = 3200;
        if (!d.conf_speed) d.conf_speed = d.speed;
    }
    return ds;
}
/* SMBIOS type 17's memory type by dmidecode's name (Win32_PhysicalMemory.SMBIOSMemoryType); 26 (DDR4) when unknown */
static int smbios_memory_type(const std::string &t)
{
    static const struct { const char *name; int v; } types[] = { { "Other", 1 }, { "Unknown", 2 }, { "DRAM", 3 }, { "RAM", 7 },
        { "DDR", 18 }, { "DDR2", 19 }, { "DDR3", 24 }, { "DDR4", 26 }, { "LPDDR3", 29 }, { "LPDDR4", 30 }, { "DDR5", 34 }, { "LPDDR5", 35 } };
    for (const auto &x : types) if (t == x.name) return x.v;
    return 26;
}
/* the present devices of a setup class by instance ID, as SetupDi lists them (devenum.cpp) */
static std::vector<std::string> class_instances(const GUID &cls)
{
    struct devinfo { DWORD cb; GUID cls; DWORD inst; ULONG_PTR res; };
    typedef HANDLE (WINAPI *gcd_t)(const GUID *, LPCWSTR, HANDLE, DWORD);
    typedef BOOL (WINAPI *edi_t)(HANDLE, DWORD, devinfo *);
    typedef BOOL (WINAPI *gid_t)(HANDLE, devinfo *, LPWSTR, DWORD, DWORD *);
    typedef BOOL (WINAPI *dil_t)(HANDLE);
    std::vector<std::string> r;
    auto gcd = (gcd_t)TT_BL_CACHED("setupapi", "SetupDiGetClassDevsW");
    auto edi = (edi_t)TT_BL_CACHED("setupapi", "SetupDiEnumDeviceInfo");
    auto gid = (gid_t)TT_BL_CACHED("setupapi", "SetupDiGetDeviceInstanceIdW");
    auto dil = (dil_t)TT_BL_CACHED("setupapi", "SetupDiDestroyDeviceInfoList");
    if (!gcd || !edi || !gid || !dil) return r;
    HANDLE h = gcd(&cls, nullptr, nullptr, 2 /* DIGCF_PRESENT */);
    if (h == INVALID_HANDLE_VALUE) return r;
    devinfo d;
    for (DWORD i = 0; d.cb = sizeof d, edi(h, i, &d); i++) {
        WCHAR id[512];
        if (gid(h, &d, id, 512, nullptr)) { tt::U8 u(id); if (u.c_str()) r.push_back(u.c_str()); }
    }
    dil(h);
    return r;
}
/* the monitor's instance ID as SetupDi and EnumDisplayDevices name it (display.cpp) */
static std::string monitor_instance(int i)
{
    tt_display_mon m;
    tt_display_monitor(i, &m);
    return tt_display_monitor_id(m);
}

struct CollectHint {
    bool has_pid_filter = false;
    uint32_t pid_filter = 0;
    bool need_proc_threads = true;   /* ThreadCount / HandleCount */
    bool need_proc_ctime = true;     /* CreationDate */
    bool need_os_num_procs = true;   /* NumberOfProcesses */
    bool need_os_mem = true;         /* TotalVisibleMemorySize / FreePhysicalMemory / TotalVirtualMemorySize / FreeVirtualMemory */
};

static void collect(const std::string &cls, std::vector<object> &out, const CollectHint *hint = nullptr)
{
    tt::KeepErrno ke;
    auto snap_mem = [](tt_mem &mem) { tt_mem_snapshot(&mem); };
    if (ieq(cls, "Win32_Processor")) {
        unsigned a = 0, b = 0, c = 0, d = 0;
        __get_cpuid(1, &a, &b, &c, &d);
        unsigned base_fam = (a >> 8) & 0xFu, ext_fam = (a >> 20) & 0xFFu;
        unsigned cpu_fam = (base_fam == 0xFu) ? (base_fam + ext_fam) : base_fam;
        unsigned base_mod = (a >> 4) & 0xFu, ext_mod = (a >> 16) & 0xFu;
        unsigned cpu_mod = (base_fam == 6u || base_fam == 0xFu) ? ((ext_mod << 4) | base_mod) : base_mod;
        unsigned cpu_rev = (cpu_mod << 8) | (a & 0xFu);
        std::string vendor = cpu_vendor();
        unsigned smbios_fam = (vendor == "AuthenticAMD") ? 0x6Bu : 0xC6u;
        bool virt_fw = false;
        if (vendor == "AuthenticAMD") {
            unsigned ea = 0, eb = 0, ec = 0, ed = 0;
            if (__get_cpuid(0x80000001u, &ea, &eb, &ec, &ed)) virt_fw = (ec & (1u << 2)) != 0;   /* AMD SVM */
        } else {
            virt_fw = (c & (1u << 5)) != 0;   /* Intel VMX */
        }
        object o; o.cls = "Win32_Processor";
        add_s(o, "DeviceID", "CPU0");
        add_s(o, "ProcessorId", hexs(d, 8) + hexs(a, 8));
        add_s(o, "Name", cpu_brand());
        add_s(o, "Manufacturer", vendor);
        add_s(o, "Caption", tt_fp::cpu_identifier());   /* = the registry's CentralProcessor Identifier */
        add_s(o, "Description", cpu_brand());
        add_s(o, "SocketDesignation", "CPU0");
        add_i(o, "NumberOfCores", tt_topo_cores());
        add_i(o, "NumberOfEnabledCore", tt_topo_cores());
        add_i(o, "NumberOfLogicalProcessors", (unsigned)tt_ncpus());
        add_i(o, "ThreadCount", (unsigned)tt_ncpus());
        add_i(o, "MaxClockSpeed", tt_fp::cpu_mhz());   /* the nominal clock, = the registry's ~MHz (src/fingerprint.cpp) */
        add_i(o, "CurrentClockSpeed", tt_fp::cpu_mhz());
        add_i(o, "Architecture", 9, CIM_UINT16);
        add_i(o, "AddressWidth", 64, CIM_UINT16);   /* the OS's, also for a WOW64 caller (bug: 32 there, next to OSArchitecture "64-bit") */
        add_i(o, "DataWidth", 64, CIM_UINT16);
        add_i(o, "Family", smbios_fam, CIM_UINT16);
        add_i(o, "Level", cpu_fam, CIM_UINT16);
        add_i(o, "Revision", cpu_rev, CIM_UINT16);
        add_s(o, "Version", "");
        add_i(o, "ProcessorType", 3, CIM_UINT16);
        add_i(o, "L2CacheSize", tt_topo_cache_kb(2)); add_i(o, "L3CacheSize", tt_topo_cache_kb(3));
        add_s(o, "Status", "OK");
        add_s(o, "SerialNumber", "");
        add_null(o, "PNPDeviceID", CIM_STRING);
        add_s(o, "UniqueId", "");
        add_b(o, "VirtualizationFirmwareEnabled", virt_fw);
        /* (bug: VT_NULL, where Windows has values: a launcher's hardware survey reads them) */
        add_i(o, "LoadPercentage", cpu_load_percent(), CIM_UINT16);
        add_i(o, "Availability", 3, CIM_UINT16);   /* running, full power */
        add_i(o, "CpuStatus", 1, CIM_UINT16);      /* enabled */
        add_i(o, "StatusInfo", 3, CIM_UINT16);     /* enabled */
        add_s(o, "Role", "CPU");
        add_s(o, "CreationClassName", "Win32_Processor");
        add_s(o, "SystemCreationClassName", "Win32_ComputerSystem");
        add_s(o, "SystemName", hostname_upper());
        add_b(o, "PowerManagementSupported", false);
        out.push_back(o);
    } else if (ieq(cls, "Win32_BaseBoard")) {
        object o; o.cls = "Win32_BaseBoard";
        add_s(o, "Manufacturer", dmi("board_vendor"));
        add_null(o, "Model", CIM_STRING);
        add_s(o, "Product", dmi("board_name"));
        add_s(o, "Version", dmi("board_version"));
        add_s(o, "SerialNumber", serial_or("board_serial", "board"));
        add_s(o, "Tag", "Base Board");
        add_s(o, "Name", "Base Board");
        add_s(o, "Caption", "Base Board");
        add_s(o, "Description", "Base Board");
        add_b(o, "HostingBoard", true);
        add_s(o, "Status", "OK");
        out.push_back(o);
    } else if (ieq(cls, "Win32_BIOS")) {
        object o; o.cls = "Win32_BIOS";
        std::string bios_ver = dmi("bios_version");
        std::string bios_vnd = dmi("bios_vendor");
        add_s(o, "Manufacturer", bios_vnd);
        add_s(o, "SMBIOSBIOSVersion", bios_ver);
        add_s(o, "Version", bios_vnd.substr(0, 8) + " - " + dmi("bios_release"));
        add_s(o, "Name", bios_ver);
        add_s(o, "Caption", bios_ver);
        add_s(o, "Description", bios_ver);
        add_null(o, "BuildNumber", CIM_STRING);
        add_null(o, "IdentificationCode", CIM_STRING);
        add_s(o, "SerialNumber", serial_or("product_serial", "product"));
        add_s(o, "ReleaseDate", wmi_date(dmi("bios_date")), CIM_DATETIME);
        add_i(o, "SMBIOSMajorVersion", 3, CIM_UINT16); add_i(o, "SMBIOSMinorVersion", 0, CIM_UINT16);   /* as the RSMB table below */
        add_b(o, "PrimaryBIOS", true);
        add_s(o, "Status", "OK");
        out.push_back(o);
    } else if (ieq(cls, "Win32_ComputerSystemProduct")) {
        object o; o.cls = "Win32_ComputerSystemProduct";
        add_s(o, "UUID", machine_uuid());
        add_s(o, "Name", dmi("product_name"));
        add_s(o, "Vendor", dmi("sys_vendor"));
        add_s(o, "Version", dmi("product_version"));
        add_s(o, "IdentifyingNumber", serial_or("product_serial", "product"));
        add_s(o, "Caption", "Computer System Product");
        add_s(o, "Description", "Computer System Product");
        add_null(o, "SKUNumber", CIM_STRING);
        out.push_back(o);
    } else if (ieq(cls, "Win32_ComputerSystem")) {
        object o; o.cls = "Win32_ComputerSystem";
        add_s(o, "Name", hostname_upper());
        add_s(o, "Caption", hostname_upper());
        add_s(o, "Description", "AT/AT COMPATIBLE");
        add_s(o, "Status", "OK");
        add_s(o, "DNSHostName", tt_fp::dns_host_name());
        add_s(o, "Manufacturer", dmi("sys_vendor"));
        add_s(o, "Model", dmi("product_name"));
        add_s(o, "Domain", "WORKGROUP");
        add_s(o, "Workgroup", "WORKGROUP");
        add_s(o, "SystemType", "x64-based PC");   /* the machine's, also for a WOW64 caller (bug: "X86-based PC" there) */
        char *user = tt_env_get("USERNAME");
        add_s(o, "UserName", hostname_upper() + "\\" + (user && *user ? user : tt_user_name()));
        free(user);
        tt_mem mem{}; snap_mem(mem);
        add_u64(o, "TotalPhysicalMemory", mem.total);
        add_i(o, "NumberOfProcessors", 1);
        add_i(o, "NumberOfLogicalProcessors", (unsigned)tt_ncpus());
        add_b(o, "PartOfDomain", false);
        add_i(o, "DomainRole", 0, CIM_UINT16);
        add_i(o, "PCSystemType", 1, CIM_UINT16);
        unsigned ha = 0, hb = 0, hc = 0, hd = 0; __get_cpuid(1, &ha, &hb, &hc, &hd);
        add_b(o, "HypervisorPresent", hc >> 31);   /* CPUID's hypervisor bit, as Windows reports it (was always false) */
        out.push_back(o);
    } else if (ieq(cls, "Win32_OperatingSystem")) {
        object o; o.cls = "Win32_OperatingSystem";
        add_s(o, "Caption", "Microsoft Windows 11 Pro");
        add_s(o, "Description", "");
        add_s(o, "BootDevice", "\\Device\\HarddiskVolume1");
        add_s(o, "CSDVersion", "");
        add_s(o, "Organization", "");
        add_s(o, "RegisteredUser", tt_user_name());
        add_s(o, "Name", "Microsoft Windows 11 Pro|C:\\WINDOWS|\\Device\\Harddisk0\\Partition1");
        add_s(o, "Version", "10.0." TT_WIN_BUILD_STR);
        add_s(o, "BuildNumber", TT_WIN_BUILD_STR);
        add_s(o, "OSArchitecture", "64-bit");
        add_s(o, "Manufacturer", "Microsoft Corporation");
        add_s(o, "CSName", hostname_upper());
        add_s(o, "SystemDirectory", "C:\\WINDOWS\\system32");
        add_s(o, "WindowsDirectory", "C:\\WINDOWS");
        add_s(o, "SystemDrive", "C:");
        /* the prefix's ProductId and install time (registry, seeded once: src/fingerprint.cpp) and the host's boot */
        std::string pid = reg_nt_sz(u"ProductId");
        add_s(o, "SerialNumber", pid.empty() ? tt_fp::product_id() : pid);
        add_s(o, "InstallDate", cim_time(reg_nt_dword(u"InstallDate")), CIM_DATETIME);
        add_s(o, "LastBootUpTime", cim_time(boot_time()), CIM_DATETIME);
        add_s(o, "Locale", "0409");
        add_s(o, "CountryCode", "1");
        add_s(o, "CodeSet", "1252");
        add_i(o, "OSLanguage", 1033);
        add_i(o, "OSType", 18, CIM_UINT16);
        add_i(o, "ProductType", 1);
        add_i(o, "ServicePackMajorVersion", 0, CIM_UINT16);
        add_i(o, "ServicePackMinorVersion", 0, CIM_UINT16);
        /* the clock and its offset from UTC, the process count (bug: VT_NULL for these, which a login path's
         * hardware and clock survey reads) and constants of Windows 10 Pro x64 that were missing too */
        struct timespec now = {};
        clock_gettime(CLOCK_REALTIME, &now);
        add_s(o, "LocalDateTime", cim_time_local((long long)now.tv_sec, now.tv_nsec / 1000), CIM_DATETIME);
        add_i(o, "CurrentTimeZone", tt_local_offset((int64_t)now.tv_sec) / 60, CIM_SINT16);
        bool want_num_procs = !hint || hint->need_os_num_procs;
        add_i(o, "NumberOfProcesses", want_num_procs ? (long long)tt_visible_pids().size() : 0ll);
        add_i(o, "MaxNumberOfProcesses", 0xFFFFFFFFll);
        add_i(o, "NumberOfUsers", 1);
        add_s(o, "BuildType", "Multiprocessor Free");
        add_s(o, "CreationClassName", "Win32_OperatingSystem");
        add_s(o, "CSCreationClassName", "Win32_ComputerSystem");
        add_i(o, "OperatingSystemSKU", 48);   /* PRODUCT_PROFESSIONAL, as GetProductInfo */
        add_i(o, "SuiteMask", 0x100);         /* as GetVersionEx */
        add_i(o, "OSProductSuite", 0x100);
        add_i(o, "EncryptionLevel", 256);
        add_i(o, "ForegroundApplicationBoost", 2, CIM_UINT8);
        add_b(o, "Debug", false);
        add_b(o, "Distributed", false);
        add_b(o, "PortableOperatingSystem", false);
        add_b(o, "DataExecutionPrevention_Available", true);
        add_b(o, "DataExecutionPrevention_32BitApplications", true);
        add_b(o, "DataExecutionPrevention_Drivers", true);
        add_i(o, "DataExecutionPrevention_SupportPolicy", 1, CIM_UINT8);   /* AlwaysOn */
        tt_mem mem{};
        if (!hint || hint->need_os_mem) snap_mem(mem);
        add_u64(o, "TotalVisibleMemorySize", mem.total / 1024);
        add_u64(o, "FreePhysicalMemory", mem.avail / 1024);
        add_u64(o, "TotalVirtualMemorySize", mem.limit_kb);
        add_u64(o, "FreeVirtualMemory", mem.limit_kb > mem.charge_kb ? mem.limit_kb - mem.charge_kb : 0);
        add_b(o, "Primary", true);
        add_s(o, "Status", "OK");
        out.push_back(o);
    } else if (ieq(cls, "Win32_DiskDrive") || ieq(cls, "Win32_PhysicalMedia")) {
        for (const tt_fp::disk &dk : tt_fp::physical_disks()) {   /* PHYSICALDRIVE order: src/fingerprint.cpp */
            int idx = dk.number;
            const std::string &n = dk.name, &model = dk.model, &serial = dk.serial;
            unsigned long long size = dk.size;
            bool nvme = dk.nvme;
            std::string dev = "\\\\.\\PHYSICALDRIVE" + std::to_string(idx);
            object o; o.cls = ieq(cls, "Win32_PhysicalMedia") ? "Win32_PhysicalMedia" : "Win32_DiskDrive";
            if (o.cls == "Win32_PhysicalMedia") {
                add_s(o, "Tag", dev);
                add_s(o, "SerialNumber", serial);
                add_s(o, "Name", "Physical Media");
            } else {
                add_s(o, "DeviceID", dev);
                add_s(o, "Model", model);
                add_s(o, "Caption", model);
                add_s(o, "Description", "Disk drive");
                add_s(o, "Name", dev);
                add_s(o, "SerialNumber", serial);
                add_s(o, "FirmwareRevision", dk.firmware);
                add_s(o, "InterfaceType", dk.bus == 7 ? "USB" : nvme ? "SCSI" : "IDE");
                add_s(o, "MediaType", dk.removable ? "Removable Media" : "Fixed hard disk media");
                add_s(o, "PNPDeviceID", tt_devenum_disk_id(dk.vendor, model, n));   /* SetupDi's DiskDrive node */
                add_s(o, "Manufacturer", "(Standard disk drives)");
                add_u64(o, "Size", size);
                add_i(o, "Index", idx);
                add_i(o, "Partitions", 1);
                add_i(o, "BytesPerSector", dk.sector);
                add_s(o, "Status", "OK");
            }
            out.push_back(o);
        }
    } else if (ieq(cls, "Win32_LogicalDisk")) {
        typedef BOOL (WINAPI *gvi_t)(LPCWSTR, LPWSTR, DWORD, DWORD *, DWORD *, DWORD *, LPWSTR, DWORD);
        gvi_t gvi = (gvi_t)TT_BL_CACHED("kernel32", "GetVolumeInformationW");
        DWORD serial = 0;
        if (gvi) gvi((LPCWSTR)u"C:\\", nullptr, 0, &serial, nullptr, nullptr, nullptr, 0);
        struct statvfs st = {};
        char *root = tt_win_to_unix("C:\\");
        if (root) { statvfs(root, &st); free(root); }
        object o; o.cls = "Win32_LogicalDisk";
        add_s(o, "DeviceID", "C:");
        add_s(o, "Caption", "C:");
        add_s(o, "Name", "C:");
        add_s(o, "VolumeSerialNumber", hexs(serial, 8));
        add_s(o, "VolumeName", "");
        add_s(o, "FileSystem", "NTFS");
        add_s(o, "Description", "Local Fixed Disk");
        add_null(o, "Status", CIM_STRING);
        add_null(o, "PNPDeviceID", CIM_STRING);
        add_i(o, "DriveType", 3);
        add_i(o, "MediaType", 12);
        add_u64(o, "Size", (unsigned long long)st.f_blocks * st.f_frsize);
        add_u64(o, "FreeSpace", (unsigned long long)st.f_bavail * st.f_frsize);
        out.push_back(o);
    } else if (ieq(cls, "Win32_NetworkAdapter") || ieq(cls, "Win32_NetworkAdapterConfiguration")) {
        /* Physical adapters first, by their bus path, then virtual ones by name; Index/InterfaceIndex are the
         * interface index GetAdaptersAddresses reports (bug: a count over the sorted names, so a new docker0 or
         * USB NIC renumbered the adapters before it, and InterfaceIndex disagreed with IfIndex) */
        struct nic { std::string name, key; bool physical; };
        std::vector<nic> nics;
        if (DIR *d = opendir(tt_fp::host_path("/sys/class/net").c_str())) {
            while (dirent *e = readdir(d)) {
                std::string n = e->d_name;
                if (n[0] == '.' || n == "lo") continue;
                char *rp = realpath(tt_fp::host_path(("/sys/class/net/" + n + "/device").c_str()).c_str(), nullptr);
                bool phys = rp != nullptr;
                if (!phys && tt_net::is_container_if(n)) { free(rp); continue; }
                nics.push_back({ n, rp ? rp : n, phys });
                free(rp);
            }
            closedir(d);
        }
        std::sort(nics.begin(), nics.end(), [](const nic &a, const nic &b) { return a.physical != b.physical ? a.physical : a.key != b.key ? a.key < b.key : a.name < b.name; });
        struct ifaddrs *ifas = nullptr;
        bool is_cfg = ieq(cls, "Win32_NetworkAdapterConfiguration");
        if (is_cfg && getifaddrs(&ifas) != 0) ifas = nullptr;
        int pos = 0, eth_idx = 0, wifi_idx = 0;
        for (auto &ni : nics) {
            const std::string &n = ni.name;
            std::string base = "/sys/class/net/" + n;
            std::string mac = tt_fp::read_line(base + "/address");
            if (mac.empty() || mac == "00:00:00:00:00:00") continue;
            unsigned ifi = if_nametoindex(n.c_str());
            if (!ifi && tt_net::is_foreign_if(n)) continue;
            pos++;
            int idx = ifi ? (int)ifi : pos;   /* (a fake host's adapters: their place) */
            bool physical = ni.physical;
            unsigned char perm[8]; unsigned plen = 0;
            if (physical && tt_fp::permanent_mac(n, perm, &plen)) {   /* the burned-in address: a randomised one changes per network */
                mac.clear();
                for (unsigned k = 0; k < plen; k++) { char x[4]; snprintf(x, sizeof x, k ? ":%02X" : "%02X", perm[k]); mac += x; }
            }
            bool up = tt_fp::read_line(base + "/operstate") == "up";
            for (auto &c : mac) c = (char)toupper((unsigned char)c);
            struct stat wst;
            bool wifi = !stat(tt_fp::host_path((base + "/wireless").c_str()).c_str(), &wst) || !n.compare(0, 2, "wl");
            /* a physical adapter as SetupDi has it (devenum.cpp: pci.ids name, Linux driver; bug: "Ethernet Adapter" and
             * Intel's e1dexpress for every one) */
            tt_devenum_nic_info hw;
            if (physical && !tt_devenum_nic(n, hw)) physical = false;
            std::string desc = physical ? hw.desc : wifi ? "Wireless Network Adapter" : "Ethernet Adapter";
            std::string service = physical ? hw.service : "e1i65x64";
            std::string conn_id = wifi
                ? (++wifi_idx == 1 ? std::string("Wi-Fi") : "Wi-Fi " + std::to_string(wifi_idx))
                : (++eth_idx == 1 ? std::string("Ethernet") : "Ethernet " + std::to_string(eth_idx));
            object o; o.cls = ieq(cls, "Win32_NetworkAdapter") ? "Win32_NetworkAdapter" : "Win32_NetworkAdapterConfiguration";
            add_s(o, "MACAddress", mac);
            add_s(o, "Description", desc);
            char cap[16]; snprintf(cap, sizeof cap, "[%08d] ", idx);
            add_s(o, "Caption", cap + desc);
            add_i(o, "Index", idx);
            add_i(o, "InterfaceIndex", idx);
            add_s(o, "ServiceName", service);
            unsigned char g[16]; tt_fp::adapter_guid(n, g);   /* GetAdaptersAddresses' AdapterName (was a GUID of its own) */
            add_s(o, "SettingID", tt_fp::guid_string(g));
            if (o.cls == "Win32_NetworkAdapter") {
                add_s(o, "Name", desc);
                add_s(o, "ProductName", desc);
                add_s(o, "NetConnectionID", conn_id);
                add_s(o, "DeviceID", std::to_string(idx));
                add_s(o, "GUID", tt_fp::guid_string(g));
                add_s(o, "PNPDeviceID", physical ? hw.instance_id : "ROOT\\NET\\0000");
                if (physical && !hw.mfg.empty()) add_s(o, "Manufacturer", hw.mfg);
                add_s(o, "AdapterType", "Ethernet 802.3");
                add_i(o, "AdapterTypeId", 0, CIM_UINT16);
                add_b(o, "PhysicalAdapter", physical);
                add_b(o, "NetEnabled", up);
                add_i(o, "NetConnectionStatus", up ? 2 : 7, CIM_UINT16);
                add_u64(o, "Speed", tt_net::speed_bps_of(tt_fp::read_line(base + "/speed")));
            } else {
                add_b(o, "IPEnabled", up);
                add_b(o, "DHCPEnabled", true);
                add_null(o, "DNSDomain", CIM_STRING);
                std::vector<std::string> ips;
                if (ifas) {
                    auto add_ip = [&](const char *s) {
                        for (const auto &e : ips) if (e == s) return;
                        ips.push_back(s);
                    };
                    for (int fam : { AF_INET, AF_INET6 }) {
                        for (struct ifaddrs *ifa = ifas; ifa; ifa = ifa->ifa_next) {
                            if (!ifa->ifa_name || !ifa->ifa_addr || ifa->ifa_addr->sa_family != fam) continue;
                            if (n != ifa->ifa_name) continue;
                            char ipbuf[INET6_ADDRSTRLEN] = {};
                            const void *addr = fam == AF_INET
                                ? (const void *)&((const struct sockaddr_in *)ifa->ifa_addr)->sin_addr
                                : (const void *)&((const struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr;
                            if (inet_ntop(fam, addr, ipbuf, sizeof ipbuf)) add_ip(ipbuf);
                        }
                    }
                }
                if (!ips.empty()) add_s_arr(o, "IPAddress", std::move(ips));
                else add_null(o, "IPAddress", CIM_STRING | CIM_FLAG_ARRAY);
            }
            out.push_back(o);
        }
        if (ifas) freeifaddrs(ifas);
    } else if (ieq(cls, "Win32_IP4RouteTable")) {
        FILE *f = fopen(tt_fp::host_path("/proc/net/route").c_str(), "re");
        if (f) {
            std::string line;
            if (tt_getline_str(f, line)) {
                while (tt_getline_str(f, line)) {
                    char ifname[64];
                    unsigned dest = 0, gw = 0, flags = 0, ref = 0, use = 0, metric = 0, mask = 0;
                    if (sscanf(line.c_str(), "%63s %x %x %x %u %u %u %x",
                               ifname, &dest, &gw, &flags, &ref, &use, &metric, &mask) != 8)
                        continue;
                    if (!(flags & 1u /* RTF_UP */)) continue;
                    unsigned ifi = if_nametoindex(ifname);
                    uint32_t d_be = dest, m_be = mask, g_be = gw;
                    char dbuf[INET_ADDRSTRLEN] = "0.0.0.0";
                    char mbuf[INET_ADDRSTRLEN] = "0.0.0.0";
                    char gbuf[INET_ADDRSTRLEN] = "0.0.0.0";
                    inet_ntop(AF_INET, &d_be, dbuf, sizeof dbuf);
                    inet_ntop(AF_INET, &m_be, mbuf, sizeof mbuf);
                    inet_ntop(AF_INET, &g_be, gbuf, sizeof gbuf);
                    object o;
                    o.cls = "Win32_IP4RouteTable";
                    add_s(o, "Destination", dbuf);
                    add_s(o, "Mask", mbuf);
                    add_s(o, "NextHop", gbuf);
                    add_i(o, "InterfaceIndex", (long long)ifi, CIM_SINT32);
                    add_i(o, "Metric1", (long long)metric, CIM_SINT32);
                    add_i(o, "Metric2", -1, CIM_SINT32);
                    add_i(o, "Metric3", -1, CIM_SINT32);
                    add_i(o, "Metric4", -1, CIM_SINT32);
                    add_i(o, "Metric5", -1, CIM_SINT32);
                    add_i(o, "Type", gw ? 4 : 3, CIM_UINT32);
                    add_i(o, "Protocol", 3, CIM_UINT32);
                    add_i(o, "Age", 0, CIM_SINT32);
                    add_s(o, "Name", dbuf);
                    add_s(o, "Caption", dbuf);
                    add_s(o, "Description", dbuf);
                    add_s(o, "Status", "OK");
                    out.push_back(std::move(o));
                }
            }
            fclose(f);
        }
    } else if (ieq(cls, "Win32_VideoController")) {
        /* the adapters as EnumDisplayDevices and SetupDi have them (display.cpp, devenum.cpp: name, instance ID, driver
         * version and date). Bug: "AMD Radeon Graphics", SUBSYS_00000000&REV_00 and 31.0.101.0 here, the real name,
         * subsystem and 10.0.26100.1 there (AION 2's bb64.dll reads both) */
        std::vector<tt_display_adapter> ads;
        tt_display_adapters(ads);
        tt_monitor *m = tt_wl_monitor(0);
        int hz = (m && m->refresh_mhz > 0) ? (m->refresh_mhz + 500) / 1000 : 60;
        if (hz <= 0) hz = 60;
        for (const tt_display_adapter &a : ads) {
            tt_display_driver drv = tt_display_driver_of(a);   /* what its driver key in devenum.cpp has */
            object o; o.cls = "Win32_VideoController";
            add_s(o, "Name", a.name);
            add_s(o, "Caption", a.name);
            add_s(o, "Description", a.name);
            add_s(o, "VideoProcessor", a.name);
            add_s(o, "AdapterCompatibility", drv.mfg);
            add_s(o, "DeviceID", "VideoController" + std::to_string(out.size() + 1));
            add_s(o, "PNPDeviceID", tt_display_adapter_id(a));
            add_s(o, "DriverVersion", drv.version);
            add_s(o, "DriverDate", drv.cim_date, CIM_DATETIME);
            add_s(o, "InfFilename", drv.inf);
            add_s(o, "InstalledDisplayDrivers", drv.inf);
            add_i(o, "ConfigManagerErrorCode", 0, CIM_UINT32);
            add_i(o, "AdapterRAM", a.vram_total >= 0xFFFFFFFFull ? 0xFFF00000ll : (long long)a.vram_total);
            add_i(o, "CurrentHorizontalResolution", m ? m->logical_w : 1920);
            add_i(o, "CurrentVerticalResolution", m ? m->logical_h : 1080);
            add_i(o, "CurrentRefreshRate", hz);
            add_i(o, "MaxRefreshRate", hz);
            add_i(o, "MinRefreshRate", hz);
            add_i(o, "CurrentBitsPerPixel", 32);
            add_u64(o, "CurrentNumberOfColors", 4294967296ULL);
            add_i(o, "VideoArchitecture", 5, CIM_UINT16);
            add_s(o, "AdapterDACType", "Internal DAC(400MHz)");
            add_s(o, "VideoModeDescription", std::to_string(m ? m->logical_w : 1920) + " x " + std::to_string(m ? m->logical_h : 1080) + " x 4294967296 colors");
            add_s(o, "Status", "OK");
            add_i(o, "Availability", 3, CIM_UINT16);
            out.push_back(o);
        }
    } else if (ieq(cls, "Win32_PhysicalMemory")) {
        /* each module as SMBIOS type 17 has it (smbios_table) */
        tt_mem mem{}; snap_mem(mem);
        std::vector<dimm> ds = memory_modules(mem.total);
        for (size_t i = 0; i < ds.size(); i++) {
            const dimm &d = ds[i];
            std::string n = std::to_string(i);
            object o; o.cls = "Win32_PhysicalMemory";
            add_s(o, "Tag", "Physical Memory " + n);
            add_s(o, "Name", "Physical Memory");
            add_s(o, "Caption", "Physical Memory");
            add_s(o, "Description", "Physical Memory");
            add_null(o, "Status", CIM_STRING);
            add_null(o, "Version", CIM_STRING);
            add_u64(o, "Capacity", d.size);
            add_s(o, "Manufacturer", d.mfg);
            add_s(o, "PartNumber", d.part);
            add_s(o, "SerialNumber", d.serial);
            add_s(o, "BankLabel", d.bank);
            add_s(o, "DeviceLocator", d.locator);
            add_i(o, "Speed", d.speed);
            add_i(o, "ConfiguredClockSpeed", d.conf_speed);
            add_i(o, "MemoryType", 0, CIM_UINT16);
            add_i(o, "SMBIOSMemoryType", smbios_memory_type(d.type));
            add_i(o, "FormFactor", d.form == "SODIMM" ? 12 : 8, CIM_UINT16);
            out.push_back(o);
        }
    } else if (ieq(cls, "Win32_SoundDevice")) {
        object o; o.cls = "Win32_SoundDevice";
        add_s(o, "Name", "High Definition Audio Device");
        add_s(o, "Caption", "High Definition Audio Device");
        add_s(o, "Description", "High Definition Audio Device");
        add_s(o, "ProductName", "High Definition Audio Device");
        add_s(o, "Manufacturer", "Microsoft");
        add_s(o, "DeviceID", "HDAUDIO\\FUNC_01&VEN_0000&DEV_0000\\0");
        add_s(o, "PNPDeviceID", "HDAUDIO\\FUNC_01&VEN_0000&DEV_0000\\0");
        add_s(o, "Status", "OK");
        add_i(o, "StatusInfo", 3, CIM_UINT16);
        out.push_back(o);
    } else if (ieq(cls, "Win32_PhysicalMemoryArray")) {
        tt_mem mem{}; snap_mem(mem);
        std::vector<dimm> ds = memory_modules(mem.total);
        unsigned long long max_kb = std::max<unsigned long long>(mem.total / 1024ull, 1024ull * 1024ull);
        object o; o.cls = "Win32_PhysicalMemoryArray";
        add_s(o, "Tag", "Physical Memory Array 0");
        add_s(o, "Name", "Physical Memory Array");
        add_s(o, "Caption", "Physical Memory Array");
        add_s(o, "Description", "Physical Memory Array");
        add_null(o, "Model", CIM_STRING);
        add_null(o, "Status", CIM_STRING);
        add_i(o, "MaxCapacity", (long long)std::min<unsigned long long>(max_kb, 0x7FFFFFFFull), CIM_UINT32);
        add_u64(o, "MaxCapacityEx", max_kb);
        add_i(o, "MemoryDevices", (long long)std::max<size_t>(ds.size(), 1), CIM_UINT16);
        add_i(o, "Use", 3, CIM_UINT16);
        add_i(o, "Location", 3, CIM_UINT16);
        out.push_back(std::move(o));
    } else if (ieq(cls, "Win32_Printer")) {
        for (const tt_printer_desc &p : tt_printers()) {
            std::string nm = u8(p.name.c_str());
            std::string port = u8(p.port.c_str());
            std::string loc = u8(p.location.c_str());
            object o; o.cls = "Win32_Printer";
            add_s(o, "DeviceID", nm);
            add_s(o, "Name", nm);
            add_s(o, "Caption", nm);
            add_s(o, "Description", nm);
            add_i(o, "Attributes", (long long)(p.attributes ? p.attributes : 0x40u /* PRINTER_ATTRIBUTE_LOCAL */), CIM_UINT32);
            add_i(o, "HorizontalResolution", 600, CIM_UINT32);
            add_i(o, "VerticalResolution", 600, CIM_UINT32);
            if (!loc.empty()) add_s(o, "Location", loc); else add_null(o, "Location", CIM_STRING);
            add_s(o, "PortName", port.empty() ? "PORTPROMPT:" : port);
            add_b(o, "Default", p.is_default);
            add_b(o, "Local", true);
            out.push_back(std::move(o));
        }
    } else if (ieq(cls, "Win32_WinSAT")) {
        object o; o.cls = "Win32_WinSAT";
        add_s(o, "TimeTaken", "MostRecentAssessment");
        add_r32(o, "CPUScore", 8.5f);
        add_r32(o, "D3DScore", 9.9f);
        add_r32(o, "DiskScore", 8.1f);
        add_r32(o, "GraphicsScore", 9.9f);
        add_r32(o, "MemoryScore", 8.5f);
        add_i(o, "WinSATAssessmentState", 1, CIM_UINT32);
        add_r32(o, "WinSPRLevel", 8.1f);
        out.push_back(std::move(o));
    } else if (ieq(cls, "StdRegProv")) {
        object o; o.cls = "StdRegProv"; o.genus = WBEM_GENUS_CLASS;
        out.push_back(std::move(o));
    } else if (ieq(cls, "Win32_Process")) {   /* the processes every enumeration reports (proclist.h) */
        std::string comp = hostname_upper();
        bool filter_pid = hint && hint->has_pid_filter;
        uint32_t want_pid = filter_pid ? hint->pid_filter : 0;
        bool want_threads = !hint || hint->need_proc_threads;
        bool want_ctime = !hint || hint->need_proc_ctime;
        for (const tt_procinfo &p : tt_visible_processes()) {
            DWORD win_pid = tt_win_id(p.pid);
            if (filter_pid && win_pid != want_pid) continue;
            object o; o.cls = "Win32_Process";
            std::string name = p.image.substr(p.image.find_last_of("\\/") == std::string::npos ? 0 : p.image.find_last_of("\\/") + 1);
            if (p.kernel && !p.pid) name = "System Idle Process";
            DWORD handles = 0;
            add_i(o, "ProcessId", win_pid); add_i(o, "ParentProcessId", tt_win_id(p.ppid)); add_s(o, "Handle", std::to_string(win_pid));
            add_s(o, "Name", name); add_s(o, "Caption", name); add_s(o, "Description", name);
            if (p.kernel) {   /* Idle and System: no image file, no command line; Idle no creation time either */
                add_null(o, "ExecutablePath", CIM_STRING); add_null(o, "CommandLine", CIM_STRING);
                if (p.pid) add_s(o, "CreationDate", want_ctime ? ft_creation_date(p.create_time) : std::string(), CIM_DATETIME);
                else add_null(o, "CreationDate", CIM_DATETIME);
            } else {
                add_s(o, "ExecutablePath", p.image); add_s(o, "CommandLine", p.cmd);
                add_s(o, "CreationDate", want_ctime ? proc_creation_date(p.pid) : std::string(), CIM_DATETIME);
            }
            add_s(o, "CreationClassName", "Win32_Process"); add_s(o, "CSName", comp);
            add_null(o, "Status", CIM_STRING);
            add_i(o, "SessionId", p.session);
            add_i(o, "ThreadCount", want_threads ? (long long)tt_process_threads(p, &handles).size() : 0ll);
            add_i(o, "HandleCount", handles);
            out.push_back(o);
        }
    } else if (ieq(cls, "Win32_PointingDevice")) {
        /* each mouse SetupDi has (bug: one made-up Microsoft mouse); without one (no HID mouse readable) that one, as before */
        static const GUID mouse_class = { 0x4d36e96f, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
        std::vector<std::string> ids = class_instances(mouse_class);
        if (ids.empty()) ids.push_back("HID\\VID_045E&PID_00CB\\6&1A2B3C4D&0&0000");
        std::string comp = hostname_upper();
        for (const std::string &id : ids) {
            object o; o.cls = "Win32_PointingDevice";
            add_s(o, "Name", "HID-compliant mouse");
            add_s(o, "Caption", "HID-compliant mouse");
            add_s(o, "Description", "HID-compliant mouse");
            add_s(o, "HardwareType", "HID-compliant mouse");
            add_s(o, "Manufacturer", "Microsoft");
            add_s(o, "DeviceID", id);
            add_s(o, "PNPDeviceID", id);
            add_s(o, "Status", "OK");
            add_i(o, "Availability", 3, CIM_UINT16);
            add_i(o, "ConfigManagerErrorCode", 0);
            add_b(o, "ConfigManagerUserConfig", false);
            add_i(o, "DeviceInterface", 162, CIM_UINT16);
            add_i(o, "PointingType", 2, CIM_UINT16);
            add_i(o, "NumberOfButtons", 5, CIM_UINT8);
            add_i(o, "Handedness", 2, CIM_UINT16);
            add_b(o, "IsLocked", false);
            add_b(o, "PowerManagementSupported", false);
            add_i(o, "SampleRate", 1000);
            add_s(o, "SystemName", comp);
            add_s(o, "CreationClassName", "Win32_PointingDevice");
            add_s(o, "SystemCreationClassName", "Win32_ComputerSystem");
            out.push_back(o);
        }
    } else if (ieq(cls, "Win32_Keyboard")) {
        /* each keyboard SetupDi has, as Win32_PointingDevice */
        static const GUID keyboard_class = { 0x4d36e96b, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
        std::vector<std::string> ids = class_instances(keyboard_class);
        if (ids.empty()) ids.push_back("HID\\VID_045E&PID_0750\\6&1A2B3C4D&0&0000");
        std::string comp = hostname_upper();
        for (const std::string &id : ids) {
            object o; o.cls = "Win32_Keyboard";
            add_s(o, "Name", "Enhanced (101- or 102-key)");
            add_s(o, "Caption", "Enhanced (101- or 102-key)");
            add_s(o, "Description", "HID Keyboard Device");
            add_s(o, "DeviceID", id);
            add_s(o, "PNPDeviceID", id);
            add_s(o, "Layout", "00000409");
            add_i(o, "NumberOfFunctionKeys", 12, CIM_UINT16);
            add_s(o, "Status", "OK");
            add_i(o, "Availability", 3, CIM_UINT16);
            add_i(o, "ConfigManagerErrorCode", 0);
            add_b(o, "ConfigManagerUserConfig", false);
            add_b(o, "IsLocked", false);
            add_b(o, "PowerManagementSupported", false);
            add_s(o, "SystemName", comp);
            add_s(o, "CreationClassName", "Win32_Keyboard");
            add_s(o, "SystemCreationClassName", "Win32_ComputerSystem");
            out.push_back(o);
        }
    } else if (ieq(cls, "Win32_SystemEnclosure")) {
        object o; o.cls = "Win32_SystemEnclosure";
        int ct = atoi(dmi("chassis_type").c_str());
        if (ct <= 0 || ct >= 0x80) ct = 3;
        add_s(o, "Tag", "System Enclosure 0");
        add_s(o, "Name", "System Enclosure");
        add_s(o, "Caption", "System Enclosure");
        add_s(o, "Description", "System Enclosure");
        add_s(o, "Manufacturer", dmi("chassis_vendor"));
        add_s(o, "SerialNumber", serial_or("chassis_serial", "chassis"));
        add_s(o, "SMBIOSAssetTag", dmi("chassis_asset_tag"));
        add_s(o, "Version", dmi("chassis_version"));
        add_u16_arr(o, "ChassisTypes", { ct });
        add_b(o, "LockPresent", false);
        add_i(o, "SecurityStatus", 3, CIM_UINT16);
        add_s(o, "Status", "OK");
        add_s(o, "CreationClassName", "Win32_SystemEnclosure");
        out.push_back(o);
    } else if (ieq(cls, "Win32_DesktopMonitor")) {
        std::string comp = hostname_upper();
        int nm = tt_wl_monitor_count();
        if (nm < 1) nm = 1;
        for (int i = 0; i < nm; i++) {
            tt_monitor *m = tt_wl_monitor(i);
            object o; o.cls = "Win32_DesktopMonitor";
            std::string did = "DesktopMonitor" + std::to_string(i + 1);
            std::string pnp = monitor_instance(i);   /* SetupDi's (bug: DEFAULT_MONITOR\\4&1A2B3C4D&0&UID<n> for every one) */
            add_s(o, "DeviceID", did);
            add_s(o, "Name", "Generic PnP Monitor");
            add_s(o, "Caption", "Generic PnP Monitor");
            add_s(o, "Description", "Generic PnP Monitor");
            add_s(o, "MonitorManufacturer", "(Standard monitor types)");
            add_s(o, "MonitorType", "Generic PnP Monitor");
            add_s(o, "PNPDeviceID", pnp);
            add_i(o, "ScreenWidth", m ? m->logical_w : 1920);
            add_i(o, "ScreenHeight", m ? m->logical_h : 1080);
            add_i(o, "PixelsPerXLogicalInch", 96);
            add_i(o, "PixelsPerYLogicalInch", 96);
            add_i(o, "Availability", 3, CIM_UINT16);
            add_s(o, "Status", "OK");
            add_s(o, "SystemName", comp);
            add_s(o, "CreationClassName", "Win32_DesktopMonitor");
            add_s(o, "SystemCreationClassName", "Win32_ComputerSystem");
            out.push_back(o);
        }
    } else if (ieq(cls, "Win32_DiskPartition")) {
        std::string comp = hostname_upper();
        for (const tt_fp::disk &dk : tt_fp::physical_disks()) {
            object o; o.cls = "Win32_DiskPartition";
            std::string did = "Disk #" + std::to_string(dk.number) + ", Partition #0";
            unsigned long long start_off = 1048576ull;
            unsigned long long sz = dk.size > start_off ? dk.size - start_off : dk.size;
            unsigned long long bsz = dk.sector ? dk.sector : 512u;
            add_s(o, "DeviceID", did);
            add_s(o, "Name", did);
            add_s(o, "Caption", did);
            add_s(o, "Description", "GPT: Basic Data");
            add_s(o, "Type", "GPT: Basic Data");
            add_i(o, "DiskIndex", dk.number);
            add_i(o, "Index", 0);
            add_b(o, "Bootable", dk.number == 0);
            add_b(o, "BootPartition", dk.number == 0);
            add_b(o, "PrimaryPartition", true);
            add_u64(o, "StartingOffset", start_off);
            add_u64(o, "Size", sz);
            add_u64(o, "BlockSize", bsz);
            add_u64(o, "NumberOfBlocks", bsz ? sz / bsz : 0);
            add_s(o, "Status", "OK");
            add_s(o, "SystemName", comp);
            add_s(o, "CreationClassName", "Win32_DiskPartition");
            add_s(o, "SystemCreationClassName", "Win32_ComputerSystem");
            out.push_back(o);
        }
    } else if (ieq(cls, "Win32_Volume")) {
        typedef BOOL (WINAPI *gvi_t)(LPCWSTR, LPWSTR, DWORD, DWORD *, DWORD *, DWORD *, LPWSTR, DWORD);
        typedef BOOL (WINAPI *gvn_t)(LPCWSTR, LPWSTR, DWORD);
        gvi_t gvi = (gvi_t)TT_BL_CACHED("kernel32", "GetVolumeInformationW");
        gvn_t gvn = (gvn_t)TT_BL_CACHED("kernel32", "GetVolumeNameForVolumeMountPointW");
        DWORD serial = 0;
        if (gvi) gvi((LPCWSTR)u"C:\\", nullptr, 0, &serial, nullptr, nullptr, nullptr, 0);
        std::string vol_id = "\\\\?\\Volume{" + machine_uuid() + "}\\";
        WCHAR vbuf[128] = {};
        if (gvn && gvn((LPCWSTR)u"C:\\", vbuf, 128) && vbuf[0]) {
            char *vu = tt_w2u(vbuf, -1);
            if (vu) { vol_id = vu; free(vu); }
        }
        struct statvfs st = {};
        char *root = tt_win_to_unix("C:\\");
        if (root) { statvfs(root, &st); free(root); }
        object o; o.cls = "Win32_Volume";
        add_s(o, "DeviceID", vol_id);
        add_s(o, "Name", "C:\\");
        add_s(o, "Caption", "C:\\");
        add_s(o, "DriveLetter", "C:");
        add_i(o, "DriveType", 3);
        add_s(o, "FileSystem", "NTFS");
        add_s(o, "Label", "");
        add_i(o, "SerialNumber", serial);
        add_u64(o, "Capacity", (unsigned long long)st.f_blocks * st.f_frsize);
        add_u64(o, "FreeSpace", (unsigned long long)st.f_bavail * st.f_frsize);
        add_u64(o, "BlockSize", st.f_frsize ? (unsigned long long)st.f_frsize : 4096ull);
        add_b(o, "BootVolume", true);
        add_b(o, "SystemVolume", true);
        add_b(o, "IndexingEnabled", true);
        add_s(o, "Status", "OK");
        out.push_back(o);
    } else if (ieq(cls, "Win32_LocalTime")) {
        struct timespec ts = {};
        clock_gettime(CLOCK_REALTIME, &ts);
        int64_t now = (int64_t)ts.tv_sec;
        int64_t lsec = now + (int64_t)tt_local_offset(now);
        int64_t days = lsec >= 0 ? lsec / 86400LL : (lsec - 86399LL) / 86400LL;
        int64_t sod = lsec - days * 86400LL;
        int64_t y = 1970; int m = 1, d = 1;
        tt_civil_from_days(days, &y, &m, &d);
        int wday = (int)((days % 7 + 11) % 7);
        object o; o.cls = "Win32_LocalTime";
        add_i(o, "Day", d, CIM_UINT32);
        add_i(o, "DayOfWeek", wday, CIM_UINT32);
        add_i(o, "Hour", (int)(sod / 3600LL), CIM_UINT32);
        add_i(o, "Milliseconds", 0, CIM_UINT32);
        add_i(o, "Minute", (int)((sod % 3600LL) / 60LL), CIM_UINT32);
        add_i(o, "Month", m, CIM_UINT32);
        add_i(o, "Quarter", (m - 1) / 3 + 1, CIM_UINT32);
        add_i(o, "Second", (int)(sod % 60LL), CIM_UINT32);
        add_i(o, "WeekInMonth", (d - 1) / 7 + 1, CIM_UINT32);
        add_i(o, "Year", (int)y, CIM_UINT32);
        out.push_back(o);
    } else if (ieq(cls, "Win32_Service") || ieq(cls, "Win32_SystemDriver")) {
        const bool is_driver = ieq(cls, "Win32_SystemDriver");
        const DWORD svc_type = is_driver ? 0x0Bu /* SERVICE_DRIVER */ : 0x30u /* SERVICE_WIN32 */;
        const char *wmi_cls = is_driver ? "Win32_SystemDriver" : "Win32_Service";
        std::string comp = hostname_upper();
        struct WMI_SSP { DWORD type, state, ctrl, exit_code, svc_exit, cp, hint, pid, flags; };
        struct WMI_ESSP { WCHAR *name; WCHAR *display; WMI_SSP st; };
        struct WMI_QSC { DWORD type, start, err; WCHAR *bin, *grp; DWORD tag; WCHAR *deps, *acct, *disp; };
        typedef HANDLE (WINAPI *oscm_t)(const WCHAR *, const WCHAR *, DWORD);
        typedef BOOL (WINAPI *esex_t)(HANDLE, int, DWORD, DWORD, BYTE *, DWORD, DWORD *, DWORD *, DWORD *, const WCHAR *);
        typedef HANDLE (WINAPI *osvc_t)(HANDLE, const WCHAR *, DWORD);
        typedef BOOL (WINAPI *qsc_t)(HANDLE, BYTE *, DWORD, DWORD *);
        typedef BOOL (WINAPI *csh_t)(HANDLE);
        static void *s_oscm, *s_esex, *s_osvc, *s_qsc, *s_csh;
        auto pOscm = (oscm_t)tt_cached_builtin(&s_oscm, "advapi32", "OpenSCManagerW");
        auto pEsex = (esex_t)tt_cached_builtin(&s_esex, "advapi32", "EnumServicesStatusExW");
        auto pOsvc = (osvc_t)tt_cached_builtin(&s_osvc, "advapi32", "OpenServiceW");
        auto pQsc  = (qsc_t)tt_cached_builtin(&s_qsc, "advapi32", "QueryServiceConfigW");
        auto pCsh  = (csh_t)tt_cached_builtin(&s_csh, "advapi32", "CloseServiceHandle");
        DWORD saved_err = tt_get_last_error();
        HANDLE scm = (pOscm && pEsex && pCsh) ? pOscm(nullptr, nullptr, 0x0005u /* SC_MANAGER_CONNECT | ENUMERATE_SERVICE */) : nullptr;
        if (scm) {
            size_t bcap = 32768;
            std::unique_ptr<BYTE[]> buf(new (std::nothrow) BYTE[bcap]);
            DWORD need = 0, count = 0;
            BOOL ok = FALSE;
            /* again with more room as long as it does not fit (bug: once: no services when the list grew in between) */
            while (buf && !(ok = pEsex(scm, 0 /* SC_ENUM_PROCESS_INFO */, svc_type, 3u /* SERVICE_STATE_ALL */, buf.get(), (DWORD)(bcap > 0xFFFFFFFFu ? 0xFFFFFFFFu : bcap), &need, &count, nullptr, nullptr)) &&
                   tt_get_last_error() == 234u /* ERROR_MORE_DATA */) {
                size_t grow = 0;
                if (!tt::checked_add(bcap, (size_t)need, &grow) || grow <= bcap) break;
                size_t next_cap = grow;
                if (!tt::checked_add(bcap, bcap, &next_cap) || next_cap < grow) next_cap = grow;
                if (next_cap > 0xFFFFFFFFu) next_cap = grow;
                if (next_cap > 0xFFFFFFFFu) break;
                std::unique_ptr<BYTE[]> nbuf(new (std::nothrow) BYTE[next_cap]);
                if (!nbuf) break;
                buf = std::move(nbuf);
                bcap = next_cap;
            }
            if (ok && buf && count > 0) {
                const size_t P = sizeof(void *);
                const size_t stride = ((2 * P + 36) + P - 1) & ~(P - 1);
                auto state_str = [](DWORD st) -> const char * {
                    switch (st) {
                    case 1: return "Stopped"; case 2: return "Start Pending"; case 3: return "Stop Pending";
                    case 4: return "Running"; case 5: return "Continue Pending"; case 6: return "Pause Pending";
                    case 7: return "Paused";  default: return "Unknown";
                    }
                };
                auto start_str = [](DWORD st) -> const char * {
                    switch (st) {
                    case 0: return "Boot"; case 1: return "System"; case 2: return "Auto";
                    case 3: return "Manual"; case 4: return "Disabled"; default: return "Manual";
                    }
                };
                auto type_str = [](DWORD t) -> const char * {
                    switch (t & ~0x100u) {
                    case 0x10u: return "Own Process"; case 0x20u: return "Share Process";
                    case 0x01u: return "Kernel Driver"; case 0x02u: return "File System Driver";
                    case 0x08u: return "Recognizer Driver"; default: return "Share Process";
                    }
                };
                auto err_str = [](DWORD e) -> const char * {
                    switch (e) {
                    case 0: return "Ignore"; case 1: return "Normal"; case 2: return "Severe";
                    case 3: return "Critical"; default: return "Normal";
                    }
                };
                auto w2s = [](const WCHAR *w) -> std::string {
                    if (!w) return "";
                    char *u = tt_w2u(w, -1);
                    std::string r = u ? u : "";
                    free(u);
                    return r;
                };
                std::unique_ptr<BYTE[]> qbuf;
                size_t qcap = 0;
                for (DWORD i = 0; i < count && (size_t)(i + 1) * stride <= bcap; i++) {
                    const WMI_ESSP *e = (const WMI_ESSP *)(buf.get() + (size_t)i * stride);
                    std::string sname = w2s(e->name);
                    std::string dname = w2s(e->display);
                    std::string path, acct = "LocalSystem";
                    const char *smode = "Manual", *ectl = "Normal";
                    DWORD tag_id = 0;
                    if (pOsvc && pQsc && e->name) {
                        HANDLE sh = pOsvc(scm, e->name, 0x0001u /* SERVICE_QUERY_CONFIG */);
                        if (sh) {
                            DWORD qneed = 0;
                            if (qcap < 2048) {
                                std::unique_ptr<BYTE[]> nb(new (std::nothrow) BYTE[2048]);
                                if (nb) { qbuf = std::move(nb); qcap = 2048; }
                            }
                            BOOL qok = qbuf ? pQsc(sh, qbuf.get(), (DWORD)qcap, &qneed) : FALSE;
                            while (!qok && tt_get_last_error() == 122u /* ERROR_INSUFFICIENT_BUFFER */ && qneed > qcap) {
                                std::unique_ptr<BYTE[]> nb(new (std::nothrow) BYTE[qneed]);
                                if (!nb) break;
                                qbuf = std::move(nb);
                                qcap = qneed;
                                qok = pQsc(sh, qbuf.get(), (DWORD)qcap, &qneed);
                            }
                            if (qok && qbuf && qcap >= sizeof(WMI_QSC)) {
                                const WMI_QSC *q = (const WMI_QSC *)qbuf.get();
                                path = w2s(q->bin);
                                smode = start_str(q->start);
                                ectl = err_str(q->err);
                                tag_id = q->tag;
                                if (q->acct && *q->acct) acct = w2s(q->acct);
                            }
                            pCsh(sh);
                        }
                    }
                    if (is_driver && !path.empty()) {
                        /* SCM stores kernel driver ImagePath relative to SystemRoot (System32\drivers\... or \SystemRoot\...). */
                        if (!strncasecmp(path.c_str(), "\\SystemRoot\\", 12)) path = "C:\\Windows\\" + path.substr(12);
                        else if (!strncasecmp(path.c_str(), "System32\\", 9)) path = "C:\\Windows\\" + path;
                        else if (!strncmp(path.c_str(), "\\??\\", 4)) path = path.substr(4);
                    }
                    object o; o.cls = wmi_cls;
                    add_s(o, "Name", sname);
                    add_s(o, "DisplayName", dname);
                    add_s(o, "Caption", dname);
                    add_s(o, "Description", dname);
                    add_s(o, "PathName", path);
                    add_s(o, "State", state_str(e->st.state));
                    add_s(o, "StartMode", smode);
                    if (!is_driver) add_s(o, "StartName", acct);
                    add_s(o, "ErrorControl", ectl);
                    add_s(o, "ServiceType", type_str(e->st.type));
                    if (!is_driver) add_i(o, "ProcessId", e->st.pid, CIM_UINT32);
                    add_b(o, "Started", e->st.state == 4u);
                    add_b(o, "AcceptStop", (e->st.ctrl & 1u) != 0);
                    add_b(o, "AcceptPause", (e->st.ctrl & 2u) != 0);
                    add_b(o, "DesktopInteract", (e->st.type & 0x100u) != 0);
                    add_s(o, "Status", "OK");
                    add_i(o, "ExitCode", e->st.exit_code, CIM_UINT32);
                    add_i(o, "ServiceSpecificExitCode", e->st.svc_exit, CIM_UINT32);
                    if (is_driver) {
                        add_i(o, "TagId", tag_id, CIM_UINT32);
                    } else {
                        add_i(o, "CheckPoint", e->st.cp, CIM_UINT32);
                        add_i(o, "WaitHint", e->st.hint, CIM_UINT32);
                    }
                    add_s(o, "SystemName", comp);
                    add_s(o, "CreationClassName", wmi_cls);
                    add_s(o, "SystemCreationClassName", "Win32_ComputerSystem");
                    out.push_back(std::move(o));
                }
            }
            pCsh(scm);
        }
        tt_set_last_error(saved_err);
    } else if (ieq(cls, "Win32_PnPEntity")) {
        std::string comp = hostname_upper();
        object o; o.cls = "Win32_PnPEntity";
        add_s(o, "DeviceID", "ACPI_HAL\\PNP0C08\\0");
        add_s(o, "PNPDeviceID", "ACPI_HAL\\PNP0C08\\0");
        add_s(o, "Name", "Microsoft ACPI-Compliant System");
        add_s(o, "Caption", "Microsoft ACPI-Compliant System");
        add_s(o, "Description", "Microsoft ACPI-Compliant System");
        add_s(o, "Manufacturer", "Microsoft");
        add_s(o, "Status", "OK");
        add_s(o, "PNPClass", "System");
        add_s(o, "ClassGuid", "{4d36e97d-e325-11ce-bfc1-08002be10318}");
        add_s(o, "Service", "ACPI");
        add_i(o, "ConfigManagerErrorCode", 0, CIM_UINT32);
        add_b(o, "ConfigManagerUserConfig", false);
        add_b(o, "Present", true);
        add_i(o, "Availability", 3, CIM_UINT16);
        add_s(o, "CreationClassName", "Win32_PnPEntity");
        add_s(o, "SystemCreationClassName", "Win32_ComputerSystem");
        add_s(o, "SystemName", comp);
        out.push_back(std::move(o));
    } else if (ieq(cls, "Win32_Bus")) {   /* (win26100 RUN16 C: the ACPI bus, then each PCI bus as segment << 8 | bus) */
        static pthread_once_t pci_once = PTHREAD_ONCE_INIT;
        static std::vector<unsigned> *pci_buses = nullptr;
        pthread_once(&pci_once, []() {
            std::set<unsigned> pci;
            if (DIR *d = opendir(tt_fp::host_path("/sys/bus/pci/devices").c_str())) {
                unsigned seg, bus;
                while (dirent *e = readdir(d)) if (sscanf(e->d_name, "%x:%x:", &seg, &bus) == 2) pci.insert(seg << 8 | bus);
                closedir(d);
            }
            pci_buses = new (std::nothrow) std::vector<unsigned>(pci.begin(), pci.end());
        });
        const std::string comp = hostname_upper();
        auto emit = [&](const char *id, unsigned num, int type) {
            object o; o.cls = "Win32_Bus";
            add_null(o, "Availability", CIM_UINT16);
            add_i(o, "BusNum", num);
            add_i(o, "BusType", type);
            add_s(o, "Caption", "Bus");
            add_null(o, "ConfigManagerErrorCode", CIM_UINT32);
            add_null(o, "ConfigManagerUserConfig", CIM_BOOLEAN);
            add_s(o, "CreationClassName", "Win32_Bus");
            add_s(o, "Description", "Bus");
            add_s(o, "DeviceID", id + std::to_string(num));
            add_null(o, "ErrorCleared", CIM_BOOLEAN);
            add_null(o, "ErrorDescription");
            add_null(o, "InstallDate", CIM_DATETIME);
            add_null(o, "LastErrorCode", CIM_UINT32);
            add_s(o, "Name", "Bus");
            add_null(o, "PNPDeviceID");
            add_null(o, "PowerManagementCapabilities", CIM_UINT16 | CIM_FLAG_ARRAY);
            add_null(o, "PowerManagementSupported", CIM_BOOLEAN);
            add_null(o, "Status");
            add_null(o, "StatusInfo", CIM_UINT16);
            add_s(o, "SystemCreationClassName", "Win32_ComputerSystem");
            add_s(o, "SystemName", comp);
            out.push_back(std::move(o));
        };
        emit("ACPIBus_BUS_", 0, 17);
        if (pci_buses) for (unsigned num : *pci_buses) emit("PCI_BUS_", num, 5);
    } else if (ieq(cls, "Win32_TimeZone")) {
        struct WMI_TZI {
            LONG Bias; WCHAR StandardName[32]; WORD StandardDate[8]; LONG StandardBias;
            WCHAR DaylightName[32]; WORD DaylightDate[8]; LONG DaylightBias;
        };
        static_assert(sizeof(WMI_TZI) == 172, "TIME_ZONE_INFORMATION ABI");
        typedef DWORD (WINAPI *gtzi_t)(WMI_TZI *);
        static void *s_gtzi;
        auto pGtzi = (gtzi_t)tt_cached_builtin(&s_gtzi, "kernel32", "GetTimeZoneInformation");
        WMI_TZI tzi = {};
        DWORD saved_err = tt_get_last_error();
        if (pGtzi) pGtzi(&tzi);
        tt_set_last_error(saved_err);
        long wmi_bias = -(long)tzi.Bias;
        long abs_min = wmi_bias < 0 ? -wmi_bias : wmi_bias;
        std::string std_name = u8(tzi.StandardName);
        if (std_name.empty()) std_name = "Coordinated Universal Time";
        std::string dst_name = u8(tzi.DaylightName);
        if (dst_name.empty()) dst_name = std_name;
        char cap[128];
        snprintf(cap, sizeof cap, "(UTC%c%02ld:%02ld) %s",
                 wmi_bias < 0 ? '-' : '+', abs_min / 60, abs_min % 60, std_name.c_str());
        object o; o.cls = "Win32_TimeZone";
        add_i(o, "Bias", wmi_bias, CIM_SINT32);
        add_s(o, "Caption", cap);
        add_s(o, "Description", cap);
        add_s(o, "StandardName", std_name);
        add_s(o, "DaylightName", dst_name);
        add_i(o, "StandardBias", tzi.StandardBias, CIM_SINT32);
        add_i(o, "DaylightBias", tzi.DaylightBias, CIM_SINT32);
        add_null(o, "SettingID", CIM_STRING);
        out.push_back(std::move(o));
    } else if (ieq(cls, "Win32_DiskDriveToDiskPartition") || ieq(cls, "Win32_LogicalDiskToPartition") ||
               ieq(cls, "Win32_NetworkAdapterSetting")) {
        /* association instances for a plain SELECT, pairing the endpoints as run_assoc does; the references are
         * full object paths in lower-case root\cimv2, as Windows returns them */
        auto ref = [](const object &e) { return "\\\\" + hostname_upper() + "\\root\\cimv2:" + make_relpath(e); };
        auto emit_assoc = [&](const char *ac, const char *an, const object &a, const char *dn, const object &d) -> object & {
            object o; o.cls = ac;
            add_s(o, an, ref(a), CIM_REFERENCE);
            add_s(o, dn, ref(d), CIM_REFERENCE);
            out.push_back(std::move(o));
            return out.back();
        };
        std::vector<object> as, bs;
        if (ieq(cls, "Win32_DiskDriveToDiskPartition")) {
            collect("Win32_DiskDrive", as); collect("Win32_DiskPartition", bs);
            for (const object &d : as)
                for (const object &p : bs) {
                    const prop *idx = find_prop(d, "Index"), *di = find_prop(p, "DiskIndex");
                    if (idx && di && idx->n == di->n) emit_assoc("Win32_DiskDriveToDiskPartition", "Antecedent", d, "Dependent", p);
                }
        } else if (ieq(cls, "Win32_LogicalDiskToPartition")) {
            collect("Win32_DiskPartition", as); collect("Win32_LogicalDisk", bs);
            const object *part = as.empty() ? nullptr : &as[0];   /* C: sits on Disk #0, Partition #0 (run_assoc) */
            for (const object &p : as) {
                const prop *di = find_prop(p, "DiskIndex"), *pi = find_prop(p, "Index");
                if (di && pi && di->n == 0 && pi->n == 0) { part = &p; break; }
            }
            if (part) {
                const prop *off = find_prop(*part, "StartingOffset"), *sz = find_prop(*part, "Size");
                unsigned long long start = off ? (unsigned long long)off->n : 0, size = sz ? (unsigned long long)sz->n : 0;
                for (const object &ld : bs) {
                    object &o = emit_assoc("Win32_LogicalDiskToPartition", "Antecedent", *part, "Dependent", ld);
                    add_u64(o, "StartingAddress", start);
                    add_u64(o, "EndingAddress", size ? start + size - 1 : start);
                }
            }
        } else {
            collect("Win32_NetworkAdapter", as); collect("Win32_NetworkAdapterConfiguration", bs);
            for (const object &a : as)
                for (const object &c : bs) {
                    const prop *ai = find_prop(a, "Index"), *ci = find_prop(c, "Index");
                    if (ai && ci && ai->n == ci->n) emit_assoc("Win32_NetworkAdapterSetting", "Element", a, "Setting", c);
                }
        }
    } else if (ieq(cls, "Win32_PageFileUsage")) {
        struct sysinfo si = {};
        unsigned long long alloc_mb = 256, used_mb = 0;
        if (sysinfo(&si) == 0 && si.totalswap > 0) {
            unsigned long long unit = si.mem_unit ? (unsigned long long)si.mem_unit : 1ull;
            unsigned long long stot = (unsigned long long)si.totalswap * unit;
            unsigned long long sfree = (unsigned long long)si.freeswap * unit;
            unsigned long long sused = stot > sfree ? stot - sfree : 0;
            alloc_mb = stot >> 20;
            if (!alloc_mb) alloc_mb = 1;
            if (alloc_mb > 0xFFFFFFFFull) alloc_mb = 0xFFFFFFFFull;
            used_mb = sused >> 20;
            if (used_mb > alloc_mb) used_mb = alloc_mb;
        }
        object o; o.cls = "Win32_PageFileUsage";
        add_s(o, "Name", "C:\\pagefile.sys");
        add_s(o, "Caption", "C:\\pagefile.sys");
        add_s(o, "Description", "C:\\pagefile.sys");
        add_i(o, "AllocatedBaseSize", (long long)alloc_mb, CIM_UINT32);
        add_i(o, "CurrentUsage", (long long)used_mb, CIM_UINT32);
        add_i(o, "PeakUsage", (long long)used_mb, CIM_UINT32);
        add_b(o, "TempPageFile", false);
        add_s(o, "Status", "OK");
        out.push_back(std::move(o));
    } else if (ieq(cls, "Win32_StartupCommand") ||
               ieq(cls, "Win32_InstalledWin32Program") || ieq(cls, "Win32_InstalledStoreProgram") || ieq(cls, "Win32_Product") ||
               ieq(cls, "Win32_QuickFixEngineering") || ieq(cls, "Win32_Battery") || ieq(cls, "Win32_PnPSignedDriver") ||
               ieq(cls, "Win32_MotherboardDevice") || ieq(cls, "Win32_USBController") || ieq(cls, "Win32_USBHub") ||
               ieq(cls, "Win32_UserAccount") ||
               ieq(cls, "Win32_CacheMemory") || ieq(cls, "Win32_DisplayControllerConfiguration") ||
               ieq(cls, "SoftwareLicensingProduct") ||
               ieq(cls, "Win32_PerfFormattedData_PerfOS_Processor") || ieq(cls, "Win32_PerfFormattedData_PerfOS_Memory")) {
        /* known CIMV2 classes without instances here */
    } else { object unk; out.push_back(std::move(unk)); }   /* marker: unknown class */
}

static bool collect_wmi_ns(const std::string &cls, std::vector<object> &out)
{
    if (ieq(cls, "MSSmBios_RawSMBiosTables")) {
        std::vector<unsigned char> tbl = smbios_table();
        std::vector<unsigned char> raw;
        if (tbl.size() > 8) raw.assign(tbl.begin() + 8, tbl.end());   /* strip 8-byte RawSMBIOSData header */
        object o; o.cls = "MSSmBios_RawSMBiosTables";
        add_s(o, "InstanceName", "SMBiosData");
        add_b(o, "Active", true);
        add_b(o, "Used20CallingMethod", false);
        add_i(o, "SmbiosMajorVersion", 3, CIM_UINT8);
        add_i(o, "SmbiosMinorVersion", 0, CIM_UINT8);
        add_i(o, "DmiRevision", 0, CIM_UINT8);
        add_i(o, "Size", (long long)raw.size());
        add_u8_arr(o, "SMBiosData", std::move(raw));
        out.push_back(std::move(o));
        return true;
    }
    if (ieq(cls, "WmiMonitorID")) {
        int nm = tt_wl_monitor_count();
        if (nm < 1) nm = 1;
        for (int i = 0; i < nm; i++) {
            object o; o.cls = "WmiMonitorID";
            add_s(o, "InstanceName", monitor_instance(i) + "_0");
            add_b(o, "Active", true);
            add_i(o, "YearOfManufacture", 2024, CIM_UINT16);
            add_i(o, "WeekOfManufacture", 1, CIM_UINT8);
            add_u16_str(o, "ManufacturerName", "PNP");
            add_u16_str(o, "ProductCodeID", "0001");
            add_u16_str(o, "SerialNumberID", "0");
            add_u16_str(o, "UserFriendlyName", "Generic PnP Monitor");
            add_i(o, "UserFriendlyNameLength", 19, CIM_UINT16);
            out.push_back(std::move(o));
        }
        return true;
    }
    if (ieq(cls, "WmiMonitorBasicDisplayParams")) {
        int nm = tt_wl_monitor_count();
        if (nm < 1) nm = 1;
        for (int i = 0; i < nm; i++) {
            object o; o.cls = "WmiMonitorBasicDisplayParams";
            add_s(o, "InstanceName", monitor_instance(i) + "_0");
            add_b(o, "Active", true);
            add_i(o, "MaxHorizontalImageSize", 53, CIM_UINT8);
            add_i(o, "MaxVerticalImageSize", 30, CIM_UINT8);
            add_i(o, "DisplayTransferCharacteristic", 120, CIM_UINT8);
            add_i(o, "VideoInputType", 1, CIM_UINT8);
            out.push_back(std::move(o));
        }
        return true;
    }
    if (ieq(cls, "MSAcpi_ThermalZoneTemperature")) return true;
    return false;
}

static bool collect_deviceguard_ns(const std::string &cls, std::vector<object> &out)
{
    if (!ieq(cls, "Win32_DeviceGuard")) return false;
    object o; o.cls = "Win32_DeviceGuard";
    add_s(o, "InstanceIdentifier", machine_uuid());
    add_s(o, "Version", "1.0");
    add_i(o, "VirtualizationBasedSecurityStatus", 0, CIM_UINT32);
    add_i32_arr(o, "RequiredSecurityProperties", {}, CIM_UINT32 | CIM_FLAG_ARRAY);
    add_i32_arr(o, "AvailableSecurityProperties", {}, CIM_UINT32 | CIM_FLAG_ARRAY);
    add_i32_arr(o, "SecurityServicesConfigured", {}, CIM_UINT32 | CIM_FLAG_ARRAY);
    add_i32_arr(o, "SecurityServicesRunning", {}, CIM_UINT32 | CIM_FLAG_ARRAY);
    add_i(o, "UsermodeCodeIntegrityPolicyEnforcementStatus", 0, CIM_UINT32);
    add_i(o, "CodeIntegrityPolicyEnforcementStatus", 0, CIM_UINT32);
    out.push_back(std::move(o));
    return true;
}

static bool collect_storage_ns(const std::string &cls, std::vector<object> &out)
{
    if (ieq(cls, "MSFT_PhysicalDisk") || ieq(cls, "MSFT_Disk")) {
        const bool is_disk = ieq(cls, "MSFT_Disk");
        std::vector<tt_fp::disk> disks = tt_fp::physical_disks();
        int sys_disk = !disks.empty() ? disks[0].number : 0;
        auto emit_disk = [&](int num, const std::string &model, const std::string &vendor, const std::string &serial,
                             const std::string &fw, unsigned long long size, unsigned lsec, unsigned psec,
                             int bus, int media) {
            std::string id = std::to_string(num);
            std::string uid = !serial.empty() ? serial : id;
            if (is_disk) {
                object o; o.cls = "MSFT_Disk";
                add_s(o, "ObjectId", "Disk:" + id);
                add_s(o, "UniqueId", uid);
                add_i(o, "Number", num, CIM_UINT32);
                add_s(o, "FriendlyName", model);
                add_s(o, "Model", model);
                if (!vendor.empty()) add_s(o, "Manufacturer", vendor);
                else add_null(o, "Manufacturer", CIM_STRING);
                add_s(o, "SerialNumber", serial);
                add_s(o, "FirmwareVersion", fw.empty() ? "1.0" : fw);
                add_s(o, "Path", "\\\\?\\PhysicalDrive" + id);
                add_u64(o, "Size", size);
                add_u64(o, "AllocatedSize", size);
                add_i(o, "LogicalSectorSize", lsec, CIM_UINT32);
                add_i(o, "PhysicalSectorSize", psec, CIM_UINT32);
                add_i(o, "BusType", bus, CIM_UINT16);
                add_i(o, "PartitionStyle", 2, CIM_UINT16);   /* GPT */
                add_b(o, "IsSystem", num == sys_disk);
                add_b(o, "IsBoot", num == sys_disk);
                add_b(o, "IsReadOnly", false);
                add_b(o, "IsOffline", false);
                add_i(o, "HealthStatus", 0, CIM_UINT16);
                add_u16_arr(o, "OperationalStatus", { 2 });
                out.push_back(std::move(o));
                return;
            }
            object o; o.cls = "MSFT_PhysicalDisk";
            add_s(o, "ObjectId", "PD:" + id);
            add_s(o, "DeviceId", id);
            add_s(o, "FriendlyName", model);
            add_s(o, "Model", model);
            if (!vendor.empty()) add_s(o, "Manufacturer", vendor);
            else add_null(o, "Manufacturer", CIM_STRING);
            add_s(o, "SerialNumber", serial);
            add_s(o, "FirmwareVersion", fw.empty() ? "1.0" : fw);
            add_s(o, "UniqueId", uid);
            add_u64(o, "Size", size);
            add_u64(o, "AllocatedSize", size);
            add_u64(o, "LogicalSectorSize", lsec);
            add_u64(o, "PhysicalSectorSize", psec);
            add_i(o, "MediaType", media, CIM_UINT16);
            add_i(o, "BusType", bus, CIM_UINT16);
            add_i(o, "HealthStatus", 0, CIM_UINT16);
            add_u16_arr(o, "OperationalStatus", { 2 });
            add_i(o, "Usage", 1, CIM_UINT16);
            add_u16_arr(o, "SupportedUsages", { 1 });
            add_i(o, "SpindleSpeed", media == 3 ? 7200 : 0, CIM_UINT32);
            add_b(o, "CanPool", false);
            add_b(o, "IsPartial", false);
            add_null(o, "CannotPoolReason", CIM_UINT16 | CIM_FLAG_ARRAY);
            add_null(o, "Description", CIM_STRING);
            add_null(o, "EnclosureNumber", CIM_UINT16);
            add_null(o, "IsIndicationEnabled", CIM_BOOLEAN);
            add_null(o, "OtherCannotPoolReasonDescription", CIM_STRING);
            add_null(o, "PartNumber", CIM_STRING);
            add_null(o, "PhysicalLocation", CIM_STRING);
            add_null(o, "SlotNumber", CIM_UINT16);
            add_null(o, "SoftwareVersion", CIM_STRING);
            out.push_back(std::move(o));
        };
        if (!disks.empty()) {
            for (const tt_fp::disk &dk : disks) {
                std::string base = "/sys/block/" + dk.name;
                std::string rot = tt_fp::read_line(base + "/queue/rotational");
                int media = (dk.nvme || rot == "0") ? 4 : (rot == "1" ? 3 : 0);
                unsigned lsec = dk.sector ? dk.sector : 512u;
                unsigned psec = (unsigned)atoi(tt_fp::read_line(base + "/queue/physical_block_size").c_str());
                if (psec < lsec || psec > 65536 || (psec & (psec - 1))) psec = lsec;
                unsigned long long sz = dk.size;
                if (!sz) {
                    struct statvfs stv = {};
                    if (char *root = tt_win_to_unix("C:\\")) { statvfs(root, &stv); free(root); }
                    sz = (unsigned long long)stv.f_blocks * stv.f_frsize;
                }
                emit_disk(dk.number, dk.model, dk.vendor, dk.serial, dk.firmware, sz, lsec, psec, dk.bus, media);
            }
        } else {
            struct statvfs stv = {};
            if (char *root = tt_win_to_unix("C:\\")) { statvfs(root, &stv); free(root); }
            unsigned long long sz = (unsigned long long)stv.f_blocks * stv.f_frsize;
            emit_disk(0, "Virtual Disk", "", hexs(machine_hash("disk0"), 8), "1.0", sz, 512, 4096, 0, 0);
        }
        return true;
    }
    if (ieq(cls, "MSFT_Partition")) {
        typedef DWORD (WINAPI *gld_t)(void);
        gld_t gld = (gld_t)TT_BL_CACHED("kernel32", "GetLogicalDrives");
        DWORD mask = gld ? gld() : ((1u << ('C' - 'A')) | (1u << ('Z' - 'A')));
        std::vector<tt_fp::disk> disks = tt_fp::physical_disks();
        int fallback_disk = !disks.empty() ? disks[0].number : 0;
        unsigned next_part = 1;
        for (int i = 0; i < 26; i++) {
            if (!(mask & (1u << i))) continue;
            char letter = (char)('A' + i);
            char wroot[4] = { letter, ':', '\\', 0 };
            char *root = tt_win_to_unix(wroot);
            if (!root) continue;
            struct statvfs stv = {};
            statvfs(root, &stv);
            unsigned long long ext_start = 0, ext_len = 0;
            unsigned ext_part = 0;
            int dnum = tt_fp::volume_extent(root, &ext_start, &ext_len, &ext_part);
            free(root);
            if (dnum < 0) dnum = fallback_disk;
            unsigned pnum = ext_part ? ext_part : next_part++;
            unsigned long long fs_size = (unsigned long long)stv.f_blocks * stv.f_frsize;
            unsigned long long sz = fs_size ? fs_size : ext_len;
            unsigned long long off = ext_start ? ext_start : 1048576ull;
            std::string lstr(1, letter);
            std::string vguid = tt_fp::volume_guid(letter);
            std::vector<std::string> apaths;
            apaths.push_back(lstr + ":\\");
            if (!vguid.empty()) apaths.push_back("\\\\?\\Volume" + vguid + "\\");
            object o; o.cls = "MSFT_Partition";
            add_s(o, "ObjectId", "Part:" + std::to_string(dnum) + ":" + std::to_string(pnum) + ":" + lstr);
            add_s(o, "DiskId", "\\\\?\\PhysicalDrive" + std::to_string(dnum));
            add_i(o, "DiskNumber", dnum, CIM_UINT32);
            add_i(o, "PartitionNumber", pnum, CIM_UINT32);
            add_i(o, "DriveLetter", (unsigned char)letter, CIM_CHAR16);
            add_u64(o, "Size", sz);
            add_u64(o, "Offset", off);
            add_b(o, "IsActive", letter == 'C');
            add_b(o, "IsBoot", letter == 'C');
            add_b(o, "IsSystem", letter == 'C');
            add_b(o, "IsReadOnly", (stv.f_flag & ST_RDONLY) != 0);
            add_b(o, "IsOffline", false);
            add_b(o, "IsHidden", false);
            add_b(o, "IsShadowCopy", false);
            add_b(o, "NoDefaultDriveLetter", false);
            add_s(o, "GptType", "{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}");
            add_null(o, "MbrType", CIM_UINT16);
            add_s(o, "Guid", !vguid.empty() ? vguid : ("{" + machine_uuid() + "}"));
            add_s_arr(o, "AccessPaths", std::move(apaths));
            add_i(o, "OperationalStatus", 1, CIM_UINT16);
            add_i(o, "TransitionState", 1, CIM_UINT16);
            add_s(o, "Type", "Basic");
            out.push_back(std::move(o));
        }
        return true;
    }
    return false;
}

static bool collect_tpm_ns(const std::string &cls, std::vector<object> &out)
{
    if (!ieq(cls, "Win32_Tpm")) return false;
    const tt_tpm_info &tpm = tt_host_tpm();
    if (!tpm.present) return true;   /* real host inspection only: 0 rows when no host TPM device exists */
    object o; o.cls = "Win32_Tpm";
    add_b(o, "IsEnabled_InitialValue", tpm.enabled);
    add_b(o, "IsActivated_InitialValue", tpm.activated);
    add_b(o, "IsOwned_InitialValue", tpm.owned);
    add_s(o, "SpecVersion", tpm.version_major == 2 ? "2.0, 0, 1.38" : "1.2, 2, 3");
    add_s(o, "ManufacturerVersion", tpm.manufacturer_version);
    if (tpm.version_major == 2) add_s(o, "ManufacturerVersionFull20", tpm.manufacturer_version);
    add_s(o, "ManufacturerVersionInfo", "");
    add_i(o, "ManufacturerId", (long long)tpm.manufacturer_id, CIM_UINT32);
    std::string mfg_txt;
    if (tpm.manufacturer_id) {
        for (int shift = 24; shift >= 0; shift -= 8) {
            unsigned char ch = (unsigned char)((tpm.manufacturer_id >> shift) & 0xFFu);
            if (ch >= 0x20 && ch <= 0x7E) mfg_txt.push_back((char)ch);
        }
        while (!mfg_txt.empty() && mfg_txt.back() == ' ') mfg_txt.pop_back();
    }
    add_s(o, "ManufacturerIdTxt", mfg_txt);
    add_s(o, "PhysicalPresenceVersionInfo", tpm.ppi_version);
    out.push_back(std::move(o));
    return true;
}

/* ------------------------------------------------------------------ WQL */

namespace {
struct expr {
    enum Kind { E_CMP, E_AND, E_OR, E_NOT };
    Kind kind = E_CMP;
    std::string prop, op, value;
    bool is_str = false;
    std::unique_ptr<expr> lhs, rhs;
    ~expr()
    {
        /* Zero-allocation iterative destruction via left-spine flattening. */
        while (lhs || rhs) {
            if (!lhs) lhs = std::move(rhs);
            while (lhs->rhs) {
                auto r = std::move(lhs->rhs);
                lhs->rhs = std::move(r->lhs);
                r->lhs = std::move(lhs);
                lhs = std::move(r);
            }
            auto next = std::move(lhs->lhs);
            lhs = std::move(next);
        }
    }
};
struct query {
    std::string cls;
    std::vector<std::string> props;
    std::unique_ptr<expr> where;
    bool is_assoc = false;
    bool is_refs = false;
    std::string assoc_class;
    std::string result_class;
    std::string role;
    std::string result_role;
    bool ok = false;
};
}
static bool add_where_eq(std::unique_ptr<expr> &w, const std::string &prop, const std::string &val, bool is_str)
{
    std::unique_ptr<expr> c(new (std::nothrow) expr());
    if (!c) return false;
    if (!tt::try_str_reserve(c->prop, prop.size()) || !tt::try_str_reserve(c->value, val.size())) return false;
    c->kind = expr::E_CMP; c->prop = prop; c->op = "="; c->value = val; c->is_str = is_str;
    if (!w) { w = std::move(c); return true; }
    std::unique_ptr<expr> a(new (std::nothrow) expr());
    if (!a) return false;
    a->kind = expr::E_AND; a->lhs = std::move(w); a->rhs = std::move(c);
    w = std::move(a);
    return true;
}
static bool parse_assoc_object_path(const std::string &raw, std::string &cls_out, std::unique_ptr<expr> &where_out)
{
    size_t a = 0, b = raw.size();
    while (a < b && isspace((unsigned char)raw[a])) a++;
    while (b > a && isspace((unsigned char)raw[b - 1])) b--;
    std::string p = raw.substr(a, b - a);
    if (p.empty()) return false;
    /* Strip optional \\server\ns: or ns: prefix before class name */
    size_t scan = 0;
    if (p.size() >= 2 && ((p[0] == '\\' && p[1] == '\\') || (p[0] == '/' && p[1] == '/'))) {
        size_t s = p.find_first_of("\\/", 2);
        if (s == std::string::npos) return false;
        scan = s + 1;
    }
    size_t colon = std::string::npos;
    for (size_t k = scan; k < p.size(); k++) {
        char c = p[k];
        if (c == ':') { colon = k; break; }
        if (c == '.' || c == '=' || c == '"' || c == '\'') break;
    }
    if (colon != std::string::npos) p = p.substr(colon + 1);
    else if (scan > 0) return false;
    if (p.empty()) return false;

    size_t sep = p.find_first_of(".=");
    cls_out = p.substr(0, sep);
    while (!cls_out.empty() && isspace((unsigned char)cls_out.back())) cls_out.pop_back();
    if (cls_out.empty()) return false;
    if (sep == std::string::npos) return true;

    auto read_val = [](const std::string &s, size_t &vp, bool allow_comma, std::string &out, bool &is_str) -> bool {
        while (vp < s.size() && isspace((unsigned char)s[vp])) vp++;
        if (vp >= s.size()) return false;
        out.clear();
        if (s[vp] == '\'' || s[vp] == '"') {
            char qc = s[vp++];
            is_str = true;
            while (vp < s.size() && s[vp] != qc) {
                if (s[vp] == '\\' && vp + 1 < s.size()) vp++;
                if (!tt::try_str_reserve(out, out.size() + 1)) return false;
                out += s[vp++];
            }
            if (vp >= s.size() || s[vp] != qc) return false;
            vp++;
        } else {
            is_str = false;
            size_t start = vp;
            while (vp < s.size() && (!allow_comma || s[vp] != ',') && !isspace((unsigned char)s[vp])) vp++;
            if (vp == start) return false;
            if (!tt::try_str_reserve(out, vp - start)) return false;
            out.assign(s, start, vp - start);
        }
        while (vp < s.size() && isspace((unsigned char)s[vp])) vp++;
        return true;
    };

    if (p[sep] == '=') {
        size_t vp = sep + 1;
        std::string val;
        bool is_str = false;
        if (!read_val(p, vp, false, val, is_str) || vp != p.size()) return false;
        const char *kp = primary_key_prop(cls_out);
        if (!kp) return false;
        return add_where_eq(where_out, kp, val, is_str);
    }

    size_t pos = sep + 1;
    if (pos >= p.size()) return false;
    std::string k, val;
    while (pos < p.size()) {
        while (pos < p.size() && isspace((unsigned char)p[pos])) pos++;
        size_t eq = p.find('=', pos);
        if (eq == std::string::npos) return false;
        size_t ke = eq;
        while (ke > pos && isspace((unsigned char)p[ke - 1])) ke--;
        if (ke == pos) return false;
        if (!tt::try_str_reserve(k, ke - pos)) return false;
        k.assign(p, pos, ke - pos);
        size_t vp = eq + 1;
        bool is_str = false;
        if (!read_val(p, vp, true, val, is_str)) return false;
        if (!add_where_eq(where_out, k, val, is_str)) return false;
        if (vp < p.size()) {
            if (p[vp] != ',') return false;
            vp++;
            while (vp < p.size() && isspace((unsigned char)p[vp])) vp++;
            if (vp >= p.size()) return false;
        }
        pos = vp;
    }
    return true;
}
static query parse_wql(const std::string &q, bool allow_within = false)
{
    query r;
    size_t i = 0;
    auto ws = [&]() { while (i < q.size() && isspace((unsigned char)q[i])) i++; };
    auto word = [&]() {
        ws(); size_t s = i;
        while (i < q.size() && (isalnum((unsigned char)q[i]) || q[i] == '_' || q[i] == '*')) i++;
        return q.substr(s, i - s);
    };
    auto peek_kw = [&](const char *kw) -> bool {
        ws();
        size_t len = strlen(kw);
        if (i + len > q.size()) return false;
        for (size_t k = 0; k < len; k++)
            if (tolower((unsigned char)q[i + k]) != tolower((unsigned char)kw[k])) return false;
        if (i + len < q.size() && (isalnum((unsigned char)q[i + len]) || q[i + len] == '_')) return false;
        return true;
    };
    auto take_kw = [&](const char *kw) -> bool {
        if (!peek_kw(kw)) return false;
        i += strlen(kw);
        return true;
    };
    std::string first = word();
    if (ieq(first, "ASSOCIATORS") || ieq(first, "REFERENCES")) {
        bool is_refs = ieq(first, "REFERENCES");
        if (!ieq(word(), "OF")) return r;
        ws();
        if (i >= q.size() || q[i] != '{') return r;
        i++;
        size_t path_start = i;
        char in_quote = 0;
        bool found_close = false;
        while (i < q.size()) {
            char ch = q[i];
            if (in_quote) {
                if (ch == '\\' && i + 1 < q.size()) { i += 2; continue; }
                if (ch == in_quote) in_quote = 0;
                i++;
            } else {
                if (ch == '\'' || ch == '"') { in_quote = ch; i++; }
                else if (ch == '}') { found_close = true; break; }
                else i++;
            }
        }
        if (!found_close) return r;
        std::string obj_path = q.substr(path_start, i - path_start);
        i++;   /* consume '}' */
        if (!parse_assoc_object_path(obj_path, r.cls, r.where)) return r;
        ws();
        if (i < q.size() && q[i] != ';') {
            if (!take_kw("WHERE")) return r;
            bool got_clause = false;
            for (;;) {
                ws();
                if (i >= q.size() || q[i] == ';') break;
                std::string kw = word();
                if (kw.empty()) return r;
                if (ieq(kw, "ClassDefsOnly") || ieq(kw, "SchemaOnly")) {
                    got_clause = true;
                    continue;
                }
                bool valid_kw = ieq(kw, "ResultClass") || ieq(kw, "Role") || ieq(kw, "RequiredQualifier");
                if (!is_refs)
                    valid_kw = valid_kw || ieq(kw, "AssocClass") || ieq(kw, "ResultRole") || ieq(kw, "RequiredAssocQualifier");
                if (!valid_kw) return r;
                ws();
                if (i >= q.size() || q[i] != '=') return r;
                i++;
                ws();
                std::string val;
                if (i < q.size() && (q[i] == '\'' || q[i] == '"')) {
                    char qc = q[i++];
                    bool closed = false;
                    while (i < q.size()) {
                        char ch = q[i++];
                        if (ch == '\\' && i < q.size()) val += q[i++];
                        else if (ch == qc) { closed = true; break; }
                        else val += ch;
                    }
                    if (!closed) return r;
                } else {
                    val = word();
                    if (val.empty()) return r;
                }
                if (ieq(kw, "AssocClass")) r.assoc_class = std::move(val);
                else if (ieq(kw, "ResultClass")) r.result_class = std::move(val);
                else if (ieq(kw, "Role")) r.role = std::move(val);
                else if (ieq(kw, "ResultRole")) r.result_role = std::move(val);
                got_clause = true;
            }
            if (!got_clause) return r;
        }
        ws();
        if (i < q.size() && q[i] == ';') { i++; ws(); }
        if (i < q.size()) return r;
        r.is_refs = is_refs;
        r.is_assoc = !is_refs;
        r.ok = true;
        return r;
    }
    if (!ieq(first, "SELECT")) return r;
    for (;;) {
        std::string w = word();
        if (w.empty()) return r;
        if (w != "*") r.props.push_back(w);
        ws();
        if (i < q.size() && q[i] == ',') { i++; continue; }
        break;
    }
    if (!ieq(word(), "FROM")) return r;
    r.cls = word();
    if (r.cls.empty()) return r;
    ws();
    if (allow_within && take_kw("WITHIN")) {
        ws();
        size_t ns = i;
        while (i < q.size() && (isdigit((unsigned char)q[i]) || q[i] == '.')) i++;
        if (i == ns) return r;
        ws();
    }
    if (i < q.size() && q[i] == ';') { i++; ws(); if (i == q.size()) { r.ok = true; } return r; }
    if (i < q.size()) {
        if (!take_kw("WHERE")) return r;
        bool bad = false;
        auto new_expr = [&]() -> std::unique_ptr<expr> {
            std::unique_ptr<expr> e(new (std::nothrow) expr());
            if (!e) bad = true;
            return e;
        };
        auto parse_primary = [&](auto &self_or) -> std::unique_ptr<expr> {
            if (tt_stack_ends(16384)) { bad = true; return nullptr; }
            ws();
            if (i < q.size() && q[i] == '(') {
                i++;
                auto sub = self_or(self_or);
                if (!sub || bad) { bad = true; return nullptr; }
                ws();
                if (i >= q.size() || q[i] != ')') { bad = true; return nullptr; }
                i++;
                return sub;
            }
            auto c = new_expr();
            if (!c) return nullptr;
            c->kind = expr::E_CMP;
            c->prop = word();
            while (i < q.size() && q[i] == '.') {
                i++;
                std::string sub = word();
                if (sub.empty()) { bad = true; return nullptr; }
                c->prop += '.';
                c->prop += sub;
            }
            if (c->prop.empty()) { bad = true; return nullptr; }
            ws();
            bool need_val = true;
            if (!q.compare(i, 2, "<>") || !q.compare(i, 2, "!=")) { c->op = "<>"; i += 2; }
            else if (!q.compare(i, 2, "<=")) { c->op = "<="; i += 2; }
            else if (!q.compare(i, 2, ">=")) { c->op = ">="; i += 2; }
            else if (i < q.size() && q[i] == '=') { c->op = "="; i++; }
            else if (i < q.size() && q[i] == '<') { c->op = "<"; i++; }
            else if (i < q.size() && q[i] == '>') { c->op = ">"; i++; }
            else {
                std::string w = word();
                if (ieq(w, "LIKE")) { c->op = "LIKE"; }
                else if (ieq(w, "ISA")) { c->op = "ISA"; }
                else if (ieq(w, "IS")) {
                    std::string w2 = word();
                    if (ieq(w2, "NULL")) { c->op = "IS NULL"; c->is_str = false; need_val = false; }
                    else if (ieq(w2, "NOT")) {
                        if (!ieq(word(), "NULL")) { bad = true; return nullptr; }
                        c->op = "IS NOT NULL"; c->is_str = false; need_val = false;
                    } else { bad = true; return nullptr; }
                } else { bad = true; return nullptr; }
            }
            if (need_val) {
                ws();
                if (i < q.size() && (q[i] == '\'' || q[i] == '"')) {
                    char qc = q[i++];
                    std::string val;
                    bool closed = false;
                    while (i < q.size()) {
                        char ch = q[i++];
                        if (ch == '\\' && i < q.size()) {
                            char esc = q[i++];
                            if (esc != '\\' && esc != '"' && esc != '\'') { bad = true; return nullptr; }
                            val += esc;
                        } else if (ch == qc) {
                            closed = true;
                            break;
                        } else {
                            val += ch;
                        }
                    }
                    if (!closed) { bad = true; return nullptr; }
                    c->value = std::move(val);
                    c->is_str = true;
                } else {
                    size_t s = i;
                    if (i < q.size() && (q[i] == '-' || q[i] == '+')) i++;
                    while (i < q.size() && (isalnum((unsigned char)q[i]) || q[i] == '_' || q[i] == '.')) i++;
                    if (i == s || (i == s + 1 && (q[s] == '-' || q[s] == '+'))) { bad = true; return nullptr; }
                    c->value = q.substr(s, i - s);
                    c->is_str = false;
                }
            }
            return c;
        };
        auto parse_not = [&](auto &self_not, auto &self_or) -> std::unique_ptr<expr> {
            if (tt_stack_ends(16384)) { bad = true; return nullptr; }
            if (take_kw("NOT")) {
                auto sub = self_not(self_not, self_or);
                if (!sub || bad) { bad = true; return nullptr; }
                auto n = new_expr();
                if (!n) return nullptr;
                n->kind = expr::E_NOT; n->lhs = std::move(sub);
                return n;
            }
            return parse_primary(self_or);
        };
        auto parse_and = [&](auto &self_or) -> std::unique_ptr<expr> {
            auto left = parse_not(parse_not, self_or);
            if (!left || bad) return nullptr;
            while (take_kw("AND")) {
                auto right = parse_not(parse_not, self_or);
                if (!right || bad) return nullptr;
                auto a = new_expr();
                if (!a) return nullptr;
                a->kind = expr::E_AND; a->lhs = std::move(left); a->rhs = std::move(right);
                left = std::move(a);
            }
            return left;
        };
        auto parse_or_impl = [&](auto &self_or) -> std::unique_ptr<expr> {
            auto left = parse_and(self_or);
            if (!left || bad) return nullptr;
            while (take_kw("OR")) {
                auto right = parse_and(self_or);
                if (!right || bad) return nullptr;
                auto o = new_expr();
                if (!o) return nullptr;
                o->kind = expr::E_OR; o->lhs = std::move(left); o->rhs = std::move(right);
                left = std::move(o);
            }
            return left;
        };
        r.where = parse_or_impl(parse_or_impl);
        if (!r.where || bad) return r;
        ws();
        if (i < q.size() && q[i] == ';') { i++; ws(); }
        if (i < q.size()) return r;
    }
    r.ok = true;
    return r;
}
static bool like(const std::string &v, const std::string &pat)   /* % and _ wildcards, case-insensitive */
{
    size_t vi = 0, pi = 0, star = std::string::npos, mark = 0;
    while (vi < v.size()) {
        if (pi < pat.size() && (pat[pi] == '_' || tolower((unsigned char)pat[pi]) == tolower((unsigned char)v[vi]))) { vi++; pi++; }
        else if (pi < pat.size() && pat[pi] == '%') { star = pi++; mark = vi; }
        else if (star != std::string::npos) { pi = star + 1; vi = ++mark; }
        else return false;
    }
    while (pi < pat.size() && pat[pi] == '%') pi++;
    return pi == pat.size();
}
static int icmp_str(const std::string &a, const std::string &b) { return tt_ascii_icmp(a, b); }
static bool cmp_op_int(const std::string &op, int cmp)
{
    if (op == "=") return cmp == 0;
    if (op == "<>") return cmp != 0;
    if (op == "<") return cmp < 0;
    if (op == "<=") return cmp <= 0;
    if (op == ">") return cmp > 0;
    if (op == ">=") return cmp >= 0;
    return false;
}
static bool parse_bool_lit(const std::string &s, bool &out)
{
    if (ieq(s, "true") || s == "1" || s == "-1") { out = true; return true; }
    if (ieq(s, "false") || s == "0") { out = false; return true; }
    return false;
}
static int wql_int_base(const char *s)
{
    while (*s && isspace((unsigned char)*s)) s++;
    if (*s == '+' || *s == '-') s++;
    return (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) ? 16 : 10;
}
static bool wql_parse_i64(const std::string &val, long long &out)
{
    if (val.empty()) return false;
    tt::KeepErrno ke;
    const char *s = val.c_str();
    int base = wql_int_base(s);
    errno = 0;
    char *ep = nullptr;
    long long v = strtoll(s, &ep, base);
    if (!ep || ep == s || *ep != '\0' || errno == ERANGE) return false;
    out = v;
    return true;
}
static bool wql_parse_u64(const std::string &val, unsigned long long &out)
{
    if (val.empty()) return false;
    tt::KeepErrno ke;
    const char *s = val.c_str();
    while (*s && isspace((unsigned char)*s)) s++;
    if (*s == '-') return false;
    int base = wql_int_base(s);
    errno = 0;
    char *ep = nullptr;
    unsigned long long v = strtoull(s, &ep, base);
    if (!ep || ep == s || *ep != '\0' || errno == ERANGE) return false;
    out = v;
    return true;
}
static inline locale_t wmi_c_num_loc() noexcept { return tt_c_numeric_locale(); }
__attribute__((format(printf, 3, 4)))
static int wmi_c_snprintf(char *buf, size_t sz, const char *fmt, ...) noexcept
{
    locale_t c = wmi_c_num_loc();
    locale_t prev = c ? uselocale(c) : (locale_t)0;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sz, fmt, ap);
    va_end(ap);
    if (c && prev) uselocale(prev);
    return n;
}
static bool wql_parse_f64(const std::string &val, double &out)
{
    if (val.empty()) return false;
    tt::KeepErrno ke;
    const char *s = val.c_str();
    locale_t c = wmi_c_num_loc();
    errno = 0;
    char *ep = nullptr;
    double v = c ? strtod_l(s, &ep, c) : strtod(s, &ep);
    if (!ep || ep == s || *ep != '\0' || errno == ERANGE) return false;
    out = v;
    return true;
}
static bool eval_cmp(const object &o, const expr *e)
{
    prop sys_p;
    const prop *p = find_prop(o, e->prop);
    if (!p && e->prop.size() >= 2 && e->prop[0] == '_' && e->prop[1] == '_') {
        if (ieq(e->prop, "__CLASS")) { sys_p = { "__CLASS", CIM_STRING, o.cls, 0, false, 0.0, {}, 0, false, {}, {} }; p = &sys_p; }
        else if (ieq(e->prop, "__RELPATH")) { sys_p = { "__RELPATH", CIM_STRING, make_relpath(o), 0, false, 0.0, {}, 0, false, {}, {} }; p = &sys_p; }
        else if (ieq(e->prop, "__NAMESPACE")) { sys_p = { "__NAMESPACE", CIM_STRING, o.ns, 0, false, 0.0, {}, 0, false, {}, {} }; p = &sys_p; }
        else if (ieq(e->prop, "__GENUS")) { sys_p = { "__GENUS", CIM_SINT32, "", o.genus, false, 0.0, {}, 0, false, {}, {} }; p = &sys_p; }
    }
    bool is_null = !p || p->null;
    if (e->op == "IS NULL") return is_null;
    if (e->op == "IS NOT NULL") return !is_null;
    if (!e->is_str && ieq(e->value, "null")) {
        if (e->op == "=") return is_null;
        if (e->op == "<>") return !is_null;
        return false;
    }
    if (e->op == "ISA") {
        /* Win11 26100 (p8s6/wmi_notif_isa): ISA applies to embedded objects (__this / CIM_OBJECT),
         * not string properties such as __CLASS (WHERE __CLASS ISA '...' yields 0 rows). */
        if (ieq(e->prop, "__THIS")) {
            if (ieq(o.cls, e->value)) return true;
            for (const std::string &d : class_derivation(o)) if (ieq(d, e->value)) return true;
            return false;
        }
        if (is_null || p->cim != CIM_OBJECT) return false;
        return ieq(p->s, e->value);
    }
    if (is_null) return e->op == "<>";
    if (p->cim & CIM_FLAG_ARRAY) return e->op == "<>";

    if (p->cim == CIM_BOOLEAN) {
        bool lhs = p->n != 0;
        if (e->op == "LIKE") return like(lhs ? "true" : "false", e->value);
        bool rhs = false;
        if (!parse_bool_lit(e->value, rhs)) return e->op == "<>";
        int cmp = (int)lhs - (int)rhs;
        return cmp_op_int(e->op, cmp);
    }
    if (p->cim == CIM_REAL32 || p->cim == CIM_REAL64) {
        if (e->op == "LIKE") {
            char nb[64]; wmi_c_snprintf(nb, sizeof nb, "%.15g", p->d);
            return like(nb, e->value);
        }
        double rv = 0.0;
        if (!wql_parse_f64(e->value, rv)) return e->op == "<>";
        if (std::isnan(p->d) || std::isnan(rv)) return e->op == "<>";
        int cmp = p->d < rv ? -1 : p->d > rv ? 1 : 0;
        return cmp_op_int(e->op, cmp);
    }
    if (p->cim == CIM_UINT64) {
        tt::KeepErrno ke;
        unsigned long long lv = p->s.empty() ? (unsigned long long)p->n : strtoull(p->s.c_str(), nullptr, 10);
        if (e->op == "LIKE") return like(p->s.empty() ? std::to_string(lv) : p->s, e->value);
        if (!e->value.empty() && e->value[0] == '-') {
            long long sv = 0;
            if (!wql_parse_i64(e->value, sv)) return e->op == "<>";
            return cmp_op_int(e->op, sv < 0 ? 1 : (lv > 0 ? 1 : 0));
        }
        unsigned long long rv = 0;
        if (!wql_parse_u64(e->value, rv)) return e->op == "<>";
        int cmp = lv < rv ? -1 : lv > rv ? 1 : 0;
        return cmp_op_int(e->op, cmp);
    }
    if (p->cim == CIM_SINT64) {
        tt::KeepErrno ke;
        long long lv = p->s.empty() ? p->n : strtoll(p->s.c_str(), nullptr, 10);
        if (e->op == "LIKE") return like(p->s.empty() ? std::to_string(lv) : p->s, e->value);
        long long rv = 0;
        if (!wql_parse_i64(e->value, rv)) return e->op == "<>";
        int cmp = lv < rv ? -1 : lv > rv ? 1 : 0;
        return cmp_op_int(e->op, cmp);
    }
    if (p->cim == CIM_STRING || p->cim == CIM_DATETIME || p->cim == CIM_REFERENCE) {
        if (e->op == "LIKE") return like(p->s, e->value);
        return cmp_op_int(e->op, icmp_str(p->s, e->value));
    }
    if (p->cim == CIM_CHAR16) {
        if (e->is_str || e->op == "LIKE") {
            std::u16string lhs_u16;
            if (p->n > 0 && p->n <= 0xFFFF) lhs_u16.push_back((char16_t)p->n);
            std::string ps = tt_u16_to_utf8(lhs_u16);
            if (e->op == "LIKE") return like(ps, e->value);
            std::u16string rhs_u16 = tt_utf8_to_u16(e->value);
            if (rhs_u16.size() != 1) return e->op == "<>";
            char16_t lc = (char16_t)p->n, rc = rhs_u16[0];
            if (lc >= 'A' && lc <= 'Z') lc = (char16_t)(lc + 32);
            if (rc >= 'A' && rc <= 'Z') rc = (char16_t)(rc + 32);
            return cmp_op_int(e->op, lc < rc ? -1 : lc > rc ? 1 : 0);
        }
        long long rv = 0;
        if (!wql_parse_i64(e->value, rv)) return e->op == "<>";
        return cmp_op_int(e->op, p->n < rv ? -1 : p->n > rv ? 1 : 0);
    }
    /* remaining integer types (CIM_SINT8/16/32, CIM_UINT8/16/32) */
    if (e->op == "LIKE") return like(std::to_string(p->n), e->value);
    long long rv = 0;
    if (!wql_parse_i64(e->value, rv)) {
        double rvd = 0.0;
        if (!wql_parse_f64(e->value, rvd)) return e->op == "<>";
        double lvd = (double)p->n;
        if (std::isnan(lvd) || std::isnan(rvd)) return e->op == "<>";
        int cmp = lvd < rvd ? -1 : lvd > rvd ? 1 : 0;
        return cmp_op_int(e->op, cmp);
    }
    int cmp = p->n < rv ? -1 : p->n > rv ? 1 : 0;
    return cmp_op_int(e->op, cmp);
}
static bool eval_expr(const object &o, const expr *root)
{
    if (!root) return true;
    struct Frame { const expr *e; bool left_done; };
    std::vector<Frame> st;
    if (!tt::try_vec_grow(st, 1)) return false;
    st.push_back({ root, false });
    bool res = false;
    while (!st.empty()) {
        Frame &f = st.back();
        const expr *e = f.e;
        if (!f.left_done) {
            if (e->kind == expr::E_AND || e->kind == expr::E_OR || e->kind == expr::E_NOT) {
                f.left_done = true;
                if (!tt::try_vec_grow(st, st.size() + 1)) return false;
                st.push_back({ e->lhs.get(), false });
                continue;
            }
            st.pop_back();
            res = eval_cmp(o, e);
        } else {
            st.pop_back();
            if (e->kind == expr::E_NOT) res = !res;
            else if (e->kind == expr::E_AND) {
                if (res) {
                    if (!tt::try_vec_grow(st, st.size() + 1)) return false;
                    st.push_back({ e->rhs.get(), false });
                }
            } else /* E_OR */ {
                if (!res) {
                    if (!tt::try_vec_grow(st, st.size() + 1)) return false;
                    st.push_back({ e->rhs.get(), false });
                }
            }
        }
    }
    return res;
}
static bool matches(const object &o, const std::unique_ptr<expr> &where) { return eval_expr(o, where.get()); }
/* Key of an object path the class does not have (Win11 26100: WBEM_E_INVALID_OBJECT_PATH). Only for object paths:
   Titania's instances lack part of the Windows schema, so a WHERE in a query must not be rejected by this. */
static const char *unknown_where_prop(const expr *root, const std::vector<object> &all)
{
    if (!root || all.empty()) return nullptr;
    std::vector<const expr *> st;
    if (!tt::try_vec_grow(st, 1)) return nullptr;
    st.push_back(root);
    while (!st.empty()) {
        const expr *e = st.back();
        st.pop_back();
        if (e->kind != expr::E_CMP) {
            if (e->lhs) {
                if (!tt::try_vec_grow(st, st.size() + 1)) return nullptr;
                st.push_back(e->lhs.get());
            }
            if (e->rhs) {
                if (!tt::try_vec_grow(st, st.size() + 1)) return nullptr;
                st.push_back(e->rhs.get());
            }
            continue;
        }
        if (e->prop.size() >= 2 && e->prop[0] == '_' && e->prop[1] == '_') continue;
        bool known = false;
        for (const object &o : all) if (find_prop(o, e->prop)) { known = true; break; }
        if (!known) return e->prop.c_str();
    }
    return nullptr;
}
static void set_null(prop &p)
{
    p.null = true;
    p.s.clear(); p.n = 0; p.d = 0.0;
    p.bytes.clear(); p.i32s.clear(); p.strs.clear();
}

/* ------------------------------------------------------------------ COM objects */

namespace {

template <class P>
static void fill_variant(const P &p, VARIANT *v)
{
    tt_VariantInit(v);
    if (p.null) { v->vt = VT_NULL; return; }
    if (p.cim == (CIM_UINT8 | CIM_FLAG_ARRAY)) {
        typedef SAFEARRAY *(WINAPI *sacv_t)(USHORT, LONG, ULONG);
        typedef HRESULT (WINAPI *sape_t)(SAFEARRAY *, LONG *, void *);
        static void *c_slot = nullptr, *p_slot = nullptr;
        auto create = (sacv_t)tt_cached_builtin(&c_slot, "oleaut32", "SafeArrayCreateVector");
        auto put = (sape_t)tt_cached_builtin(&p_slot, "oleaut32", "SafeArrayPutElement");
        if (create && put) {
            SAFEARRAY *sa = create(VT_UI1, 0, (ULONG)p.bytes.size());
            if (sa) {
                for (LONG idx = 0; idx < (LONG)p.bytes.size(); idx++) {
                    BYTE b = p.bytes[(size_t)idx];
                    put(sa, &idx, &b);
                }
                v->vt = VT_ARRAY | VT_UI1;
                v->parray = sa;
                return;
            }
        }
        v->vt = VT_NULL;
        return;
    }
    if (p.cim == (CIM_UINT16 | CIM_FLAG_ARRAY) || p.cim == (CIM_UINT32 | CIM_FLAG_ARRAY) || p.cim == (CIM_SINT32 | CIM_FLAG_ARRAY)) {
        typedef SAFEARRAY *(WINAPI *sacv_t)(USHORT, LONG, ULONG);
        typedef HRESULT (WINAPI *sape_t)(SAFEARRAY *, LONG *, void *);
        static void *c_slot = nullptr, *p_slot = nullptr;
        auto create = (sacv_t)tt_cached_builtin(&c_slot, "oleaut32", "SafeArrayCreateVector");
        auto put = (sape_t)tt_cached_builtin(&p_slot, "oleaut32", "SafeArrayPutElement");
        if (create && put) {
            SAFEARRAY *sa = create(VT_I4, 0, (ULONG)p.i32s.size());
            if (sa) {
                for (LONG idx = 0; idx < (LONG)p.i32s.size(); idx++) {
                    LONG iv = (LONG)p.i32s[(size_t)idx];
                    put(sa, &idx, &iv);
                }
                v->vt = VT_ARRAY | VT_I4;
                v->parray = sa;
                return;
            }
        }
        v->vt = VT_NULL;
        return;
    }
    if (p.cim == (CIM_STRING | CIM_FLAG_ARRAY)) {
        typedef SAFEARRAY *(WINAPI *sacv_t)(USHORT, LONG, ULONG);
        typedef HRESULT (WINAPI *sape_t)(SAFEARRAY *, LONG *, void *);
        typedef HRESULT (WINAPI *sad_t)(SAFEARRAY *);
        static void *c_slot = nullptr, *p_slot = nullptr, *d_slot = nullptr;
        auto create = (sacv_t)tt_cached_builtin(&c_slot, "oleaut32", "SafeArrayCreateVector");
        auto put = (sape_t)tt_cached_builtin(&p_slot, "oleaut32", "SafeArrayPutElement");
        auto destroy = (sad_t)tt_cached_builtin(&d_slot, "oleaut32", "SafeArrayDestroy");
        if (create && put && destroy) {
            SAFEARRAY *sa = create(VT_BSTR, 0, (ULONG)p.strs.size());
            if (sa) {
                bool ok = true;
                for (LONG idx = 0; idx < (LONG)p.strs.size(); idx++) {
                    BSTR bs = bstr_u8(p.strs[(size_t)idx]);
                    if (!bs || put(sa, &idx, bs) < 0) {
                        if (bs) tt_SysFreeString(bs);
                        destroy(sa);
                        ok = false;
                        break;
                    }
                    tt_SysFreeString(bs);
                }
                if (ok) {
                    v->vt = VT_ARRAY | VT_BSTR;
                    v->parray = sa;
                    return;
                }
            }
        }
        v->vt = VT_NULL;
        return;
    }
    switch (p.cim) {
    case CIM_STRING: case CIM_DATETIME: case CIM_REFERENCE: case CIM_UINT64: case CIM_SINT64:
        v->vt = VT_BSTR; v->bstrVal = bstr_u8(p.s); break;
    case CIM_BOOLEAN:
        v->vt = VT_BOOL; v->boolVal = p.n ? VARIANT_TRUE : VARIANT_FALSE; break;
    case CIM_REAL32:
        v->vt = VT_R4; v->fltVal = (float)p.d; break;
    case CIM_REAL64:
        v->vt = VT_R8; v->dblVal = p.d; break;
    case CIM_UINT8:
        v->vt = VT_UI1; v->bVal = (BYTE)p.n; break;
    case CIM_SINT8: case CIM_SINT16: case CIM_CHAR16:   /* WMI's automation types for these (bug: VT_I4) */
        v->vt = VT_I2; v->iVal = (SHORT)p.n; break;
    default:
        v->vt = VT_I4; v->lVal = (LONG)p.n; break;
    }
}

static bool prop_from_variant(prop &p, const VARIANT *v_in, LONG requested_cim)
{
    struct PfvState {
        VARIANT deref;
        VARIANT ev;
        prop np;
        PfvState() { tt_VariantInit(&deref); tt_VariantInit(&ev); }
        void drain()
        {
            if (ev.vt != VT_EMPTY) {
                VARIANT e = ev;
                tt_VariantInit(&ev);
                tt_VariantClear(&e);
            }
            if (deref.vt != VT_EMPTY) {
                VARIANT d = deref;
                tt_VariantInit(&deref);
                tt_VariantClear(&d);
            }
        }
        static void cleanup(void *x)
        {
            auto *s = static_cast<PfvState *>(x);
            if (!s) return;
            if (!tt_unwind_ending) {
                tt::UnwindUndo rearm(s, cleanup);
                s->drain();
                rearm.end();
            }
            delete s;
        }
    };
    struct PfvGuard {
        PfvState *s;
        tt::UnwindUndo undo;
        __attribute__((always_inline)) explicit PfvGuard(PfvState *x) : s(x), undo(x, PfvState::cleanup) {}
        __attribute__((always_inline)) ~PfvGuard()
        {
            undo.back();
            if (s && !tt_unwind_ending) s->drain();
            undo.end();
            delete s;
        }
        PfvGuard(const PfvGuard &) = delete;
        PfvGuard &operator=(const PfvGuard &) = delete;
    };
    auto *st = new (std::nothrow) PfvState();
    if (!st) return false;
    PfvGuard guard(st);

    const VARIANT *v = v_in;
    if (v) {   /* a probed snapshot of the program's VARIANT (its BSTR too) */
        if (FAILED(variant_copy_ind(&st->deref, v))) return false;
        v = &st->deref;
    }

    if (!v || v->vt == VT_NULL || v->vt == VT_EMPTY) {
        p.null = true;
        p.s.clear(); p.n = 0; p.d = 0.0; p.bytes.clear(); p.i32s.clear(); p.strs.clear();
        if (requested_cim) p.cim = (int)requested_cim;
        return true;
    }

    int target_cim = requested_cim ? (int)requested_cim : 0;
    if (!target_cim) {
        switch (v->vt) {
        case VT_BSTR: target_cim = CIM_STRING; break;
        case VT_BOOL: target_cim = CIM_BOOLEAN; break;
        case VT_I1:   target_cim = CIM_SINT8; break;
        case VT_UI1:  target_cim = CIM_UINT8; break;
        case VT_I2:   target_cim = CIM_SINT16; break;
        case VT_UI2:  target_cim = CIM_UINT16; break;
        case VT_I4: case VT_INT:   target_cim = CIM_SINT32; break;
        case VT_UI4: case VT_UINT: target_cim = CIM_UINT32; break;
        case VT_I8:   target_cim = CIM_SINT64; break;
        case VT_UI8:  target_cim = CIM_UINT64; break;
        case VT_R4:   target_cim = CIM_REAL32; break;
        case VT_R8:   target_cim = CIM_REAL64; break;
        case VT_ARRAY | VT_UI1:  target_cim = CIM_UINT8 | CIM_FLAG_ARRAY; break;
        case VT_ARRAY | VT_BSTR: target_cim = CIM_STRING | CIM_FLAG_ARRAY; break;
        case VT_ARRAY | VT_I4:   target_cim = CIM_SINT32 | CIM_FLAG_ARRAY; break;
        default:      return false;
        }
    }

    auto read_int = [&](long long &out_s, unsigned long long &out_u, bool &is_u) -> bool {
        is_u = false;
        switch (v->vt) {
        case VT_I1:  out_s = (long long)(signed char)v->cVal; out_u = (unsigned long long)out_s; return true;
        case VT_UI1: out_u = v->bVal; out_s = (long long)out_u; is_u = true; return true;
        case VT_I2:  out_s = (long long)v->iVal; out_u = (unsigned long long)out_s; return true;
        case VT_UI2: out_u = v->uiVal; out_s = (long long)out_u; is_u = true; return true;
        case VT_I4: case VT_INT:   out_s = (long long)v->lVal; out_u = (unsigned long long)out_s; return true;
        case VT_UI4: case VT_UINT: out_u = (unsigned long)v->ulVal; out_s = (long long)out_u; is_u = true; return true;
        case VT_I8:  out_s = (long long)v->llVal; out_u = (unsigned long long)out_s; return true;
        case VT_UI8: out_u = (unsigned long long)v->ullVal; out_s = (long long)out_u; is_u = true; return true;
        default: return false;
        }
    };

    prop &np = st->np;
    np.name = p.name;
    np.cim = target_cim;
    np.null = false;
    np.handle = p.handle;

    switch (target_cim) {
    case CIM_STRING: case CIM_DATETIME: case CIM_REFERENCE:
        if (v->vt != VT_BSTR) return false;
        np.s = u8(v->bstrVal);
        break;
    case CIM_BOOLEAN:
        if (v->vt == VT_BOOL) { np.n = v->boolVal ? 1 : 0; }
        else {
            long long sv = 0; unsigned long long uv = 0; bool iu = false;
            if (!read_int(sv, uv, iu)) return false;
            np.n = (sv != 0) ? 1 : 0;
        }
        break;
    case CIM_REAL32: case CIM_REAL64:
        if (v->vt == VT_R4) np.d = (double)v->fltVal;
        else if (v->vt == VT_R8) np.d = v->dblVal;
        else {
            long long sv = 0; unsigned long long uv = 0; bool iu = false;
            if (!read_int(sv, uv, iu)) return false;
            np.d = iu ? (double)uv : (double)sv;
        }
        break;
    case CIM_UINT64: case CIM_SINT64:
        if (v->vt == VT_BSTR) {
            std::string s = u8(v->bstrVal);
            if (s.empty()) return false;
            tt::KeepErrno ke;
            errno = 0; char *end = nullptr;
            if (target_cim == CIM_UINT64) {
                if (s[0] == '-') return false;
                unsigned long long uv = strtoull(s.c_str(), &end, 10);
                if (end == s.c_str() || *end != '\0' || errno == ERANGE) return false;
                np.n = (long long)uv;
                np.s = std::to_string(uv);
            } else {
                long long sv = strtoll(s.c_str(), &end, 10);
                if (end == s.c_str() || *end != '\0' || errno == ERANGE) return false;
                np.n = sv;
                np.s = std::to_string(sv);
            }
        } else {
            long long sv = 0; unsigned long long uv = 0; bool iu = false;
            if (!read_int(sv, uv, iu)) return false;
            np.n = sv;
            np.s = (target_cim == CIM_UINT64) ? std::to_string(uv) : std::to_string(sv);
        }
        break;
    case CIM_SINT8: case CIM_UINT8: case CIM_SINT16: case CIM_UINT16:
    case CIM_SINT32: case CIM_UINT32: case CIM_CHAR16: {
        long long sv = 0; unsigned long long uv = 0; bool iu = false;
        if (!read_int(sv, uv, iu)) return false;
        np.n = sv;
        break;
    }
    case CIM_UINT8 | CIM_FLAG_ARRAY:
    case CIM_STRING | CIM_FLAG_ARRAY:
    case CIM_SINT32 | CIM_FLAG_ARRAY:
    case CIM_UINT32 | CIM_FLAG_ARRAY: {
        if (!(v->vt & VT_ARRAY) || !v->parray) return false;
        SAFEARRAY *sa = v->parray;
        typedef UINT (WINAPI *dim_t)(SAFEARRAY *);
        typedef UINT (WINAPI *esz_t)(SAFEARRAY *);
        typedef HRESULT (WINAPI *vt_t)(SAFEARRAY *, VARTYPE *);
        typedef HRESULT (WINAPI *bnd_t)(SAFEARRAY *, UINT, LONG *);
        typedef HRESULT (WINAPI *get_t)(SAFEARRAY *, LONG *, void *);
        auto pDim = (dim_t)TT_BL_CACHED("oleaut32", "SafeArrayGetDim");
        auto pEsz = (esz_t)TT_BL_CACHED("oleaut32", "SafeArrayGetElemsize");
        auto pVt  = (vt_t)TT_BL_CACHED("oleaut32", "SafeArrayGetVartype");
        auto pLb  = (bnd_t)TT_BL_CACHED("oleaut32", "SafeArrayGetLBound");
        auto pUb  = (bnd_t)TT_BL_CACHED("oleaut32", "SafeArrayGetUBound");
        auto pGet = (get_t)TT_BL_CACHED("oleaut32", "SafeArrayGetElement");
        if (!pDim || !pEsz || !pVt || !pLb || !pUb || !pGet || pDim(sa) != 1) return false;
        VARTYPE savt = VT_EMPTY;
        if (FAILED(pVt(sa, &savt)) || savt == VT_RECORD) return false;
        USHORT evt = v->vt & ~VT_ARRAY;
        if (savt != evt) return false;
        UINT want_esz = (evt == VT_UI1) ? 1u
                      : (evt == VT_I4 || evt == VT_UI4) ? 4u
                      : (evt == VT_BSTR) ? (UINT)sizeof(BSTR)
                      : (evt == VT_VARIANT) ? (UINT)sizeof(VARIANT) : 0u;
        if (!want_esz || pEsz(sa) != want_esz) return false;
        LONG lb = 0, ub = -1;
        if (FAILED(pLb(sa, 1, &lb)) || FAILED(pUb(sa, 1, &ub))) return false;
        int64_t cnt = (ub >= lb) ? (int64_t)ub - (int64_t)lb + 1 : 0;
        if (cnt < 0) return false;
        for (int64_t i = 0; i < cnt; i++) {
            LONG idx = (LONG)((int64_t)lb + i);
            if (target_cim == (CIM_UINT8 | CIM_FLAG_ARRAY)) {
                BYTE bval = 0;
                if (evt == VT_UI1) {
                    if (FAILED(pGet(sa, &idx, &bval))) return false;
                } else if (evt == VT_I4 || evt == VT_UI4) {
                    LONG lv = 0; if (FAILED(pGet(sa, &idx, &lv))) return false;
                    bval = (BYTE)lv;
                } else if (evt == VT_VARIANT) {
                    tt_VariantInit(&st->ev);
                    if (FAILED(pGet(sa, &idx, &st->ev))) return false;
                    bool ok_e = true;
                    if (st->ev.vt == VT_UI1) bval = st->ev.bVal;
                    else if (st->ev.vt == VT_I2) bval = (BYTE)st->ev.iVal;
                    else if (st->ev.vt == VT_UI2) bval = (BYTE)st->ev.uiVal;
                    else if (st->ev.vt == VT_I4 || st->ev.vt == VT_INT) bval = (BYTE)st->ev.lVal;
                    else if (st->ev.vt == VT_UI4 || st->ev.vt == VT_UINT) bval = (BYTE)st->ev.ulVal;
                    else ok_e = false;
                    VARIANT ev_tmp = st->ev; tt_VariantInit(&st->ev);
                    tt_VariantClear(&ev_tmp);
                    if (!ok_e) return false;
                } else return false;
                if (!tt::try_vec_grow(np.bytes, np.bytes.size() + 1)) return false;
                np.bytes.push_back(bval);
            } else if (target_cim == (CIM_STRING | CIM_FLAG_ARRAY)) {
                if (evt == VT_BSTR) {
                    BSTR bs = nullptr;
                    if (FAILED(pGet(sa, &idx, &bs))) return false;
                    if (!tt::try_vec_grow(np.strs, np.strs.size() + 1)) { tt_SysFreeString(bs); return false; }
                    np.strs.push_back(bs ? u8(bs) : std::string());
                    tt_SysFreeString(bs);
                } else if (evt == VT_VARIANT) {
                    tt_VariantInit(&st->ev);
                    if (FAILED(pGet(sa, &idx, &st->ev))) return false;
                    bool ok_e = (st->ev.vt == VT_BSTR);
                    if (ok_e) {
                        if (!tt::try_vec_grow(np.strs, np.strs.size() + 1)) ok_e = false;
                        else np.strs.push_back(st->ev.bstrVal ? u8(st->ev.bstrVal) : std::string());
                    }
                    VARIANT ev_tmp = st->ev; tt_VariantInit(&st->ev);
                    tt_VariantClear(&ev_tmp);
                    if (!ok_e) return false;
                } else return false;
            } else {
                int32_t iv = 0;
                if (evt == VT_I4 || evt == VT_UI4) {
                    if (FAILED(pGet(sa, &idx, &iv))) return false;
                } else if (evt == VT_VARIANT) {
                    tt_VariantInit(&st->ev);
                    if (FAILED(pGet(sa, &idx, &st->ev))) return false;
                    bool ok_e = (st->ev.vt == VT_I4 || st->ev.vt == VT_UI4 || st->ev.vt == VT_I2 || st->ev.vt == VT_UI2);
                    if (st->ev.vt == VT_I4 || st->ev.vt == VT_UI4) iv = st->ev.lVal;
                    else if (st->ev.vt == VT_I2) iv = st->ev.iVal;
                    else if (st->ev.vt == VT_UI2) iv = (int32_t)st->ev.uiVal;
                    VARIANT ev_tmp = st->ev; tt_VariantInit(&st->ev);
                    tt_VariantClear(&ev_tmp);
                    if (!ok_e) return false;
                } else return false;
                if (!tt::try_vec_grow(np.i32s, np.i32s.size() + 1)) return false;
                np.i32s.push_back(iv);
            }
        }
        break;
    }
    default:
        return false;
    }
    p = std::move(np);
    return true;
}

static unsigned long long prop_u64(const prop &p)
{
    tt::KeepErrno ke;
    if (p.cim == CIM_UINT64 && !p.s.empty()) return strtoull(p.s.c_str(), nullptr, 10);
    if (p.cim == CIM_SINT64 && !p.s.empty()) return (unsigned long long)strtoll(p.s.c_str(), nullptr, 10);
    return (unsigned long long)p.n;
}

/* ------------------------------------------------------------------ IWbemQualifierSet (forward decl; backed by ClassObject) */

class ClassObject;

class QualifierSet final : public tt::Com<QualifierSet, IWbemQualifierSet> {
    ClassObject *owner_;
    std::string prop_name_;
    size_t iter_ = 0;
    LONG iter_flags_ = 0;
    bool enumerating_ = false;
    static bool matches_flags(const qual_item &q, LONG flags)
    {
        LONG origin = flags & WBEM_MASK_CONDITION_ORIGIN;
        if (origin == WBEM_FLAG_LOCAL_ONLY) return (q.flavor & WBEM_FLAVOR_MASK_ORIGIN) == WBEM_FLAVOR_ORIGIN_LOCAL;
        if (origin == WBEM_FLAG_PROPAGATED_ONLY) return (q.flavor & WBEM_FLAVOR_MASK_ORIGIN) == WBEM_FLAVOR_ORIGIN_PROPAGATED;
        return true;
    }
    std::vector<qual_item> *vec_locked();
public:
    QualifierSet(ClassObject *owner, std::string prop_name);
    ~QualifierSet();

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWbemQualifierSet }); }
    HRESULT WINAPI Get(LPCWSTR name, LONG flags, VARIANT *val, LONG *flavor) override;
    HRESULT WINAPI Put(LPCWSTR name, VARIANT *val, LONG flavor) override;
    HRESULT WINAPI Delete(LPCWSTR name) override;
    HRESULT WINAPI GetNames(LONG flags, SAFEARRAY **names) override;
    HRESULT WINAPI BeginEnumeration(LONG flags) override;
    HRESULT WINAPI Next(LONG flags, BSTR *name, VARIANT *val, LONG *flavor) override;
    HRESULT WINAPI EndEnumeration() override;
};

/* ------------------------------------------------------------------ IWbemContext */

class Context final : public tt::Com<Context, IWbemContext> {
    struct entry {
        std::u16string name;
        std::shared_ptr<const VarBox> val;
    };
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<entry> entries_;
    size_t iter_ = 0;
    bool enumerating_ = false;
public:
    Context() = default;
    explicit Context(std::vector<entry> e) : entries_(std::move(e)) {}
    ~Context() { pthread_mutex_destroy(&lock_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Context *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->entries_.empty()) {
            tt::UnwindUndo retry(self, destroy, false, true);
            while (!self->entries_.empty()) {
                std::shared_ptr<const VarBox> v = std::move(self->entries_.back().val);
                self->entries_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                v.reset();
            }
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
        HRESULT hr = qi(iid, out, { &IID_IWbemContext });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI Clone(IWbemContext **copy) override
    {
        if (!copy || !tt_mem_writable(copy, sizeof(*copy))) return WBEM_E_INVALID_PARAMETER;
        std::vector<entry> snap;
        bool oom = false;
        {
            tt::SysvScopedLock lk2(lock_);
            if (!tt::try_vec_grow(snap, entries_.size())) {
                oom = true;
            } else {
                for (const entry &e : entries_) {
                    std::u16string nm;
                    if (!tt::try_str_reserve(nm, e.name.size())) { oom = true; break; }
                    nm.assign(e.name);
                    snap.push_back({ std::move(nm), e.val });
                }
            }
        }
        if (oom) return WBEM_E_OUT_OF_MEMORY;
        IWbemContext *c = new (std::nothrow) Context(std::move(snap));
        if (!c) return WBEM_E_OUT_OF_MEMORY;
        if (!wmi_poke_ptr(copy, c)) { c->Release(); return WBEM_E_INVALID_PARAMETER; }
        return S_OK;
    }
    HRESULT WINAPI GetNames(LONG flags, SAFEARRAY **names) override
    {
        if (flags != 0 || !names || !tt_mem_writable(names, sizeof(*names))) return WBEM_E_INVALID_PARAMETER;
        std::vector<std::u16string> out;
        bool oom = false;
        {
            tt::SysvScopedLock lk2(lock_);
            if (!tt::try_vec_grow(out, entries_.size())) {
                oom = true;
            } else {
                for (const entry &e : entries_) {
                    std::u16string nm;
                    if (!tt::try_str_reserve(nm, e.name.size())) { oom = true; break; }
                    nm.assign(e.name);
                    out.push_back(std::move(nm));
                }
            }
        }
        if (oom) return WBEM_E_OUT_OF_MEMORY;
        SAFEARRAY *sa = nullptr;
        HRESULT hr = make_bstr_safearray(out, &sa);
        if (FAILED(hr)) return hr;
        if (!wmi_poke_ptr(names, sa)) {
            static void *d_slot = nullptr;
            auto destroy = (HRESULT (WINAPI *)(SAFEARRAY *))tt_cached_builtin(&d_slot, "oleaut32", "SafeArrayDestroy");
            if (destroy && sa) destroy(sa);
            return WBEM_E_INVALID_PARAMETER;
        }
        return S_OK;
    }
    HRESULT WINAPI BeginEnumeration(LONG flags) override
    {
        if (flags != 0) return WBEM_E_INVALID_PARAMETER;
        tt::ScopedLock lk2(lock_);
        iter_ = 0; enumerating_ = true;
        lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI Next(LONG flags, BSTR *name, VARIANT *val) override
    {
        if (flags != 0) return WBEM_E_INVALID_PARAMETER;
        if (name && !tt_mem_writable(name, sizeof(*name))) return WBEM_E_INVALID_PARAMETER;
        if (val && !tt_mem_writable(val, sizeof(*val))) return WBEM_E_INVALID_PARAMETER;
        entry snap;
        size_t prev_iter = 0;
        tt::SysvScopedLock lk2(lock_);
        if (!enumerating_) { lk2.unlock(); return WBEM_E_UNEXPECTED; }
        if (iter_ >= entries_.size()) { lk2.unlock(); return WBEM_S_NO_MORE_DATA; }
        prev_iter = iter_;
        snap = entries_[iter_++];
        lk2.unlock();
        HRESULT hr = S_OK;
        VARIANT v;
        tt_VariantInit(&v);
        if (val) hr = snap.val ? tt_VariantCopy(&v, &snap.val->v) : S_OK;
        BSTR bn = nullptr;
        if (SUCCEEDED(hr) && name) {
            bn = bstr(snap.name);
            if (!bn) hr = WBEM_E_OUT_OF_MEMORY;
        }
        bool name_wrote = false;
        if (SUCCEEDED(hr) && name) {
            if (!wmi_poke_ptr(name, bn)) hr = WBEM_E_INVALID_PARAMETER;
            else name_wrote = true;
        }
        if (SUCCEEDED(hr) && val && !tt_poke_copy(val, &v, sizeof v)) hr = WBEM_E_INVALID_PARAMETER;
        if (FAILED(hr)) {
            if (name_wrote) (void)tt::com_clear(name);
            if (bn) tt_SysFreeString(bn);
            tt_VariantClear(&v);
            tt::SysvScopedLock lk3(lock_);
            if (iter_ == prev_iter + 1) iter_ = prev_iter;
            lk3.unlock();
        }
        return hr;
    }
    HRESULT WINAPI EndEnumeration() override
    {
        tt::ScopedLock lk2(lock_);
        iter_ = 0; enumerating_ = false;
        lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI SetValue(LPCWSTR name, LONG flags, VARIANT *val) override
    {
        if (!name || flags != 0 || !val || !tt_mem_readable(name, sizeof(WCHAR)) || !*name) return WBEM_E_INVALID_PARAMETER;
        tt::SelfPin<Context> self_pin(this);
        VARIANT copy; tt_VariantInit(&copy);
        HRESULT hr = variant_copy_ind(&copy, val);
        if (FAILED(hr)) return hr;
        auto box = VarBox::take(copy);
        if (!box) return WBEM_E_OUT_OF_MEMORY;
        std::u16string key;
        if (!tt_read_guest_wstr(name, key) || key.empty()) return WBEM_E_INVALID_PARAMETER;
        std::shared_ptr<const VarBox> old;
        tt::SysvScopedLock lk2(lock_);
        bool found = false;
        for (entry &e : entries_) {
            if (ieq_u16(e.name, key)) {
                old = std::move(e.val);
                e.val = std::move(box);
                found = true;
                break;
            }
        }
        if (!found) {
            if (!tt::try_vec_grow(entries_, entries_.size() + 1)) { lk2.unlock(); return WBEM_E_OUT_OF_MEMORY; }
            entries_.push_back({ std::move(key), std::move(box) });
        }
        lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI GetValue(LPCWSTR name, LONG flags, VARIANT *val) override
    {
        std::u16string key;
        if (flags != 0 || !val || !tt_mem_writable(val, sizeof(*val)) || !name || !tt_read_guest_wstr(name, key) || key.empty())
            return WBEM_E_INVALID_PARAMETER;
        entry snap;
        bool found = false;
        tt::SysvScopedLock lk2(lock_);
        for (const entry &e : entries_) {
            if (ieq_u16(e.name, key)) {
                snap = e;
                found = true;
                break;
            }
        }
        lk2.unlock();
        if (!found) return WBEM_E_NOT_FOUND;
        VARIANT out;
        tt_VariantInit(&out);
        HRESULT hr = snap.val ? tt_VariantCopy(&out, &snap.val->v) : S_OK;
        if (FAILED(hr)) return hr;
        if (!tt_poke_copy(val, &out, sizeof out)) { tt_VariantClear(&out); return WBEM_E_INVALID_PARAMETER; }
        return S_OK;
    }
    HRESULT WINAPI DeleteValue(LPCWSTR name, LONG flags) override
    {
        std::u16string key;
        if (flags != 0 || !name || !tt_read_guest_wstr(name, key) || key.empty()) return WBEM_E_INVALID_PARAMETER;
        entry doomed;
        bool found = false;
        tt::SysvScopedLock lk2(lock_);
        for (auto it = entries_.begin(); it != entries_.end(); ++it) {
            if (ieq_u16(it->name, key)) { doomed = std::move(*it); entries_.erase(it); found = true; break; }
        }
        lk2.unlock();
        return found ? S_OK : WBEM_S_FALSE;
    }
    HRESULT WINAPI DeleteAll() override
    {
        std::vector<entry> doomed;
        tt::SysvScopedLock lk2(lock_);
        doomed.swap(entries_);
        iter_ = 0;
        lk2.unlock();
        return S_OK;
    }
};

/* ------------------------------------------------------------------ IWbemClassObject + IWbemObjectAccess */

class ClassObject final : public tt::Com<ClassObject, IWbemObjectAccess> {
    friend class QualifierSet;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t user_cv_ = PTHREAD_COND_INITIALIZER;
    pthread_t user_owner_{};
    pid_t user_owner_tid_ = 0;
    int user_locks_ = 0;
    object o_;
    LONG next_handle_ = 1;
    size_t iter_ = 0;
    LONG iter_flags_ = 0;
    size_t method_iter_ = 0;
    LONG method_iter_flags_ = 0;
    bool method_enum_active_ = false;

    struct ObjLock {
        tt::SysvScopedLock lk;
        [[gnu::noinline, gnu::cold]] static void wait_user_lock(ClassObject *self)
        {
            pthread_t me = pthread_self();
            while (self->user_locks_ > 0 && !pthread_equal(self->user_owner_, me) &&
                   !tt_process_is_terminating() && !tt_process_only_exiter()) {
                if (self->user_owner_tid_ && tt_thread_tid_stopped(self->user_owner_tid_, false)) {
                    self->user_locks_ = 0;
                    self->user_owner_tid_ = 0;
                    pthread_cond_broadcast(&self->user_cv_);
                    break;
                }
                tt_cond_wait_look(&self->user_cv_, &self->lock_);
            }
        }
        __attribute__((always_inline)) explicit ObjLock(ClassObject *self) : lk(self->lock_)
        {
            if (__builtin_expect(self->user_locks_ > 0, 0)) wait_user_lock(self);
        }
        __attribute__((always_inline)) ~ObjLock() = default;
        __attribute__((always_inline)) void unlock() { lk.unlock(); }
    };
    static void destroy_safearray(SAFEARRAY *sa)
    {
        static void *d_slot = nullptr;
        auto destroy = (HRESULT (WINAPI *)(SAFEARRAY *))tt_cached_builtin(&d_slot, "oleaut32", "SafeArrayDestroy");
        if (destroy && sa) destroy(sa);
    }

    static bool is_system_prop(const std::string &n) { return n.size() >= 2 && n[0] == '_' && n[1] == '_'; }

    bool get_system_prop(const std::string &n, prop &tmp, bool &is_derivation) const
    {
        is_derivation = false;
        if (ieq(n, "__CLASS"))          { tmp = { "__CLASS", CIM_STRING, o_.cls, 0, o_.cls.empty(), 0.0, {} }; return true; }
        if (ieq(n, "__NAMESPACE"))      { tmp = { "__NAMESPACE", CIM_STRING, o_.ns, 0, o_.ns.empty(), 0.0, {} }; return true; }
        if (ieq(n, "__SERVER"))         { tmp = { "__SERVER", CIM_STRING, o_.null_server ? "" : hostname_upper(), 0, o_.null_server, 0.0, {} }; return true; }
        if (ieq(n, "__GENUS"))          { tmp = { "__GENUS", CIM_SINT32, "", o_.genus, false, 0.0, {} }; return true; }
        if (ieq(n, "__PROPERTY_COUNT")) { tmp = { "__PROPERTY_COUNT", CIM_SINT32, "", (long long)o_.props.size(), false, 0.0, {} }; return true; }
        if (ieq(n, "__SUPERCLASS"))     { auto d = class_derivation(o_); tmp = { "__SUPERCLASS", CIM_STRING, d.empty() ? "" : d[0], 0, d.empty(), 0.0, {} }; return true; }
        if (ieq(n, "__DYNASTY"))        { auto d = class_derivation(o_); tmp = { "__DYNASTY", CIM_STRING, d.empty() ? o_.cls : d.back(), 0, o_.cls.empty(), 0.0, {} }; return true; }
        if (ieq(n, "__RELPATH"))        { std::string rp = make_relpath(o_); tmp = { "__RELPATH", CIM_STRING, rp, 0, rp.empty(), 0.0, {} }; return true; }
        if (ieq(n, "__PATH"))           { std::string rp = make_relpath(o_); std::string full = (rp.empty() || o_.ns.empty() || o_.null_server) ? "" : "\\\\" + hostname_upper() + "\\" + o_.ns + ":" + rp; tmp = { "__PATH", CIM_STRING, full, 0, full.empty(), 0.0, {} }; return true; }
        if (ieq(n, "__DERIVATION"))     { is_derivation = true; return true; }
        return false;
    }

    static prop copy_prop_value(const prop &p)
    {
        prop snap;
        snap.name = p.name; snap.cim = p.cim; snap.s = p.s; snap.n = p.n;
        snap.null = p.null; snap.d = p.d; snap.handle = p.handle;
        snap.bytes = p.bytes; snap.i32s = p.i32s; snap.strs = p.strs;
        return snap;
    }

    static HRESULT emit_system_prop(const prop &tmp, bool is_deriv, const std::vector<std::string> &deriv,
                                    VARIANT *val, LONG *type, LONG *flavor)
    {
        VARIANT v;
        tt_VariantInit(&v);
        if (is_deriv) {
            if (val) {
                std::vector<std::u16string> d;
                for (const std::string &c : deriv) d.push_back(u16(c));
                SAFEARRAY *sa = nullptr;
                HRESULT hr = make_bstr_safearray(d, &sa);
                if (hr < 0) return hr;
                v.vt = VT_ARRAY | VT_BSTR;
                v.parray = sa;
            }
            if (type && !wmi_poke_u32(type, (uint32_t)(CIM_STRING | CIM_FLAG_ARRAY))) { tt_VariantClear(&v); return WBEM_E_INVALID_PARAMETER; }
            if (flavor && !wmi_poke_u32(flavor, (uint32_t)WBEM_FLAVOR_ORIGIN_SYSTEM)) { tt_VariantClear(&v); return WBEM_E_INVALID_PARAMETER; }
            if (val && !tt_poke_copy(val, &v, sizeof v)) { tt_VariantClear(&v); return WBEM_E_INVALID_PARAMETER; }
            return S_OK;
        }
        if (val) fill_variant(tmp, &v);
        if (type && !wmi_poke_u32(type, (uint32_t)tmp.cim)) { tt_VariantClear(&v); return WBEM_E_INVALID_PARAMETER; }
        if (flavor && !wmi_poke_u32(flavor, (uint32_t)WBEM_FLAVOR_ORIGIN_SYSTEM)) { tt_VariantClear(&v); return WBEM_E_INVALID_PARAMETER; }
        if (val && !tt_poke_copy(val, &v, sizeof v)) { tt_VariantClear(&v); return WBEM_E_INVALID_PARAMETER; }
        return S_OK;
    }

    const prop *find_by_handle_locked(LONG handle) const
    {
        if (handle < 1) return nullptr;
        for (const prop &p : o_.props) if (p.handle == handle) return &p;
        return nullptr;
    }
    prop *find_by_handle_mut_locked(LONG handle)
    {
        if (handle < 1) return nullptr;
        for (prop &p : o_.props) if (p.handle == handle) return &p;
        return nullptr;
    }

    static bool is_dword_cim(int cim)
    {
        return cim == CIM_UINT32 || cim == CIM_SINT32 || cim == CIM_UINT16 || cim == CIM_SINT16 ||
               cim == CIM_UINT8 || cim == CIM_SINT8 || cim == CIM_BOOLEAN || cim == CIM_REAL32;
    }
    static bool is_qword_cim(int cim)
    {
        return cim == CIM_UINT64 || cim == CIM_SINT64 || cim == CIM_REAL64;
    }
    static LONG fixed_cim_size(int cim)
    {
        switch (cim) {
        case CIM_UINT8: case CIM_SINT8: return 1;
        case CIM_UINT16: case CIM_SINT16: case CIM_CHAR16: case CIM_BOOLEAN: return 2;
        case CIM_UINT32: case CIM_SINT32: case CIM_REAL32: return 4;
        case CIM_UINT64: case CIM_SINT64: case CIM_REAL64: return 8;
        default: return -1;
        }
    }

public:
    static bool probe_wstr(LPCWSTR s, std::string &out, bool allow_empty = true)
    {
        std::u16string tmp;
        if (!s || !tt_read_guest_wstr(s, tmp)) return false;
        if (!allow_empty && tmp.empty()) return false;
        out = u8((const WCHAR *)tmp.c_str());
        return true;
    }
    explicit ClassObject(object o) : o_(std::move(o))
    {
        LONG max_h = 0;
        for (const prop &p : o_.props) if (p.handle > max_h) max_h = p.handle;
        next_handle_ = max_h + 1;
        for (prop &p : o_.props) if (p.handle <= 0) p.handle = next_handle_++;
    }
    ~ClassObject() { pthread_cond_destroy(&user_cv_); pthread_mutex_destroy(&lock_); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = qi(iid, out, { &IID_IWbemClassObject, &IID_IWbemObjectAccess });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI GetQualifierSet(IWbemQualifierSet **q) override
    {
        if (!q || !tt_mem_writable(q, sizeof(*q))) return WBEM_E_INVALID_PARAMETER;
        {
            ObjLock ol(this);
            if (!o_.quals_init) {
                auto has = [&](const char *n) { for (const auto &i : o_.quals) if (ieq(i.name, n)) return true; return false; };
                if (!tt::try_vec_grow(o_.quals, o_.quals.size() + 2)) return WBEM_E_OUT_OF_MEMORY;
                if (!has("dynamic")) {
                    VARIANT v; tt_VariantInit(&v); v.vt = VT_BOOL; v.boolVal = VARIANT_TRUE;
                    o_.quals.emplace_back("dynamic", v, WBEM_FLAVOR_ORIGIN_PROPAGATED);
                }
                if (!has("provider")) {
                    VARIANT v; tt_VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = bstr_u8("CIMWin32");
                    if (!v.bstrVal) return WBEM_E_OUT_OF_MEMORY;
                    o_.quals.emplace_back("provider", v, WBEM_FLAVOR_ORIGIN_PROPAGATED);
                    tt_VariantClear(&v);
                }
                o_.quals_init = true;
            }
        }
        IWbemQualifierSet *qs = new (std::nothrow) QualifierSet(this, "");
        if (!qs) return WBEM_E_OUT_OF_MEMORY;
        if (!wmi_poke_ptr(q, qs)) { qs->Release(); return WBEM_E_INVALID_PARAMETER; }
        return S_OK;
    }
    HRESULT WINAPI Get(LPCWSTR name, LONG flags, VARIANT *val, LONG *type, LONG *flavor) override
    {
        std::string n;
        if (flags != 0 || !probe_wstr(name, n)) return WBEM_E_INVALID_PARAMETER;
        if (val && !tt_mem_writable(val, sizeof(*val))) return WBEM_E_INVALID_PARAMETER;
        if (type && !tt_mem_writable(type, sizeof(*type))) return WBEM_E_INVALID_PARAMETER;
        if (flavor && !tt_mem_writable(flavor, sizeof(*flavor))) return WBEM_E_INVALID_PARAMETER;
        prop snap;
        bool found_prop = false, found_sys = false, is_deriv = false;
        std::string cls;
        std::vector<std::string> deriv;
        LONG fl = WBEM_FLAVOR_ORIGIN_PROPAGATED;
        {
            ObjLock ol(this);
            const prop *p = find_prop(o_, n);
            if (p) {
                snap = copy_prop_value(*p);
                found_prop = true;
                if (flavor) fl = class_prop_flavor(o_, n);
            } else {
                found_sys = get_system_prop(n, snap, is_deriv);
                if (is_deriv) deriv = class_derivation(o_);
                else if (!found_sys) cls = o_.cls;
            }
        }
        if (found_prop) {
            VARIANT v;
            tt_VariantInit(&v);
            if (val) fill_variant(snap, &v);
            if (type && !wmi_poke_u32(type, (uint32_t)snap.cim)) { tt_VariantClear(&v); return WBEM_E_INVALID_PARAMETER; }
            if (flavor && !wmi_poke_u32(flavor, (uint32_t)fl)) { tt_VariantClear(&v); return WBEM_E_INVALID_PARAMETER; }
            if (val && !tt_poke_copy(val, &v, sizeof v)) { tt_VariantClear(&v); return WBEM_E_INVALID_PARAMETER; }
            tt_set_last_error(0);
            return S_OK;
        }
        if (found_sys) {
            HRESULT hr = emit_system_prop(snap, is_deriv, deriv, val, type, flavor);
            if (hr == S_OK) tt_set_last_error(0);
            return hr;
        }
        TT_TRACE("wmi: %s.%s not available\n", cls.c_str(), n.c_str());
        return WBEM_E_NOT_FOUND;
    }
    HRESULT WINAPI Put(LPCWSTR name, LONG flags, VARIANT *val, LONG type) override
    {
        if (flags != 0) return WBEM_E_INVALID_PARAMETER;
        tt::SelfPin<ClassObject> self_pin(this);
        struct PutState {
            std::string n;
            prop np;
            VARIANT deref;
            PutState() { tt_VariantInit(&deref); }
            void drain()
            {
                if (deref.vt != VT_EMPTY) {
                    VARIANT d = deref;
                    tt_VariantInit(&deref);
                    tt_VariantClear(&d);
                }
            }
            static void cleanup(void *x)
            {
                auto *s = static_cast<PutState *>(x);
                if (!s) return;
                if (!tt_unwind_ending) {
                    tt::UnwindUndo rearm(s, cleanup);
                    s->drain();
                    rearm.end();
                }
                delete s;
            }
        };
        struct PutGuard {
            PutState *s;
            tt::UnwindUndo undo;
            __attribute__((always_inline)) explicit PutGuard(PutState *x) : s(x), undo(x, PutState::cleanup) {}
            __attribute__((always_inline)) ~PutGuard()
            {
                undo.back();
                if (s && !tt_unwind_ending) s->drain();
                undo.end();
                delete s;
            }
            PutGuard(const PutGuard &) = delete;
            PutGuard &operator=(const PutGuard &) = delete;
        };
        auto *st = new (std::nothrow) PutState();
        if (!st) return WBEM_E_OUT_OF_MEMORY;
        PutGuard guard(st);
        if (!probe_wstr(name, st->n, false)) return WBEM_E_INVALID_PARAMETER;
        if (is_system_prop(st->n)) {
            if (ieq(st->n, "__CLASS") && val) {
                if (FAILED(variant_copy_ind(&st->deref, val))) return WBEM_E_TYPE_MISMATCH;   /* probed snapshot */
                if (st->deref.vt == VT_BSTR) {
                    std::string new_cls = u8(st->deref.bstrVal);
                    VARIANT d = st->deref; tt_VariantInit(&st->deref);
                    tt_VariantClear(&d);
                    ObjLock ol(this);
                    o_.cls = std::move(new_cls);
                    return S_OK;
                }
                VARIANT d = st->deref; tt_VariantInit(&st->deref);
                tt_VariantClear(&d);
            }
            return WBEM_E_SYSTEM_PROPERTY;
        }
        LONG target_cim = type;
        if (!target_cim) {
            ObjLock ol(this);
            if (const prop *existing = find_prop(o_, st->n)) target_cim = existing->cim;
        }
        for (int attempt = 0; attempt < 2; attempt++) {
            st->np = prop{};
            st->np.name = st->n;
            st->np.cim = target_cim ? (int)target_cim : CIM_STRING;
            if (!prop_from_variant(st->np, val, target_cim)) return WBEM_E_TYPE_MISMATCH;
            ObjLock ol(this);
            prop *existing = find_prop_mut(o_, st->n);
            if (existing) {
                if (!type && existing->cim != target_cim && attempt == 0) {
                    target_cim = existing->cim;
                    continue;
                }
                st->np.quals = std::move(existing->quals);
                st->np.handle = existing->handle;
                st->np.quals_init = existing->quals_init;
                *existing = std::move(st->np);
            } else {
                if (!tt::try_vec_grow(o_.props, o_.props.size() + 1)) return WBEM_E_OUT_OF_MEMORY;
                st->np.handle = next_handle_++;
                o_.props.push_back(std::move(st->np));
            }
            return S_OK;
        }
        return WBEM_E_TYPE_MISMATCH;
    }
    HRESULT WINAPI Delete(LPCWSTR name) override
    {
        std::string n;
        if (!probe_wstr(name, n, false)) return WBEM_E_INVALID_PARAMETER;
        if (is_system_prop(n)) return WBEM_E_SYSTEM_PROPERTY;
        prop doomed;
        bool found = false;
        {
            ObjLock ol(this);
            for (auto it = o_.props.begin(); it != o_.props.end(); ++it) {
                if (ieq(it->name, n)) { doomed = std::move(*it); o_.props.erase(it); found = true; break; }
            }
        }
        return found ? S_OK : WBEM_E_NOT_FOUND;
    }
    HRESULT WINAPI GetNames(LPCWSTR qual, LONG flags, VARIANT *qv, SAFEARRAY **names) override
    {
        (void)qv;
        if (!names || !tt_mem_writable(names, sizeof(*names))) return WBEM_E_INVALID_PARAMETER;
        std::string qname;
        if (qual && !probe_wstr(qual, qname)) return WBEM_E_INVALID_PARAMETER;
        bool keys_only = (flags & WBEM_FLAG_KEYS_ONLY) != 0;
        LONG origin = flags & WBEM_MASK_CONDITION_ORIGIN;
        std::vector<std::u16string> out;
        {
            ObjLock ol(this);
            if (origin != WBEM_FLAG_SYSTEM_ONLY) {
                for (const prop &p : o_.props) {
                    bool is_k = is_key_prop(o_.cls, p.name);
                    if (keys_only && !is_k) continue;
                    if (!qname.empty()) {
                        bool match = ieq(qname, "CIMTYPE") || (ieq(qname, "key") && is_k);
                        for (const auto &qi : p.quals) if (ieq(qi.name, qname)) match = true;
                        if (!match) continue;
                    }
                    size_t need_bytes = 0;
                    if (!tt::checked_mul(p.name.size() + 1u, sizeof(char16_t), &need_bytes) ||
                        !tt::try_vec_grow(out, out.size() + 1u) ||
                        !tt::try_alloc_probe(need_bytes))
                        return WBEM_E_OUT_OF_MEMORY;
                    out.push_back(u16(p.name));
                }
            }
            if (origin == WBEM_FLAG_SYSTEM_ONLY && qname.empty() && !keys_only) {
                static const char *const sys[] = { "__GENUS", "__CLASS", "__SUPERCLASS", "__DYNASTY", "__RELPATH", "__PROPERTY_COUNT", "__DERIVATION", "__SERVER", "__NAMESPACE", "__PATH" };
                if (!tt::try_vec_grow(out, out.size() + (sizeof sys / sizeof sys[0]))) return WBEM_E_OUT_OF_MEMORY;
                for (const char *s : sys) {
                    if (!tt::try_alloc_probe(64u)) return WBEM_E_OUT_OF_MEMORY;
                    out.push_back(u16(s));
                }
            }
        }
        SAFEARRAY *sa = nullptr;
        HRESULT hr = make_bstr_safearray(out, &sa);
        if (FAILED(hr)) return hr;
        if (!wmi_poke_ptr(names, sa)) {
            destroy_safearray(sa);
            return WBEM_E_INVALID_PARAMETER;
        }
        return S_OK;
    }
    HRESULT WINAPI BeginEnumeration(LONG flags) override
    {
        ObjLock ol(this);
        iter_ = 0; iter_flags_ = flags;
        return S_OK;
    }
    HRESULT WINAPI Next(LONG flags, BSTR *name, VARIANT *val, LONG *type, LONG *flavor) override
    {
        if (flags != 0) return WBEM_E_INVALID_PARAMETER;
        if (name && !tt_mem_writable(name, sizeof(*name))) return WBEM_E_INVALID_PARAMETER;
        if (val && !tt_mem_writable(val, sizeof(*val))) return WBEM_E_INVALID_PARAMETER;
        if (type && !tt_mem_writable(type, sizeof(*type))) return WBEM_E_INVALID_PARAMETER;
        if (flavor && !tt_mem_writable(flavor, sizeof(*flavor))) return WBEM_E_INVALID_PARAMETER;
        prop snap;
        bool is_sys = false, is_deriv = false, found = false;
        const char *sn = nullptr;
        std::vector<std::string> deriv;
        LONG fl = WBEM_FLAVOR_ORIGIN_PROPAGATED;
        {
            ObjLock ol(this);
            LONG origin = iter_flags_ & WBEM_MASK_CONDITION_ORIGIN;
            bool keys_only = (iter_flags_ & WBEM_FLAG_KEYS_ONLY) != 0;
            static const char *const sys[] = { "__GENUS", "__CLASS", "__SUPERCLASS", "__DYNASTY", "__RELPATH", "__PROPERTY_COUNT", "__DERIVATION", "__SERVER", "__NAMESPACE", "__PATH" };
            if (origin == WBEM_FLAG_SYSTEM_ONLY) {
                if (!keys_only && iter_ < 10) {
                    sn = sys[iter_++];
                    is_sys = true;
                    found = get_system_prop(sn, snap, is_deriv);
                    if (is_deriv) deriv = class_derivation(o_);
                }
            } else if (origin == 0 && !keys_only && iter_ < 10) {
                sn = sys[iter_++];
                is_sys = true;
                found = get_system_prop(sn, snap, is_deriv);
                if (is_deriv) deriv = class_derivation(o_);
            } else {
                size_t base = (origin == 0 && !keys_only) ? 10 : 0;
                while (iter_ >= base && iter_ - base < o_.props.size()) {
                    const prop &p = o_.props[(iter_++) - base];
                    if (keys_only && !is_key_prop(o_.cls, p.name)) continue;
                    snap = copy_prop_value(p);
                    if (flavor) fl = class_prop_flavor(o_, p.name);
                    found = true;
                    break;
                }
            }
        }
        if (is_sys) {
            if (!found) return WBEM_E_NOT_FOUND;
            BSTR bn = nullptr;
            bool name_wrote = false;
            if (name) {
                bn = bstr_u8(sn);
                if (!bn) return WBEM_E_OUT_OF_MEMORY;
                if (!wmi_poke_ptr(name, bn)) { tt_SysFreeString(bn); return WBEM_E_INVALID_PARAMETER; }
                name_wrote = true;
            }
            HRESULT hr = emit_system_prop(snap, is_deriv, deriv, val, type, flavor);
            if (FAILED(hr) && bn) {
                if (name_wrote) (void)tt::com_clear(name);
                tt_SysFreeString(bn);
            }
            return hr;
        }
        if (!found) return WBEM_S_NO_MORE_DATA;
        BSTR bn = nullptr;
        if (name) {
            bn = bstr_u8(snap.name);
            if (!bn) return WBEM_E_OUT_OF_MEMORY;
        }
        VARIANT v;
        tt_VariantInit(&v);
        if (val) fill_variant(snap, &v);
        bool ok = true;
        if (type && !wmi_poke_u32(type, (uint32_t)snap.cim)) ok = false;
        if (ok && flavor && !wmi_poke_u32(flavor, (uint32_t)fl)) ok = false;
        bool name_wrote = false;
        if (ok && name) {
            if (!wmi_poke_ptr(name, bn)) ok = false;
            else name_wrote = true;
        }
        if (ok && val && !tt_poke_copy(val, &v, sizeof v)) ok = false;
        if (!ok) {
            if (name_wrote) (void)tt::com_clear(name);
            if (bn) tt_SysFreeString(bn);
            tt_VariantClear(&v);
            return WBEM_E_INVALID_PARAMETER;
        }
        return S_OK;
    }
    HRESULT WINAPI EndEnumeration() override
    {
        ObjLock ol(this);
        iter_ = 0; iter_flags_ = 0;
        return S_OK;
    }
    HRESULT WINAPI GetPropertyQualifierSet(LPCWSTR prop_name, IWbemQualifierSet **q) override
    {
        std::string n;
        if (!q || !tt_mem_writable(q, sizeof(*q)) || !probe_wstr(prop_name, n, false)) return WBEM_E_INVALID_PARAMETER;
        if (!tt::com_clear(q)) return WBEM_E_INVALID_PARAMETER;
        if (is_system_prop(n)) return WBEM_E_SYSTEM_PROPERTY;
        std::string canonical;
        {
            ObjLock ol(this);
            prop *p = find_prop_mut(o_, n);
            if (!p) return WBEM_E_NOT_FOUND;
            if (!p->quals_init) {
                auto has = [&](const char *qn) { for (const auto &i : p->quals) if (ieq(i.name, qn)) return true; return false; };
                if (!tt::try_vec_grow(p->quals, p->quals.size() + 2)) return WBEM_E_OUT_OF_MEMORY;
                if (!has("CIMTYPE")) {
                    VARIANT v; tt_VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = bstr_u8(cim_type_name(p->cim));
                    if (!v.bstrVal) return WBEM_E_OUT_OF_MEMORY;
                    p->quals.emplace_back("CIMTYPE", v, WBEM_FLAVOR_ORIGIN_PROPAGATED);
                    tt_VariantClear(&v);
                }
                if (is_key_prop(o_.cls, p->name) && !has("key")) {
                    VARIANT v; tt_VariantInit(&v); v.vt = VT_BOOL; v.boolVal = VARIANT_TRUE;
                    p->quals.emplace_back("key", v, WBEM_FLAVOR_ORIGIN_PROPAGATED);
                }
                p->quals_init = true;
            }
            canonical = p->name;
        }
        IWbemQualifierSet *qs = new (std::nothrow) QualifierSet(this, std::move(canonical));
        if (!qs) return WBEM_E_OUT_OF_MEMORY;
        if (!wmi_poke_ptr(q, qs)) { qs->Release(); return WBEM_E_INVALID_PARAMETER; }
        return S_OK;
    }
    HRESULT WINAPI Clone(IWbemClassObject **copy) override
    {
        if (!copy || !tt_mem_writable(copy, sizeof(*copy))) return WBEM_E_INVALID_PARAMETER;
        object c;
        {
            ObjLock ol(this);
            c = o_;
        }
        IWbemClassObject *co = new (std::nothrow) ClassObject(std::move(c));
        if (!co) return WBEM_E_OUT_OF_MEMORY;
        if (!wmi_poke_ptr(copy, co)) { co->Release(); return WBEM_E_INVALID_PARAMETER; }
        return S_OK;
    }
    HRESULT WINAPI GetObjectText(LONG flags, BSTR *text) override
    {
        (void)flags;
        if (!text || !tt_mem_writable(text, sizeof(*text))) return WBEM_E_INVALID_PARAMETER;
        tt::TryBuf sb;
        auto put = [&](const char *p, size_t n) noexcept -> bool { return sb.append(p, n); };
        auto put_lit = [&](const char *p) noexcept -> bool { return sb.append(p, strlen(p)); };
        auto put_str = [&](const std::string &v) noexcept -> bool { return sb.append(v.data(), v.size()); };
        auto put_esc = [&](const std::string &v) noexcept -> bool {
            if (!put_lit("\"")) return false;
            for (char c : v) {
                if ((c == '\\' || c == '"') && !put("\\", 1)) return false;
                if (!put(&c, 1)) return false;
            }
            return put_lit("\"");
        };
        auto put_num = [&](auto v) noexcept -> bool {
            char b[32];
            int n = std::is_signed_v<decltype(v)>
                ? snprintf(b, sizeof b, "%lld", (long long)v)
                : snprintf(b, sizeof b, "%llu", (unsigned long long)v);
            return n > 0 && put(b, (size_t)n);
        };
        {
            ObjLock ol(this);
            bool ok = put_lit(o_.genus == WBEM_GENUS_CLASS ? "\nclass " : "\ninstance of ") &&
                      put_str(o_.cls) && put_lit("\n{\n");
            for (size_t pi = 0; ok && pi < o_.props.size(); pi++) {
                const auto &p = o_.props[pi];
                if (p.null) continue;
                ok = put_lit("\t") && put_str(p.name) && put_lit(" = ");
                if (!ok) break;
                if (p.cim == (CIM_UINT8 | CIM_FLAG_ARRAY)) {
                    ok = put_lit("{");
                    for (size_t i = 0; ok && i < p.bytes.size(); i++)
                        ok = (!i || put_lit(", ")) && put_num((unsigned)p.bytes[i]);
                    ok = ok && put_lit("}");
                } else if (p.cim == (CIM_UINT16 | CIM_FLAG_ARRAY) || p.cim == (CIM_UINT32 | CIM_FLAG_ARRAY) || p.cim == (CIM_SINT32 | CIM_FLAG_ARRAY)) {
                    ok = put_lit("{");
                    for (size_t i = 0; ok && i < p.i32s.size(); i++)
                        ok = (!i || put_lit(", ")) && put_num(p.i32s[i]);
                    ok = ok && put_lit("}");
                } else if (p.cim == (CIM_STRING | CIM_FLAG_ARRAY)) {
                    ok = put_lit("{");
                    for (size_t i = 0; ok && i < p.strs.size(); i++)
                        ok = (!i || put_lit(", ")) && put_esc(p.strs[i]);
                    ok = ok && put_lit("}");
                } else if (p.cim == CIM_STRING || p.cim == CIM_DATETIME || p.cim == CIM_REFERENCE || p.cim == CIM_UINT64 || p.cim == CIM_SINT64) {
                    ok = put_esc(p.s);
                } else if (p.cim == CIM_BOOLEAN) {
                    ok = put_lit(p.n ? "TRUE" : "FALSE");
                } else if (p.cim == CIM_REAL32 || p.cim == CIM_REAL64) {
                    char buf[64];
                    wmi_c_snprintf(buf, sizeof buf, "%.15g", p.cim == CIM_REAL32 ? (double)(float)p.d : p.d);
                    ok = put_lit(buf);
                } else {
                    ok = put_num(p.n);
                }
                ok = ok && put_lit(";\n");
            }
            ok = ok && put_lit("};\n");
            if (!ok) return WBEM_E_OUT_OF_MEMORY;
        }
        std::string s;
        if (!tt::try_str_reserve(s, sb.size())) return WBEM_E_OUT_OF_MEMORY;
        s.assign(sb.data(), sb.size());
        BSTR b = bstr_u8(s);
        if (!b) return WBEM_E_OUT_OF_MEMORY;
        if (!wmi_poke_ptr(text, b)) { tt_SysFreeString(b); return WBEM_E_INVALID_PARAMETER; }
        return S_OK;
    }
    HRESULT WINAPI SpawnDerivedClass(LONG flags, IWbemClassObject **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(*o)) || flags != 0) return WBEM_E_INVALID_PARAMETER;
        object d;
        {
            ObjLock ol(this);
            ensure_methods_locked();
            d = o_;
            d.superclass = o_.cls;
            d.genus = WBEM_GENUS_CLASS;
        }
        IWbemClassObject *co = new (std::nothrow) ClassObject(std::move(d));
        if (!co) return WBEM_E_OUT_OF_MEMORY;
        if (!wmi_poke_ptr(o, co)) { co->Release(); return WBEM_E_INVALID_PARAMETER; }
        return S_OK;
    }
    HRESULT WINAPI SpawnInstance(LONG flags, IWbemClassObject **o) override
    {
        if (!o || !tt_mem_writable(o, sizeof(*o)) || flags != 0) return WBEM_E_INVALID_PARAMETER;
        object inst;
        {
            ObjLock ol(this);
            inst = o_;
            inst.genus = WBEM_GENUS_INSTANCE;
        }
        IWbemClassObject *co = new (std::nothrow) ClassObject(std::move(inst));
        if (!co) return WBEM_E_OUT_OF_MEMORY;
        if (!wmi_poke_ptr(o, co)) { co->Release(); return WBEM_E_INVALID_PARAMETER; }
        return S_OK;
    }
    HRESULT WINAPI CompareTo(LONG flags, IWbemClassObject *other) override
    {
        if (!other || !tt_probe_com_iface(other, 5, true)) return WBEM_E_INVALID_PARAMETER;
        if (other == static_cast<IWbemClassObject *>(this)) return WBEM_S_SAME;
        struct prop_snap {
            std::string name; int cim; std::string s; long long n; bool null; double d;
            std::vector<uint8_t> bytes;
            std::vector<int32_t> i32s;
            std::vector<std::string> strs;
        };
        struct CmpSnap {
            std::string cls;
            LONG genus = 0;
            std::vector<prop_snap> props;
            VARIANT ov, mv;
            CmpSnap() { tt_VariantInit(&ov); tt_VariantInit(&mv); }
            static void clear_var(VARIANT &v)
            {
                VARIANT tmp = v;
                tt_VariantInit(&v);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_VariantClear(&tmp);
            }
            void drain()
            {
                if (mv.vt != VT_EMPTY) clear_var(mv);
                if (ov.vt != VT_EMPTY) clear_var(ov);
            }
            static void cleanup(void *x)
            {
                auto *s = static_cast<CmpSnap *>(x);
                if (!s) return;
                if (!tt_unwind_ending) {
                    tt::UnwindUndo rearm(s, cleanup);
                    s->drain();
                    rearm.end();
                }
                delete s;
            }
        };
        struct CmpSnapGuard {
            CmpSnap *p;
            tt::UnwindUndo undo;
            __attribute__((always_inline)) explicit CmpSnapGuard(CmpSnap *x) : p(x), undo(x, CmpSnap::cleanup) {}
            __attribute__((always_inline)) ~CmpSnapGuard()
            {
                undo.back();
                if (p && !tt_unwind_ending) p->drain();
                undo.end();
                delete p;
            }
            CmpSnapGuard(const CmpSnapGuard &) = delete;
            CmpSnapGuard &operator=(const CmpSnapGuard &) = delete;
        };
        auto *snap = new (std::nothrow) CmpSnap();
        if (!snap) return WBEM_E_OUT_OF_MEMORY;
        CmpSnapGuard snap_g(snap);
        {
            ObjLock ol(this);
            if (!tt::try_str_reserve(snap->cls, o_.cls.size()) || !tt::try_vec_grow(snap->props, o_.props.size()))
                return WBEM_E_OUT_OF_MEMORY;
            snap->cls = o_.cls;
            snap->genus = o_.genus;
            for (const prop &p : o_.props) {
                prop_snap ps{};
                ps.cim = p.cim; ps.n = p.n; ps.null = p.null; ps.d = p.d;
                if (!tt::try_str_reserve(ps.name, p.name.size()) ||
                    !tt::try_str_reserve(ps.s, p.s.size()) ||
                    !tt::try_vec_grow(ps.bytes, p.bytes.size()) ||
                    !tt::try_vec_grow(ps.i32s, p.i32s.size()) ||
                    !tt::try_vec_grow(ps.strs, p.strs.size()))
                    return WBEM_E_OUT_OF_MEMORY;
                ps.name.assign(p.name);
                ps.s.assign(p.s);
                ps.bytes.assign(p.bytes.begin(), p.bytes.end());
                ps.i32s.assign(p.i32s.begin(), p.i32s.end());
                for (const std::string &el : p.strs) {
                    std::string ec;
                    if (!tt::try_str_reserve(ec, el.size())) return WBEM_E_OUT_OF_MEMORY;
                    ec.assign(el);
                    ps.strs.push_back(std::move(ec));
                }
                snap->props.push_back(std::move(ps));
            }
        }

        HRESULT ghr = wmi_guest_get(other, u"__CLASS", &snap->ov);
        if (FAILED(ghr)) return WBEM_S_DIFFERENT;
        bool cls_ok = false;
        if (snap->ov.vt == VT_BSTR) {
            if (!snap->ov.bstrVal) {
                cls_ok = snap->cls.empty();
            } else {
                std::u16string tmp;
                if (tt_peek_guest_wstr((const WCHAR *)snap->ov.bstrVal, tmp))
                    cls_ok = ieq(snap->cls, u8((const WCHAR *)tmp.c_str()));
            }
        } else {
            cls_ok = snap->cls.empty();
        }
        CmpSnap::clear_var(snap->ov);
        if (!cls_ok) return WBEM_S_DIFFERENT;

        ghr = wmi_guest_get(other, u"__GENUS", &snap->ov);
        if (SUCCEEDED(ghr)) {
            bool match_g = (snap->ov.vt != VT_I4) || (snap->ov.lVal == snap->genus);
            CmpSnap::clear_var(snap->ov);
            if (!match_g) return WBEM_S_DIFFERENT;
        } else {
            CmpSnap::clear_var(snap->ov);
        }
        ghr = wmi_guest_get(other, u"__PROPERTY_COUNT", &snap->ov);
        if (SUCCEEDED(ghr)) {
            bool match_c = (snap->ov.vt != VT_I4) || ((size_t)snap->ov.lVal == snap->props.size());
            CmpSnap::clear_var(snap->ov);
            if (!match_c) return WBEM_S_DIFFERENT;
        } else {
            CmpSnap::clear_var(snap->ov);
        }

        auto probe_bstr_len = [](BSTR s, UINT *len_out) -> bool {
            if (!s) { *len_out = 0; return true; }
            if ((uintptr_t)s < 4) return false;
            DWORD blen = 0;
            if (!tt_probe_peek_copy(&blen, (const uint8_t *)s - 4, sizeof(blen))) return false;
            *len_out = blen / 2;
            return true;
        };
        auto bstr_eq = [&](BSTR a, BSTR b) -> bool {
            UINT la = 0, lb = 0;
            if (!probe_bstr_len(a, &la) || !probe_bstr_len(b, &lb)) return false;
            if (la != lb) return false;
            if (la == 0) return true;
            WCHAR ba[256], bb[256];
            size_t off = 0;
            while (off < (size_t)la) {
                size_t chunk = (size_t)la - off;
                if (chunk > 256) chunk = 256;
                size_t nbytes = chunk * sizeof(WCHAR);
                if (!tt_probe_peek_copy(ba, a + off, nbytes) ||
                    !tt_probe_peek_copy(bb, b + off, nbytes))
                    return false;
                if (memcmp(ba, bb, nbytes) != 0) return false;
                off += chunk;
            }
            return true;
        };
        auto sa_eq = [&](VARTYPE vt, SAFEARRAY *a, SAFEARRAY *b) -> bool {
            if (a == b) return true;
            if (!a || !b) return false;
            typedef UINT (WINAPI *sadim_t)(SAFEARRAY *);
            typedef HRESULT (WINAPI *sabnd_t)(SAFEARRAY *, UINT, LONG *);
            typedef HRESULT (WINAPI *saget_t)(SAFEARRAY *, LONG *, void *);
            static void *d_slot = nullptr, *lb_slot = nullptr, *ub_slot = nullptr, *g_slot = nullptr;
            auto get_dim = (sadim_t)tt_cached_builtin(&d_slot, "oleaut32", "SafeArrayGetDim");
            auto get_lb = (sabnd_t)tt_cached_builtin(&lb_slot, "oleaut32", "SafeArrayGetLBound");
            auto get_ub = (sabnd_t)tt_cached_builtin(&ub_slot, "oleaut32", "SafeArrayGetUBound");
            auto get_el = (saget_t)tt_cached_builtin(&g_slot, "oleaut32", "SafeArrayGetElement");
            if (!get_dim || !get_lb || !get_ub || !get_el) return false;
            if (get_dim(a) != 1 || get_dim(b) != 1) return false;
            LONG la = 0, ua = -1, lb = 0, ub = -1;
            if (FAILED(get_lb(a, 1, &la)) || FAILED(get_ub(a, 1, &ua)) ||
                FAILED(get_lb(b, 1, &lb)) || FAILED(get_ub(b, 1, &ub))) return false;
            if (la != lb || ua != ub) return false;
            VARTYPE elem = vt & ~VT_ARRAY;
            for (LONG idx = la; idx <= ua; idx++) {
                LONG i = idx;
                switch (elem) {
                case VT_UI1: { BYTE ea = 0, eb = 0; if (FAILED(get_el(a, &i, &ea)) || FAILED(get_el(b, &i, &eb)) || ea != eb) return false; break; }
                case VT_I2:  { SHORT ea = 0, eb = 0; if (FAILED(get_el(a, &i, &ea)) || FAILED(get_el(b, &i, &eb)) || ea != eb) return false; break; }
                case VT_I4:  { LONG ea = 0, eb = 0; if (FAILED(get_el(a, &i, &ea)) || FAILED(get_el(b, &i, &eb)) || ea != eb) return false; break; }
                case VT_BOOL:{ VARIANT_BOOL ea = 0, eb = 0; if (FAILED(get_el(a, &i, &ea)) || FAILED(get_el(b, &i, &eb)) || (ea != 0) != (eb != 0)) return false; break; }
                case VT_R4:  { float ea = 0, eb = 0; if (FAILED(get_el(a, &i, &ea)) || FAILED(get_el(b, &i, &eb)) || ea != eb) return false; break; }
                case VT_R8:  { double ea = 0, eb = 0; if (FAILED(get_el(a, &i, &ea)) || FAILED(get_el(b, &i, &eb)) || ea != eb) return false; break; }
                case VT_BSTR:{
                    BSTR ea = nullptr, eb = nullptr;
                    bool ok = SUCCEEDED(get_el(a, &i, &ea)) && SUCCEEDED(get_el(b, &i, &eb)) && bstr_eq(ea, eb);
                    tt_SysFreeString(ea); tt_SysFreeString(eb);
                    if (!ok) return false;
                    break;
                }
                default: return false;
                }
            }
            return true;
        };

        for (size_t idx = 0; idx < snap->props.size(); idx++) {
            const prop_snap &ps = snap->props[idx];
            ghr = wmi_guest_get_u8(other, ps.name, &snap->ov);
            if (FAILED(ghr)) return WBEM_S_DIFFERENT;
            fill_variant(ps, &snap->mv);
            VARIANT &mv = snap->mv;
            VARIANT &ov = snap->ov;
            bool same = (mv.vt == ov.vt);
            if (same) {
                if (mv.vt & VT_ARRAY) {
                    same = sa_eq(mv.vt, mv.parray, ov.parray);
                } else {
                    switch (mv.vt) {
                    case VT_EMPTY: case VT_NULL: break;
                    case VT_BSTR: same = bstr_eq(mv.bstrVal, ov.bstrVal); break;
                    case VT_I2:   same = mv.iVal == ov.iVal; break;
                    case VT_I4:   same = mv.lVal == ov.lVal; break;
                    case VT_BOOL: same = (mv.boolVal != 0) == (ov.boolVal != 0); break;
                    case VT_UI1:  same = mv.bVal == ov.bVal; break;
                    case VT_R4:   same = mv.fltVal == ov.fltVal; break;
                    case VT_R8:   same = mv.dblVal == ov.dblVal; break;
                    case VT_UNKNOWN: {
                        if (mv.punkVal == ov.punkVal) { same = true; break; }
                        if (!mv.punkVal || !ov.punkVal) { same = false; break; }
                        tt::CallRefs qrefs;
                        IWbemClassObject *ma = nullptr, *oa = nullptr;
                        HRESULT q1 = E_NOINTERFACE, q2 = E_NOINTERFACE;
                        GUID giid = IID_IWbemClassObject;
                        if (tt_probe_com_iface(mv.punkVal, 3, true)) { tt::AppCall app; q1 = mv.punkVal->QueryInterface(giid, (void **)&ma); }
                        if (SUCCEEDED(q1) && ma) qrefs.hold(ma, [](void *p) { tt::com_release_safe(static_cast<IWbemClassObject *>(p)); });
                        if (tt_probe_com_iface(ov.punkVal, 3, true)) { tt::AppCall app; q2 = ov.punkVal->QueryInterface(giid, (void **)&oa); }
                        if (SUCCEEDED(q2) && oa) qrefs.hold(oa, [](void *p) { tt::com_release_safe(static_cast<IWbemClassObject *>(p)); });
                        if (SUCCEEDED(q1) && SUCCEEDED(q2) && ma && oa && tt_probe_com_iface(ma, 17, true)) {
                            HRESULT chr;
                            { tt::AppCall app; chr = ma->CompareTo(flags, oa); }
                            same = (chr == WBEM_S_SAME);
                        } else {
                            same = false;
                        }
                        break;
                    }
                    default:      same = false; break;
                    }
                }
            }
            CmpSnap::clear_var(snap->mv);
            CmpSnap::clear_var(snap->ov);
            if (!same) return WBEM_S_DIFFERENT;
        }
        return WBEM_S_SAME;
    }
    HRESULT WINAPI GetPropertyOrigin(LPCWSTR name, BSTR *cls) override
    {
        std::string n;
        if (!cls || !tt_mem_writable(cls, sizeof(*cls)) || !probe_wstr(name, n)) return WBEM_E_INVALID_PARAMETER;
        bool found = false;
        std::string c;
        {
            ObjLock ol(this);
            found = find_prop(o_, n) != nullptr;
            c = o_.cls;
        }
        if (!found) { (void)tt::com_clear(cls); return WBEM_E_NOT_FOUND; }
        BSTR b = bstr_u8(c);
        if (!b) return WBEM_E_OUT_OF_MEMORY;
        if (!wmi_poke_ptr(cls, b)) { tt_SysFreeString(b); return WBEM_E_INVALID_PARAMETER; }
        return S_OK;
    }
    HRESULT WINAPI InheritsFrom(LPCWSTR ancestor) override
    {
        std::string a;
        if (!probe_wstr(ancestor, a)) return WBEM_E_INVALID_PARAMETER;
        ObjLock ol(this);
        bool match = ieq(o_.cls, a);
        if (!match) for (const std::string &c : class_derivation(o_)) if (ieq(c, a)) { match = true; break; }
        return match ? S_OK : WBEM_S_FALSE;
    }
    void ensure_methods_locked()
    {
        if (o_.methods_init) return;
        std::vector<method_def> built;
        for (const char *mn : builtin_method_names(o_.cls)) {
            object in_obj, out_obj;
            bool has_in = false, has_out = false;
            int sig_r = build_method_sigs(o_.cls, mn, in_obj, has_in, out_obj, has_out);
            if (sig_r < 0) return;
            if (sig_r == 0) continue;
            method_def md;
            size_t mn_len = strlen(mn);
            if (!tt::try_str_reserve(md.name, mn_len) ||
                !tt::try_str_reserve(md.origin, o_.cls.size()) ||
                !tt::try_vec_grow(built, built.size() + 1u))
                return;
            md.name.assign(mn, mn_len);
            md.origin.assign(o_.cls);
            md.has_in = has_in;
            md.has_out = has_out;
            if (has_in) md.in_props = std::move(in_obj.props);
            if (has_out) md.out_props = std::move(out_obj.props);
            built.push_back(std::move(md));
        }
        size_t need = 0;
        if (!tt::checked_add(o_.methods.size(), built.size(), &need) || !tt::try_vec_grow(o_.methods, need))
            return;
        for (auto &md : built) o_.methods.push_back(std::move(md));
        o_.methods_init = true;
    }
    struct SigScratch {
        BSTR pname = nullptr;
        VARIANT val{};
        LONG cim = CIM_STRING;
    };
    struct PutMethodState {
        std::string mname;
        std::vector<prop> in_props, out_props;
        SigScratch *gs = nullptr;
        void drain()
        {
            if (SigScratch *g = gs) {
                if (BSTR pn = g->pname) {
                    g->pname = nullptr;
                    tt_SysFreeString(pn);
                }
                if (g->val.vt != VT_EMPTY) {
                    VARIANT v = g->val;
                    tt_VariantInit(&g->val);
                    tt_VariantClear(&v);
                }
                gs = nullptr;
                tt_heap_free(g);
            }
        }
        static void cleanup(void *p) {
            auto *st = static_cast<PutMethodState *>(p);
            if (!st) return;
            if (!tt_unwind_ending) {
                tt::UnwindUndo rearm(st, cleanup);
                st->drain();
                rearm.end();
            } else if (SigScratch *g = st->gs) {
                st->gs = nullptr;
                tt_heap_free(g);
            }
            delete st;
        }
    };
    static HRESULT snapshot_param_sig(IWbemClassObject *sig, SigScratch *gs, std::vector<prop> &props)
    {
        if (!tt_probe_com_iface(sig, 11, true)) return WBEM_E_INVALID_PARAMETER;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = sig->BeginEnumeration(WBEM_FLAG_NONSYSTEM_ONLY); }
        if (FAILED(hr)) return WBEM_E_INVALID_PARAMETER;
        HRESULT res = S_OK;
        for (;;) {
            gs->pname = nullptr;
            tt_VariantInit(&gs->val);
            gs->cim = CIM_STRING;
            { tt::AppCall app; hr = sig->Next(0, &gs->pname, &gs->val, &gs->cim, nullptr); }
            BSTR pname = gs->pname;
            gs->pname = nullptr;
            LONG cim = gs->cim;
            if (hr == S_OK) {
                std::string pstr;
                if (probe_wstr(pname, pstr, false)) {
                    if (!tt::try_vec_grow(props, props.size() + 1)) {
                        res = WBEM_E_OUT_OF_MEMORY;
                    } else {
                        prop p;
                        p.name = std::move(pstr);
                        p.cim = cim ? cim : CIM_STRING;
                        p.null = true;
                        props.push_back(std::move(p));
                    }
                }
            }
            if (pname) tt_SysFreeString(pname);
            VARIANT val = gs->val;
            tt_VariantInit(&gs->val);
            tt_VariantClear(&val);
            if (FAILED(res)) break;
            if (hr != S_OK) {
                if (FAILED(hr)) res = WBEM_E_INVALID_PARAMETER;
                break;
            }
        }
        { tt::AppCall app; sig->EndEnumeration(); }
        return res;
    }
    static HRESULT make_method_sig_objs(const method_def &md, IWbemClassObject **in, IWbemClassObject **out)
    {
        ClassObject *in_co = nullptr, *out_co = nullptr;
        if (in && md.has_in) {
            object in_obj;
            in_obj.cls = "__PARAMETERS";
            in_obj.genus = WBEM_GENUS_CLASS;
            in_obj.props = md.in_props;
            in_co = new (std::nothrow) ClassObject(std::move(in_obj));
            if (!in_co) return WBEM_E_OUT_OF_MEMORY;
        }
        if (out && md.has_out) {
            object out_obj;
            out_obj.cls = "__PARAMETERS";
            out_obj.genus = WBEM_GENUS_CLASS;
            out_obj.props = md.out_props;
            out_co = new (std::nothrow) ClassObject(std::move(out_obj));
            if (!out_co) {
                if (in_co) in_co->Release();
                return WBEM_E_OUT_OF_MEMORY;
            }
        }
        IWbemClassObject *in_iface = in_co, *out_iface = out_co;
        if (in && !wmi_poke_ptr(in, in_iface)) {
            if (in_co) in_co->Release();
            if (out_co) out_co->Release();
            return WBEM_E_INVALID_PARAMETER;
        }
        if (out && !wmi_poke_ptr(out, out_iface)) {
            if (in) (void)tt::com_clear(in);
            if (in_co) in_co->Release();
            if (out_co) out_co->Release();
            return WBEM_E_INVALID_PARAMETER;
        }
        return S_OK;
    }
    HRESULT WINAPI GetMethod(LPCWSTR name, LONG flags, IWbemClassObject **in, IWbemClassObject **out) override
    {
        if (in && !tt_mem_writable(in, sizeof(*in))) return WBEM_E_INVALID_PARAMETER;
        if (out && !tt_mem_writable(out, sizeof(*out))) return WBEM_E_INVALID_PARAMETER;
        if (in && !tt::com_clear(in)) return WBEM_E_INVALID_PARAMETER;
        if (out && !tt::com_clear(out)) return WBEM_E_INVALID_PARAMETER;
        std::string mname;
        if (flags != 0 || !probe_wstr(name, mname, false)) return WBEM_E_INVALID_PARAMETER;
        method_def snap;
        bool found = false;
        {
            ObjLock ol(this);
            if (o_.genus != WBEM_GENUS_CLASS) return WBEM_E_ILLEGAL_OPERATION;
            ensure_methods_locked();
            for (const auto &m : o_.methods) {
                if (ieq(m.name, mname)) { snap = m; found = true; break; }
            }
        }
        if (!found) return WBEM_E_NOT_FOUND;
        return make_method_sig_objs(snap, in, out);
    }
    HRESULT WINAPI PutMethod(LPCWSTR name, LONG flags, IWbemClassObject *in, IWbemClassObject *out) override
    {
        std::string mname;
        if (flags != 0 || !probe_wstr(name, mname, false)) return WBEM_E_INVALID_PARAMETER;
        LONG genus = 0;
        {
            ObjLock ol(this);
            genus = o_.genus;
        }
        if (genus != WBEM_GENUS_CLASS) return WBEM_E_ILLEGAL_OPERATION;
        tt::CallRefs refs;
        this->AddRef();
        refs.hold(this);
        auto *st = new (std::nothrow) PutMethodState();
        if (!st) return WBEM_E_OUT_OF_MEMORY;
        refs.hold(st, PutMethodState::cleanup);
        st->mname = std::move(mname);
        if (in || out) {
            st->gs = static_cast<SigScratch *>(tt_heap_alloc(sizeof(SigScratch), true));
            if (!st->gs) return WBEM_E_OUT_OF_MEMORY;
            tt_VariantInit(&st->gs->val);
        }
        if (in) {
            HRESULT hr = snapshot_param_sig(in, st->gs, st->in_props);
            if (FAILED(hr)) return hr;
        }
        if (out) {
            HRESULT hr = snapshot_param_sig(out, st->gs, st->out_props);
            if (FAILED(hr)) return hr;
        }
        {
            ObjLock ol(this);
            if (o_.genus != WBEM_GENUS_CLASS) return WBEM_E_ILLEGAL_OPERATION;
            ensure_methods_locked();
            method_def md;
            md.name = std::move(st->mname);
            md.origin = o_.cls;
            md.has_in = (in != nullptr);
            md.has_out = (out != nullptr);
            md.in_props = std::move(st->in_props);
            md.out_props = std::move(st->out_props);
            bool replaced = false;
            for (auto &m : o_.methods) {
                if (ieq(m.name, md.name)) { m = std::move(md); replaced = true; break; }
            }
            if (!replaced) {
                if (!tt::try_vec_grow(o_.methods, o_.methods.size() + 1)) return WBEM_E_OUT_OF_MEMORY;
                o_.methods.push_back(std::move(md));
            }
        }
        return S_OK;
    }
    HRESULT WINAPI DeleteMethod(LPCWSTR name) override
    {
        std::string mname;
        if (!probe_wstr(name, mname, false)) return WBEM_E_INVALID_PARAMETER;
        ObjLock ol(this);
        if (o_.genus != WBEM_GENUS_CLASS) return WBEM_E_ILLEGAL_OPERATION;
        ensure_methods_locked();
        for (auto it = o_.methods.begin(); it != o_.methods.end(); ++it) {
            if (ieq(it->name, mname)) {
                size_t idx = (size_t)(it - o_.methods.begin());
                o_.methods.erase(it);
                if (method_iter_ > idx) method_iter_--;
                return S_OK;
            }
        }
        return WBEM_E_NOT_FOUND;
    }
    HRESULT WINAPI BeginMethodEnumeration(LONG flags) override
    {
        if (flags != 0 && flags != WBEM_FLAG_LOCAL_ONLY && flags != WBEM_FLAG_PROPAGATED_ONLY)
            return WBEM_E_INVALID_PARAMETER;
        ObjLock ol(this);
        if (o_.genus != WBEM_GENUS_CLASS) return WBEM_E_ILLEGAL_OPERATION;
        ensure_methods_locked();
        method_iter_ = 0;
        method_iter_flags_ = flags;
        method_enum_active_ = true;
        return S_OK;
    }
    HRESULT WINAPI NextMethod(LONG flags, BSTR *n, IWbemClassObject **in, IWbemClassObject **out) override
    {
        if (n && !tt_mem_writable(n, sizeof(*n))) return WBEM_E_INVALID_PARAMETER;
        if (in && !tt_mem_writable(in, sizeof(*in))) return WBEM_E_INVALID_PARAMETER;
        if (out && !tt_mem_writable(out, sizeof(*out))) return WBEM_E_INVALID_PARAMETER;
        if (n && !tt::com_clear(n)) return WBEM_E_INVALID_PARAMETER;
        if (in && !tt::com_clear(in)) return WBEM_E_INVALID_PARAMETER;
        if (out && !tt::com_clear(out)) return WBEM_E_INVALID_PARAMETER;
        if (flags != 0) return WBEM_E_INVALID_PARAMETER;
        method_def snap;
        bool found = false;
        {
            ObjLock ol(this);
            if (o_.genus != WBEM_GENUS_CLASS) return WBEM_E_ILLEGAL_OPERATION;
            if (!method_enum_active_) return WBEM_E_UNEXPECTED;
            ensure_methods_locked();
            while (method_iter_ < o_.methods.size()) {
                const auto &m = o_.methods[method_iter_++];
                if (method_iter_flags_ == WBEM_FLAG_LOCAL_ONLY && !ieq(m.origin, o_.cls)) continue;
                if (method_iter_flags_ == WBEM_FLAG_PROPAGATED_ONLY && ieq(m.origin, o_.cls)) continue;
                snap = m;
                found = true;
                break;
            }
        }
        if (!found) return WBEM_S_NO_MORE_DATA;
        BSTR bname = nullptr;
        bool n_wrote = false;
        if (n) {
            bname = bstr_u8(snap.name);
            if (!bname) return WBEM_E_OUT_OF_MEMORY;
            if (!wmi_poke_ptr(n, bname)) { tt_SysFreeString(bname); return WBEM_E_INVALID_PARAMETER; }
            n_wrote = true;
        }
        HRESULT hr = make_method_sig_objs(snap, in, out);
        if (FAILED(hr)) {
            if (n_wrote) (void)tt::com_clear(n);
            if (bname) tt_SysFreeString(bname);
            return hr;
        }
        return S_OK;
    }
    HRESULT WINAPI EndMethodEnumeration() override
    {
        ObjLock ol(this);
        if (o_.genus != WBEM_GENUS_CLASS) return WBEM_E_ILLEGAL_OPERATION;
        method_iter_ = 0;
        method_iter_flags_ = 0;
        method_enum_active_ = false;
        return S_OK;
    }
    HRESULT WINAPI GetMethodQualifierSet(LPCWSTR m, IWbemQualifierSet **q) override
    {
        std::string mn;
        if (!q || !tt_mem_writable(q, sizeof(*q)) || !probe_wstr(m, mn, false)) return WBEM_E_INVALID_PARAMETER;
        (void)tt::com_clear(q);
        return WBEM_E_NOT_FOUND;
    }
    HRESULT WINAPI GetMethodOrigin(LPCWSTR name, BSTR *c) override
    {
        if (!c || !tt_mem_writable(c, sizeof(*c))) return WBEM_E_INVALID_PARAMETER;
        if (!tt::com_clear(c)) return WBEM_E_INVALID_PARAMETER;
        std::string mname;
        if (!probe_wstr(name, mname, false)) return WBEM_E_INVALID_PARAMETER;
        std::string orig;
        bool found = false;
        {
            ObjLock ol(this);
            if (o_.genus != WBEM_GENUS_CLASS) return WBEM_E_ILLEGAL_OPERATION;
            ensure_methods_locked();
            for (const auto &m : o_.methods) {
                if (ieq(m.name, mname)) { orig = m.origin; found = true; break; }
            }
        }
        if (!found) return WBEM_E_NOT_FOUND;
        BSTR b = bstr_u8(orig);
        if (!b) return WBEM_E_OUT_OF_MEMORY;
        if (!wmi_poke_ptr(c, b)) { tt_SysFreeString(b); return WBEM_E_INVALID_PARAMETER; }
        return S_OK;
    }

    /* ---- IWbemObjectAccess ---- */
    HRESULT WINAPI GetPropertyHandle(LPCWSTR name, LONG *type, LONG *handle) override
    {
        if (!name || !handle || !tt_mem_writable(handle, sizeof(*handle))) return WBEM_E_INVALID_PARAMETER;
        if (type && !tt_mem_writable(type, sizeof(*type))) return WBEM_E_INVALID_PARAMETER;
        std::string n;
        if (!probe_wstr(name, n, false)) return WBEM_E_INVALID_PARAMETER;
        if (is_system_prop(n)) return WBEM_E_NOT_FOUND;
        LONG h = 0, t = 0;
        bool found = false;
        {
            ObjLock ol(this);
            if (const prop *p = find_prop(o_, n)) { h = p->handle; t = p->cim; found = true; }
        }
        if (!found) return WBEM_E_NOT_FOUND;
        if (!wmi_poke_u32(handle, (uint32_t)h)) return WBEM_E_INVALID_PARAMETER;
        if (type && !wmi_poke_u32(type, (uint32_t)t)) return WBEM_E_INVALID_PARAMETER;
        return S_OK;
    }
    HRESULT WINAPI WritePropertyValue(LONG handle, LONG num_bytes, const BYTE *data) override
    {
        if (num_bytes < 0 || (num_bytes > 0 && (!data || !tt_mem_readable(data, (size_t)num_bytes))))
            return WBEM_E_INVALID_PARAMETER;
        size_t alloc_sz = 0;
        if (num_bytes > 0 && !tt::checked_add((size_t)num_bytes, sizeof(WCHAR), &alloc_sz))
            return WBEM_E_OUT_OF_MEMORY;
        tt::Malloc<BYTE> local_data(num_bytes > 0 ? static_cast<BYTE *>(malloc(alloc_sz)) : nullptr);
        if (num_bytes > 0) {
            if (!local_data) return WBEM_E_OUT_OF_MEMORY;
            memcpy(local_data.get(), data, (size_t)num_bytes);
            memset(local_data.get() + num_bytes, 0, sizeof(WCHAR));
        }
        ObjLock ol(this);
        prop *pp = find_by_handle_mut_locked(handle);
        if (!pp) return WBEM_E_INVALID_HANDLE_REQUEST;
        prop &p = *pp;
        if (num_bytes == 0) { p.null = true; p.s.clear(); p.n = 0; p.d = 0.0; return S_OK; }
        const BYTE *src = local_data.get();
        if (p.cim == CIM_STRING || p.cim == CIM_DATETIME || p.cim == CIM_REFERENCE) {
            if (num_bytes < 2 || (num_bytes & 1)) return WBEM_E_INVALID_PARAMETER;
            p.s = u8(reinterpret_cast<const WCHAR *>(src));
            p.null = false;
            return S_OK;
        }
        LONG need = fixed_cim_size(p.cim);
        if (need < 0 || num_bytes != need) return WBEM_E_INVALID_PARAMETER;
        if (need == 1) {
            BYTE v = src[0];
            p.n = (p.cim == CIM_SINT8) ? (long long)(signed char)v : (long long)v;
        } else if (need == 2) {
            USHORT v; memcpy(&v, src, 2);
            if (p.cim == CIM_BOOLEAN) p.n = v ? 1 : 0;
            else p.n = (p.cim == CIM_SINT16) ? (long long)(SHORT)v : (long long)v;
        } else if (need == 4) {
            if (p.cim == CIM_REAL32) { float f; memcpy(&f, src, 4); p.d = (double)f; }
            else { DWORD v; memcpy(&v, src, 4); p.n = (p.cim == CIM_SINT32) ? (long long)(LONG)v : (long long)v; }
        } else if (need == 8) {
            if (p.cim == CIM_REAL64) { double d; memcpy(&d, src, 8); p.d = d; }
            else {
                ULONGLONG v; memcpy(&v, src, 8);
                p.n = (long long)v;
                p.s = (p.cim == CIM_SINT64) ? std::to_string((long long)v) : std::to_string(v);
            }
        }
        p.null = false;
        return S_OK;
    }
    HRESULT WINAPI ReadPropertyValue(LONG handle, LONG buf_size, LONG *num_bytes, BYTE *data) override
    {
        if (!num_bytes || !tt_mem_writable(num_bytes, sizeof(*num_bytes)) || buf_size < 0 || (buf_size > 0 && !data))
            return WBEM_E_INVALID_PARAMETER;
        prop snap;
        bool found = false;
        {
            ObjLock ol(this);
            if (const prop *pp = find_by_handle_locked(handle)) { snap = copy_prop_value(*pp); found = true; }
        }
        if (!found) return WBEM_E_INVALID_HANDLE_REQUEST;
        if (snap.null) return wmi_poke_u32(num_bytes, 0) ? WBEM_S_FALSE : WBEM_E_INVALID_PARAMETER;
        if (snap.cim == CIM_STRING || snap.cim == CIM_DATETIME || snap.cim == CIM_REFERENCE) {
            std::u16string w = u16(snap.s);
            LONG need = (LONG)((w.size() + 1) * sizeof(WCHAR));
            if (buf_size < need || !data) {
                return wmi_poke_u32(num_bytes, (uint32_t)need) ? WBEM_E_BUFFER_TOO_SMALL : WBEM_E_INVALID_PARAMETER;
            }
            if (!tt_mem_writable(data, (size_t)need) || !tt_poke_copy(data, w.c_str(), (size_t)need))
                return WBEM_E_INVALID_PARAMETER;
            return wmi_poke_u32(num_bytes, (uint32_t)need) ? S_OK : WBEM_E_INVALID_PARAMETER;
        }
        LONG need = fixed_cim_size(snap.cim);
        if (need < 0) return WBEM_E_INVALID_OPERATION;
        if (buf_size < need || !data) {
            return wmi_poke_u32(num_bytes, (uint32_t)need) ? WBEM_E_BUFFER_TOO_SMALL : WBEM_E_INVALID_PARAMETER;
        }
        if (!tt_mem_writable(data, (size_t)need)) return WBEM_E_INVALID_PARAMETER;
        bool wrote = false;
        if (need == 1) {
            wrote = tt_probe_poke_u8(data, (uint8_t)snap.n);
        } else if (need == 2) {
            uint16_t v = (snap.cim == CIM_BOOLEAN) ? (uint16_t)(snap.n ? 0xFFFF : 0) : (uint16_t)snap.n;
            wrote = tt_probe_poke_u16(data, v);
        } else if (need == 4) {
            uint32_t v = 0;
            if (snap.cim == CIM_REAL32) { float f = (float)snap.d; memcpy(&v, &f, 4); }
            else v = (uint32_t)snap.n;
            wrote = wmi_poke_u32(data, v);
        } else if (need == 8) {
            uint64_t v = 0;
            if (snap.cim == CIM_REAL64) memcpy(&v, &snap.d, 8);
            else v = prop_u64(snap);
            wrote = tt_probe_poke_u64(data, v);
        }
        if (!wrote || !wmi_poke_u32(num_bytes, (uint32_t)need)) return WBEM_E_INVALID_PARAMETER;
        return S_OK;
    }
    HRESULT WINAPI ReadDWORD(LONG handle, DWORD *pdw) override
    {
        if (!pdw || !tt_mem_writable(pdw, sizeof(*pdw))) return WBEM_E_INVALID_PARAMETER;
        DWORD v = 0;
        HRESULT hr = S_OK;
        {
            ObjLock ol(this);
            const prop *pp = find_by_handle_locked(handle);
            if (!pp) return WBEM_E_INVALID_HANDLE_REQUEST;
            const prop &p = *pp;
            if (!is_dword_cim(p.cim)) return WBEM_E_INVALID_OPERATION;
            if (!p.null) {
                if (p.cim == CIM_REAL32) { float f = (float)p.d; memcpy(&v, &f, 4); }
                else v = (DWORD)p.n;
            }
            hr = p.null ? WBEM_S_FALSE : S_OK;
        }
        if (!wmi_poke_u32(pdw, v)) return WBEM_E_INVALID_PARAMETER;
        return hr;
    }
    HRESULT WINAPI WriteDWORD(LONG handle, DWORD dw) override
    {
        ObjLock ol(this);
        prop *pp = find_by_handle_mut_locked(handle);
        if (!pp) return WBEM_E_INVALID_HANDLE_REQUEST;
        prop &p = *pp;
        if (!is_dword_cim(p.cim)) return WBEM_E_INVALID_OPERATION;
        if (p.cim == CIM_REAL32) { float f; memcpy(&f, &dw, 4); p.d = (double)f; }
        else if (p.cim == CIM_BOOLEAN) p.n = dw ? 1 : 0;
        else p.n = (p.cim == CIM_SINT32) ? (long long)(LONG)dw : (long long)dw;
        p.null = false;
        return S_OK;
    }
    HRESULT WINAPI ReadQWORD(LONG handle, ULONGLONG *pqw) override
    {
        if (!pqw || !tt_mem_writable(pqw, sizeof(*pqw))) return WBEM_E_INVALID_PARAMETER;
        ULONGLONG v = 0;
        HRESULT hr = S_OK;
        {
            ObjLock ol(this);
            const prop *pp = find_by_handle_locked(handle);
            if (!pp) return WBEM_E_INVALID_HANDLE_REQUEST;
            const prop &p = *pp;
            if (!is_qword_cim(p.cim)) return WBEM_E_INVALID_OPERATION;
            if (!p.null) {
                if (p.cim == CIM_REAL64) memcpy(&v, &p.d, 8);
                else v = prop_u64(p);
            }
            hr = p.null ? WBEM_S_FALSE : S_OK;
        }
        if (!tt_probe_poke_u64(pqw, v)) return WBEM_E_INVALID_PARAMETER;
        return hr;
    }
    HRESULT WINAPI WriteQWORD(LONG handle, ULONGLONG qw) override
    {
        ObjLock ol(this);
        prop *pp = find_by_handle_mut_locked(handle);
        if (!pp) return WBEM_E_INVALID_HANDLE_REQUEST;
        prop &p = *pp;
        if (!is_qword_cim(p.cim)) return WBEM_E_INVALID_OPERATION;
        if (p.cim == CIM_REAL64) memcpy(&p.d, &qw, 8);
        else {
            p.n = (long long)qw;
            p.s = (p.cim == CIM_SINT64) ? std::to_string((long long)qw) : std::to_string(qw);
        }
        p.null = false;
        return S_OK;
    }
    HRESULT WINAPI GetPropertyInfoByHandle(LONG handle, BSTR *name, LONG *type) override
    {
        if (name && !tt_mem_writable(name, sizeof(*name))) return WBEM_E_INVALID_PARAMETER;
        if (type && !tt_mem_writable(type, sizeof(*type))) return WBEM_E_INVALID_PARAMETER;
        std::string pname;
        LONG cim = 0;
        bool found = false;
        {
            ObjLock ol(this);
            if (const prop *pp = find_by_handle_locked(handle)) { pname = pp->name; cim = pp->cim; found = true; }
        }
        if (!found) return WBEM_E_INVALID_HANDLE_REQUEST;
        BSTR bn = nullptr;
        if (name) {
            bn = bstr_u8(pname);
            if (!bn) return WBEM_E_OUT_OF_MEMORY;
            if (!wmi_poke_ptr(name, bn)) { tt_SysFreeString(bn); return WBEM_E_INVALID_PARAMETER; }
        }
        if (type && !wmi_poke_u32(type, (uint32_t)cim)) {
            if (bn) { (void)tt::com_clear(name); tt_SysFreeString(bn); }
            return WBEM_E_INVALID_PARAMETER;
        }
        return S_OK;
    }
    [[gnu::noinline]] HRESULT WINAPI lock_slow()
    {
        ObjLock ol(this);
        pthread_t me = pthread_self();
        if (user_locks_ > 0 && !pthread_equal(user_owner_, me)) user_locks_ = 0;
        user_owner_ = me;
        user_owner_tid_ = tt_current()->tid;
        user_locks_++;
        return S_OK;
    }
    HRESULT WINAPI Lock(LONG flags) override
    {
        if (flags != 0) return WBEM_E_INVALID_PARAMETER;
        return lock_slow();
    }
    HRESULT WINAPI Unlock(LONG flags) override
    {
        if (flags != 0) return WBEM_E_INVALID_PARAMETER;
        tt::SysvScopedLock lk2(lock_);
        if (user_locks_ <= 0 || !pthread_equal(user_owner_, pthread_self())) {
            lk2.unlock();
            return WBEM_E_FAILED;
        }
        if (--user_locks_ == 0) {
            user_owner_tid_ = 0;
            pthread_cond_broadcast(&user_cv_);
        }
        lk2.unlock();
        return S_OK;
    }
};

/* ---- QualifierSet methods (backed directly by ClassObject's qualifier storage) ---- */
QualifierSet::QualifierSet(ClassObject *owner, std::string prop_name) : owner_(owner), prop_name_(std::move(prop_name))
{
    if (owner_) owner_->AddRef();
}
QualifierSet::~QualifierSet() { if (owner_) owner_->Release(); }
std::vector<qual_item> *QualifierSet::vec_locked()
{
    if (prop_name_.empty()) return &owner_->o_.quals;
    prop *p = find_prop_mut(owner_->o_, prop_name_);
    return p ? &p->quals : nullptr;
}
HRESULT WINAPI QualifierSet::Get(LPCWSTR name, LONG flags, VARIANT *val, LONG *flavor)
{
    std::string n;
    if (flags != 0 || !ClassObject::probe_wstr(name, n, false)) return WBEM_E_INVALID_PARAMETER;
    if (val && !tt_mem_writable(val, sizeof(*val))) return WBEM_E_INVALID_PARAMETER;
    if (flavor && !tt_mem_writable(flavor, sizeof(*flavor))) return WBEM_E_INVALID_PARAMETER;
    qual_item snap;
    bool found = false;
    {
        ClassObject::ObjLock ol(owner_);
        auto *items = vec_locked();
        if (items) {
            for (const qual_item &q : *items) {
                if (ieq(q.name, n)) {
                    snap = q;
                    found = true;
                    break;
                }
            }
        }
    }
    if (!found) return WBEM_E_NOT_FOUND;
    HRESULT hr = S_OK;
    VARIANT v;
    tt_VariantInit(&v);
    if (val) hr = snap.val ? tt_VariantCopy(&v, &snap.val->v) : S_OK;
    if (SUCCEEDED(hr) && flavor && !wmi_poke_u32(flavor, (uint32_t)snap.flavor)) hr = WBEM_E_INVALID_PARAMETER;
    if (SUCCEEDED(hr) && val && !tt_poke_copy(val, &v, sizeof v)) hr = WBEM_E_INVALID_PARAMETER;
    if (FAILED(hr)) tt_VariantClear(&v);
    return hr;
}
HRESULT WINAPI QualifierSet::Put(LPCWSTR name, VARIANT *val, LONG flavor)
{
    if (!val) return WBEM_E_INVALID_PARAMETER;
    tt::SelfPin<QualifierSet> self_pin(this);
    struct QPutState {
        std::string n;
        VARIANT copy;
        QPutState() { tt_VariantInit(&copy); }
        void drain()
        {
            if (copy.vt != VT_EMPTY) {
                VARIANT c = copy;
                tt_VariantInit(&copy);
                tt_VariantClear(&c);
            }
        }
        static void cleanup(void *x)
        {
            auto *s = static_cast<QPutState *>(x);
            if (!s) return;
            if (!tt_unwind_ending) {
                tt::UnwindUndo rearm(s, cleanup);
                s->drain();
                rearm.end();
            }
            delete s;
        }
    };
    struct QPutGuard {
        QPutState *s;
        tt::UnwindUndo undo;
        __attribute__((always_inline)) explicit QPutGuard(QPutState *x) : s(x), undo(x, QPutState::cleanup) {}
        __attribute__((always_inline)) ~QPutGuard()
        {
            undo.back();
            if (s && !tt_unwind_ending) s->drain();
            undo.end();
            delete s;
        }
        QPutGuard(const QPutGuard &) = delete;
        QPutGuard &operator=(const QPutGuard &) = delete;
    };
    auto *st = new (std::nothrow) QPutState();
    if (!st) return WBEM_E_OUT_OF_MEMORY;
    QPutGuard guard(st);
    if (!ClassObject::probe_wstr(name, st->n, false)) return WBEM_E_INVALID_PARAMETER;
    HRESULT hr = variant_copy_ind(&st->copy, val);
    if (FAILED(hr)) return hr;
    auto box = VarBox::take(st->copy);
    if (!box) return WBEM_E_OUT_OF_MEMORY;
    std::shared_ptr<const VarBox> old;
    {
        ClassObject::ObjLock ol(owner_);
        auto *items = vec_locked();
        if (!items) return WBEM_E_NOT_FOUND;
        bool found = false;
        for (qual_item &q : *items) {
            if (ieq(q.name, st->n)) {
                old = std::move(q.val);
                q.val = std::move(box);
                q.flavor = flavor;
                found = true;
                break;
            }
        }
        if (!found) {
            if (!tt::try_vec_grow(*items, items->size() + 1)) return WBEM_E_OUT_OF_MEMORY;
            items->emplace_back(std::move(st->n), std::move(box), flavor);
        }
    }
    return S_OK;
}
HRESULT WINAPI QualifierSet::Delete(LPCWSTR name)
{
    std::string n;
    if (!ClassObject::probe_wstr(name, n, false)) return WBEM_E_INVALID_PARAMETER;
    qual_item doomed;
    bool found = false;
    {
        ClassObject::ObjLock ol(owner_);
        auto *items = vec_locked();
        if (items) {
            for (auto it = items->begin(); it != items->end(); ++it) {
                if (ieq(it->name, n)) { doomed = std::move(*it); items->erase(it); found = true; break; }
            }
        }
    }
    return found ? S_OK : WBEM_E_NOT_FOUND;
}
HRESULT WINAPI QualifierSet::GetNames(LONG flags, SAFEARRAY **names)
{
    if (!names || !tt_mem_writable(names, sizeof(*names))) return WBEM_E_INVALID_PARAMETER;
    if (flags != 0 && flags != WBEM_FLAG_LOCAL_ONLY && flags != WBEM_FLAG_PROPAGATED_ONLY) return WBEM_E_INVALID_PARAMETER;
    std::vector<std::u16string> out;
    {
        ClassObject::ObjLock ol(owner_);
        auto *items = vec_locked();
        if (items) {
            for (const qual_item &q : *items) {
                if (!matches_flags(q, flags)) continue;
                size_t need_bytes = 0;
                if (!tt::checked_mul(q.name.size() + 1u, sizeof(char16_t), &need_bytes) ||
                    !tt::try_vec_grow(out, out.size() + 1u) ||
                    !tt::try_alloc_probe(need_bytes))
                    return WBEM_E_OUT_OF_MEMORY;
                out.push_back(u16(q.name));
            }
        }
    }
    SAFEARRAY *sa = nullptr;
    HRESULT hr = make_bstr_safearray(out, &sa);
    if (FAILED(hr)) return hr;
    if (!wmi_poke_ptr(names, sa)) { ClassObject::destroy_safearray(sa); return WBEM_E_INVALID_PARAMETER; }
    return S_OK;
}
HRESULT WINAPI QualifierSet::BeginEnumeration(LONG flags)
{
    if (flags != 0 && flags != WBEM_FLAG_LOCAL_ONLY && flags != WBEM_FLAG_PROPAGATED_ONLY) return WBEM_E_INVALID_PARAMETER;
    ClassObject::ObjLock ol(owner_);
    iter_ = 0; iter_flags_ = flags; enumerating_ = true;
    return S_OK;
}
HRESULT WINAPI QualifierSet::Next(LONG flags, BSTR *name, VARIANT *val, LONG *flavor)
{
    if (flags != 0) return WBEM_E_INVALID_PARAMETER;
    if (name && !tt_mem_writable(name, sizeof(*name))) return WBEM_E_INVALID_PARAMETER;
    if (val && !tt_mem_writable(val, sizeof(*val))) return WBEM_E_INVALID_PARAMETER;
    if (flavor && !tt_mem_writable(flavor, sizeof(*flavor))) return WBEM_E_INVALID_PARAMETER;
    qual_item snap;
    {
        ClassObject::ObjLock ol(owner_);
        if (!enumerating_) return WBEM_E_UNEXPECTED;
        auto *items = vec_locked();
        if (!items) return WBEM_S_NO_MORE_DATA;
        while (iter_ < items->size() && !matches_flags((*items)[iter_], iter_flags_)) iter_++;
        if (iter_ >= items->size()) return WBEM_S_NO_MORE_DATA;
        snap = (*items)[iter_++];
    }
    HRESULT hr = S_OK;
    VARIANT v;
    tt_VariantInit(&v);
    if (val) hr = snap.val ? tt_VariantCopy(&v, &snap.val->v) : S_OK;
    BSTR bn = nullptr;
    if (SUCCEEDED(hr) && name) {
        bn = bstr_u8(snap.name);
        if (!bn) hr = WBEM_E_OUT_OF_MEMORY;
    }
    bool name_wrote = false;
    if (SUCCEEDED(hr) && flavor && !wmi_poke_u32(flavor, (uint32_t)snap.flavor)) hr = WBEM_E_INVALID_PARAMETER;
    if (SUCCEEDED(hr) && name) {
        if (!wmi_poke_ptr(name, bn)) hr = WBEM_E_INVALID_PARAMETER;
        else name_wrote = true;
    }
    if (SUCCEEDED(hr) && val && !tt_poke_copy(val, &v, sizeof v)) hr = WBEM_E_INVALID_PARAMETER;
    if (FAILED(hr)) {
        if (name_wrote) (void)tt::com_clear(name);
        if (bn) tt_SysFreeString(bn);
        tt_VariantClear(&v);
    }
    return hr;
}
HRESULT WINAPI QualifierSet::EndEnumeration()
{
    ClassObject::ObjLock ol(owner_);
    iter_ = 0; enumerating_ = false;
    return S_OK;
}

/* ------------------------------------------------------------------ IWbemCallResult */

class CallResult final : public tt::Com<CallResult, IWbemCallResult> {
    LONG own_refs_ = 1;
    HRESULT status_;
    IWbemClassObject *obj_ = nullptr;
    IWbemServices *svc_ = nullptr;
    std::u16string str_;
public:
    CallResult(HRESULT status, IWbemClassObject *obj, IWbemServices *svc, std::u16string s = {})
        : status_(status), str_(std::move(s))
    {
        if (obj && tt::com_addref_safe(obj)) obj_ = obj;
        if (svc && tt::com_addref_safe(svc)) svc_ = svc;
    }
    ~CallResult() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<CallResult *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->obj_ || self->svc_) {
            tt::UnwindUndo retry(self, destroy, false, true);
            if (auto *o = self->obj_) {
                self->obj_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(o);
            }
            if (auto *s = self->svc_) {
                self->svc_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(s);
            }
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
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWbemCallResult }); }
    HRESULT WINAPI GetResultObject(LONG timeout, IWbemClassObject **obj) override
    {
        (void)timeout;
        if (!obj || !tt_mem_writable(obj, sizeof(*obj))) return WBEM_E_INVALID_PARAMETER;
        if (!obj_) { (void)tt::com_clear(obj); return FAILED(status_) ? status_ : WBEM_E_INVALID_OPERATION; }
        if (!tt::com_addref_safe(obj_)) return WBEM_E_FAILED;
        if (!wmi_poke_ptr(obj, obj_)) { tt::com_release_safe(obj_); return WBEM_E_INVALID_PARAMETER; }
        return S_OK;
    }
    HRESULT WINAPI GetResultString(LONG timeout, BSTR *str) override
    {
        (void)timeout;
        if (!str || !tt_mem_writable(str, sizeof(*str))) return WBEM_E_INVALID_PARAMETER;
        if (FAILED(status_)) { (void)tt::com_clear(str); return status_; }
        if (str_.empty()) { (void)tt::com_clear(str); return WBEM_E_INVALID_OPERATION; }
        BSTR b = bstr(str_);
        if (!b) return WBEM_E_OUT_OF_MEMORY;
        if (!wmi_poke_ptr(str, b)) { tt_SysFreeString(b); return WBEM_E_INVALID_PARAMETER; }
        return S_OK;
    }
    HRESULT WINAPI GetResultServices(LONG timeout, IWbemServices **svc) override
    {
        (void)timeout;
        if (!svc || !tt_mem_writable(svc, sizeof(*svc))) return WBEM_E_INVALID_PARAMETER;
        if (!svc_) { (void)tt::com_clear(svc); return FAILED(status_) ? status_ : WBEM_E_INVALID_OPERATION; }
        if (!tt::com_addref_safe(svc_)) return WBEM_E_FAILED;
        if (!wmi_poke_ptr(svc, svc_)) { tt::com_release_safe(svc_); return WBEM_E_INVALID_PARAMETER; }
        return S_OK;
    }
    HRESULT WINAPI GetCallStatus(LONG timeout, LONG *status) override
    {
        (void)timeout;
        if (!status || !tt_mem_writable(status, sizeof(*status))) return WBEM_E_INVALID_PARAMETER;
        if (!wmi_poke_u32(status, (uint32_t)status_)) return WBEM_E_INVALID_PARAMETER;
        return S_OK;
    }
};

/* ------------------------------------------------------------------ IClientSecurity subobject */

class ClientSecurity final : public IClientSecurity {
    tt::IUnknown *owner_;
    DWORD authn_svc_ = 10;   /* RPC_C_AUTHN_WINNT */
    DWORD authz_svc_ = 0;    /* RPC_C_AUTHZ_NONE */
    DWORD authn_lvl_ = 2;    /* RPC_C_AUTHN_LEVEL_CONNECT */
    DWORD imp_lvl_ = 3;      /* RPC_C_IMP_LEVEL_IMPERSONATE */
    DWORD caps_ = 0;
public:
    explicit ClientSecurity(tt::IUnknown *owner) : owner_(owner) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return owner_->AddRef(); }
    ULONG WINAPI Release() override { return owner_->Release(); }
    HRESULT WINAPI QueryBlanket(tt::IUnknown *proxy, DWORD *authn_svc, DWORD *authz_svc, WCHAR **princ, DWORD *authn_lvl, DWORD *imp_lvl, void **auth_info, DWORD *caps) override
    {
        if (!proxy) return E_INVALIDARG;
        if ((authn_svc && !tt_mem_writable(authn_svc, sizeof(*authn_svc))) ||
            (authz_svc && !tt_mem_writable(authz_svc, sizeof(*authz_svc))) ||
            (princ && !tt_mem_writable(princ, sizeof(*princ))) ||
            (authn_lvl && !tt_mem_writable(authn_lvl, sizeof(*authn_lvl))) ||
            (imp_lvl && !tt_mem_writable(imp_lvl, sizeof(*imp_lvl))) ||
            (auth_info && !tt_mem_writable(auth_info, sizeof(*auth_info))) ||
            (caps && !tt_mem_writable(caps, sizeof(*caps))))
            return E_POINTER;
        if (authn_svc && !wmi_poke_u32(authn_svc, authn_svc_)) return E_POINTER;
        if (authz_svc && !wmi_poke_u32(authz_svc, authz_svc_)) return E_POINTER;
        if (princ && !tt::com_clear(princ)) return E_POINTER;
        if (authn_lvl && !wmi_poke_u32(authn_lvl, authn_lvl_)) return E_POINTER;
        if (imp_lvl && !wmi_poke_u32(imp_lvl, imp_lvl_)) return E_POINTER;
        if (auth_info && !tt::com_clear(auth_info)) return E_POINTER;
        if (caps && !wmi_poke_u32(caps, caps_)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI SetBlanket(tt::IUnknown *proxy, DWORD authn_svc, DWORD authz_svc, WCHAR *princ, DWORD authn_lvl, DWORD imp_lvl, void *auth_info, DWORD caps) override
    {
        (void)princ; (void)auth_info;
        if (!proxy) return E_INVALIDARG;
        if (authn_svc != 0xFFFFFFFFu) authn_svc_ = authn_svc;
        if (authz_svc != 0xFFFFFFFFu) authz_svc_ = authz_svc;
        if (authn_lvl != 0) authn_lvl_ = authn_lvl;
        if (imp_lvl != 0) imp_lvl_ = imp_lvl;
        if (caps != 0x800u /* EOAC_DEFAULT */) caps_ = caps;
        return S_OK;
    }
    HRESULT WINAPI CopyProxy(tt::IUnknown *proxy, tt::IUnknown **copy) override
    {
        if (!copy || !tt_mem_writable(copy, sizeof(*copy))) return E_INVALIDARG;
        if (!tt::com_clear(copy)) return E_INVALIDARG;
        if (!proxy || !tt_probe_com_iface(proxy, 3, true)) return E_INVALIDARG;
        if (!tt::com_addref_safe(proxy)) return E_INVALIDARG;
        if (!wmi_poke_ptr(copy, proxy)) {
            tt::com_release_safe(proxy);
            return E_INVALIDARG;
        }
        return S_OK;
    }
};

/* ------------------------------------------------------------------ SEH-guarded async sink helpers */

static bool sink_addref_guarded(IWbemObjectSink *sink)
{
    DWORD ex = 0;
    return tt_seh_guard([](void *arg) { tt::AppCall app; ((IWbemObjectSink *)arg)->AddRef(); },
                        sink, nullptr, nullptr, &ex);
}
static void sink_release_guarded(IWbemObjectSink *sink)
{
    DWORD ex = 0;
    tt_seh_guard([](void *arg) { tt::AppCall app; ((IWbemObjectSink *)arg)->Release(); },
                 sink, nullptr, nullptr, &ex);
}
static bool sink_indicate_guarded(IWbemObjectSink *sink, LONG count, IWbemClassObject **objs)
{
    struct Ctx { IWbemObjectSink *s; LONG n; IWbemClassObject **o; } ctx{ sink, count, objs };
    DWORD ex = 0;
    return tt_seh_guard([](void *arg) {
        auto *c = (Ctx *)arg;
        tt::AppCall app;
        c->s->Indicate(c->n, c->o);
    }, &ctx, nullptr, nullptr, &ex);
}
static bool sink_set_status_guarded(IWbemObjectSink *sink, LONG flags, HRESULT hr)
{
    struct Ctx { IWbemObjectSink *s; LONG f; HRESULT hr; } ctx{ sink, flags, hr };
    DWORD ex = 0;
    return tt_seh_guard([](void *arg) {
        auto *c = (Ctx *)arg;
        tt::AppCall app;
        c->s->SetStatus(c->f, c->hr, nullptr, nullptr);
    }, &ctx, nullptr, nullptr, &ex);
}
static HRESULT deliver_status_async(IWbemObjectSink *sink, HRESULT hr)
{
    if (!sink || !tt_probe_com_iface(sink, 5, true)) return WBEM_E_INVALID_PARAMETER;
    if (!sink_addref_guarded(sink)) return S_OK;
    sink_set_status_guarded(sink, WBEM_STATUS_COMPLETE, hr);
    sink_release_guarded(sink);
    return S_OK;
}

/* ------------------------------------------------------------------ IEnumWbemClassObject */

class Enumerator final : public tt::Com<Enumerator, IEnumWbemClassObject> {
    std::vector<object> objs_;
    size_t pos_ = 0;
    HRESULT err_ = S_OK;   /* non-S_OK for deferred semi-sync errors */
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    ClientSecurity sec_{ static_cast<IEnumWbemClassObject *>(this) };
public:
    explicit Enumerator(std::vector<object> o) : objs_(std::move(o)) {}
    explicit Enumerator(HRESULT err) : err_(err) {}
    ~Enumerator() { pthread_mutex_destroy(&lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        const GUID *piid = tt_refiid_ptr(iid);
        HRESULT hr = tt_com_qi_check1(piid, out, &IID_IClientSecurity, false);
        if (hr == S_OK)
            return tt::com_publish(out, static_cast<IClientSecurity *>(&sec_), this);
        if (hr != E_NOINTERFACE) return hr;
        return qi(iid, out, { &IID_IEnumWbemClassObject });
    }
    HRESULT WINAPI Reset() override
    {
        tt::ScopedLock lk2(lock_);
        pos_ = 0;
        lk2.unlock();
        return S_OK;
    }
    HRESULT WINAPI Next(LONG timeout, ULONG count, IWbemClassObject **objs, ULONG *returned) override
    {
        (void)timeout;
        if (!objs || !returned || !tt_mem_writable(returned, sizeof(*returned))) return WBEM_E_INVALID_PARAMETER;
        if (count && !tt_mem_writable(objs, sizeof(IWbemClassObject *))) return WBEM_E_INVALID_PARAMETER;
        if (err_ != S_OK) return wmi_poke_u32(returned, 0) ? err_ : WBEM_E_INVALID_PARAMETER;
        tt::SysvScopedLock lk2(lock_);
        size_t start = pos_;
        size_t left = objs_.size() - pos_;
        size_t take = count < left ? (size_t)count : left;
        pos_ += take;
        lk2.unlock();
        auto rollback_pos = [&]() {
            tt::SysvScopedLock lk3(lock_);
            if (pos_ == start + take) pos_ = start;
            lk3.unlock();
        };
        if (take) {
            size_t arr_bytes = 0;
            if (!tt::checked_mul(take, sizeof(IWbemClassObject *), &arr_bytes) || !tt_mem_writable(objs, arr_bytes)) {
                rollback_pos();
                (void)wmi_poke_u32(returned, 0);
                return WBEM_E_INVALID_PARAMETER;
            }
            std::vector<IWbemClassObject *> staged;
            if (!tt::try_vec_grow(staged, take)) {
                rollback_pos();
                (void)wmi_poke_u32(returned, 0);
                return WBEM_E_OUT_OF_MEMORY;
            }
            for (size_t i = 0; i < take; i++) {
                auto *co = new (std::nothrow) ClassObject(objs_[start + i]);
                if (!co) {
                    for (IWbemClassObject *p : staged) p->Release();
                    rollback_pos();
                    (void)wmi_poke_u32(returned, 0);
                    return WBEM_E_OUT_OF_MEMORY;
                }
                staged.push_back(co);
            }
            bool wrote = tt_mem_writable(objs, arr_bytes) && tt_mem_writable(returned, sizeof(*returned)) &&
                         tt_poke_copy(objs, staged.data(), arr_bytes);
            if (wrote && !wmi_poke_u32(returned, (ULONG)take)) {
                tt_poke_zero(objs, arr_bytes);
                wrote = false;
            }
            if (!wrote) {
                for (IWbemClassObject *p : staged) p->Release();
                rollback_pos();
                (void)wmi_poke_u32(returned, 0);
                return WBEM_E_INVALID_PARAMETER;
            }
        } else {
            if (!wmi_poke_u32(returned, 0)) return WBEM_E_INVALID_PARAMETER;
        }
        return (ULONG)take == count ? S_OK : WBEM_S_FALSE;
    }
    HRESULT WINAPI NextAsync(ULONG count, IWbemObjectSink *sink) override
    {
        if (!sink || !tt_probe_com_iface(sink, 5, true)) return WBEM_E_INVALID_PARAMETER;
        tt::SelfPin<Enumerator> self(this);
        if (!sink_addref_guarded(sink)) return S_OK;
        if (err_ != S_OK) {
            sink_set_status_guarded(sink, WBEM_STATUS_COMPLETE, err_);
            sink_release_guarded(sink);
            return S_OK;
        }
        size_t start = 0, take = 0;
        if (count > 0) {
            tt::SysvScopedLock lk2(lock_);
            start = pos_;
            size_t left = objs_.size() - pos_;
            take = count < left ? (size_t)count : left;
            pos_ += take;
            lk2.unlock();
        }
        ULONG n = 0;
        bool ind_ok = true;
        if (take > 0) {
            std::vector<IWbemClassObject *> batch;
            if (!tt::try_vec_grow(batch, take)) {
                tt::SysvScopedLock lk2(lock_);
                if (pos_ == start + take) pos_ = start;
                lk2.unlock();
                sink_release_guarded(sink);
                return WBEM_E_OUT_OF_MEMORY;
            }
            for (size_t i = 0; i < take; i++) {
                auto *co = new (std::nothrow) ClassObject(objs_[start + i]);
                if (!co) {
                    for (auto *p : batch) p->Release();
                    tt::SysvScopedLock lk2(lock_);
                    if (pos_ == start + take) pos_ = start;
                    lk2.unlock();
                    sink_release_guarded(sink);
                    return WBEM_E_OUT_OF_MEMORY;
                }
                batch.push_back(co);
                n++;
            }
            if (!batch.empty()) {
                ind_ok = sink_indicate_guarded(sink, (LONG)batch.size(), batch.data());
                for (IWbemClassObject *o : batch) o->Release();
            }
        }
        HRESULT done_hr = (n == count) ? S_OK : WBEM_S_FALSE;
        if (ind_ok) sink_set_status_guarded(sink, WBEM_STATUS_COMPLETE, done_hr);
        sink_release_guarded(sink);
        return S_OK;
    }
    HRESULT WINAPI Clone(IEnumWbemClassObject **e) override
    {
        if (!e || !tt_mem_writable(e, sizeof(*e))) return WBEM_E_INVALID_PARAMETER;
        if (!tt::com_clear(e)) return WBEM_E_INVALID_PARAMETER;
        Enumerator *c = err_ != S_OK ? new (std::nothrow) Enumerator(err_) : new (std::nothrow) Enumerator(objs_);
        if (!c) return WBEM_E_OUT_OF_MEMORY;
        tt::SysvScopedLock lk2(lock_);
        c->pos_ = pos_;
        lk2.unlock();
        if (!wmi_poke_ptr(e, static_cast<IEnumWbemClassObject *>(c))) {
            c->Release();
            return WBEM_E_INVALID_PARAMETER;
        }
        return S_OK;
    }
    HRESULT WINAPI Skip(LONG, ULONG count) override
    {
        if (err_ != S_OK) return err_;
        tt::ScopedLock lk2(lock_);
        size_t left = objs_.size() - pos_;
        pos_ += count < left ? count : left;
        lk2.unlock();
        return count <= left ? S_OK : WBEM_S_FALSE;
    }
};

template <class D, class I> class WmiCom : public I {
    LONG refs_ = 1;
public:
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) D::destroy(static_cast<D *>(this));
        return (ULONG)r;
    }
protected:
    HRESULT qi(const GUID &iid, void **out, std::initializer_list<const GUID *> iids)
    {
        const GUID *piid = tt_refiid_ptr(iid);
        HRESULT hr = iids.size() <= 1
            ? tt_com_qi_check1(piid, out, iids.size() ? *iids.begin() : nullptr, true)
            : tt_com_qi_check(piid, out, iids.begin(), iids.size(), true);
        if (hr != S_OK) return hr;
        AddRef();
        return tt_com_qi_publish_ref(out, static_cast<I *>(this), static_cast<I *>(this));
    }
};

class NotifEnumerator final : public WmiCom<NotifEnumerator, IEnumWbemClassObject> {
    struct InternalSink final : IWbemObjectSink {
        NotifEnumerator *owner_;
        explicit InternalSink(NotifEnumerator *o) : owner_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &, void **out) override
        {
            if (out) (void)tt::com_clear(out);
            return E_NOINTERFACE;
        }
        ULONG WINAPI AddRef() override { return 1; }
        ULONG WINAPI Release() override { return 1; }
        HRESULT WINAPI Indicate(LONG n, IWbemClassObject **arr) override
        {
            if (!owner_ || n <= 0 || !arr) return S_OK;
            std::vector<IWbemClassObject *> items;
            if (!tt::try_vec_grow(items, (size_t)n)) return WBEM_E_OUT_OF_MEMORY;
            for (LONG i = 0; i < n; i++) {
                if (!arr[i]) continue;
                IWbemClassObject *copy = nullptr;
                if (SUCCEEDED(arr[i]->Clone(&copy)) && copy) {
                    items.push_back(copy);
                } else {
                    arr[i]->AddRef();
                    items.push_back(arr[i]);
                }
            }
            if (items.empty()) return S_OK;
            std::vector<IWbemClassObject *> drop;
            bool oom = false;
            tt::SysvScopedLock lk2(owner_->lock_);
            if (!owner_->closed_) {
                size_t probe = ((items.size() + 63u) / 64u + 2u) * 512u +
                               ((owner_->queue_.size() + items.size()) / 64u + 16u) * sizeof(void *);
                if (!tt::try_alloc_probe(probe)) {
                    oom = true;
                    drop.swap(items);
                } else {
                    for (IWbemClassObject *o : items) owner_->queue_.push_back(o);
                    pthread_cond_broadcast(&owner_->cv_);
                }
            } else {
                drop.swap(items);
            }
            lk2.unlock();
            for (IWbemClassObject *o : drop) o->Release();
            return oom ? WBEM_E_OUT_OF_MEMORY : S_OK;
        }
        HRESULT WINAPI SetStatus(LONG flags, HRESULT hr, BSTR, IWbemClassObject *) override
        {
            if (owner_ && flags == WBEM_STATUS_COMPLETE) {
                tt::ScopedLock lk2(owner_->lock_);
                owner_->closed_ = true;
                owner_->err_ = hr;
                pthread_cond_broadcast(&owner_->cv_);
                lk2.unlock();
            }
            return S_OK;
        }
    };
    IWbemServices *svc_ = nullptr;
    InternalSink sink_{ this };
    std::deque<IWbemClassObject *> queue_;
    bool closed_ = false;
    HRESULT err_ = S_OK;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv_ = PTHREAD_COND_INITIALIZER;
    ClientSecurity sec_{ static_cast<IEnumWbemClassObject *>(this) };
public:
    explicit NotifEnumerator(IWbemServices *svc) : svc_(svc) { if (svc_) svc_->AddRef(); }
    ~NotifEnumerator()
    {
        pthread_cond_destroy(&cv_);
        pthread_mutex_destroy(&lock_);
    }
    static void destroy(void *p)
    {
        auto *self = static_cast<NotifEnumerator *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::UnwindUndo rearm(self, destroy);
            if (IWbemServices *s = self->svc_) {
                self->svc_ = nullptr;
                tt::CallRefs r;
                r.hold(s, [](void *x) { tt::com_release_safe(static_cast<IWbemServices *>(x)); });
                if (tt_probe_com_iface(s, 7, true)) { tt::AppCall app; s->CancelAsyncCall(&self->sink_); }
            }
            while (!self->queue_.empty()) {
                IWbemClassObject *o = self->queue_.front();
                self->queue_.pop_front();
                if (o) tt::com_release_safe(o);
            }
            rearm.end();
        }
        delete self;
    }
    IWbemObjectSink *sink() { return &sink_; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        const GUID *piid = tt_refiid_ptr(iid);
        HRESULT hr = tt_com_qi_check1(piid, out, &IID_IClientSecurity, false);
        if (hr == S_OK) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IClientSecurity *>(&sec_), static_cast<IEnumWbemClassObject *>(this));
        }
        if (hr != E_NOINTERFACE) return hr;
        return qi(iid, out, { &IID_IEnumWbemClassObject });
    }
    HRESULT WINAPI Reset() override { return WBEM_E_INVALID_OPERATION; }
    HRESULT WINAPI Next(LONG timeout, ULONG count, IWbemClassObject **objs, ULONG *returned) override
    {
        if (!objs || !returned || !tt_mem_writable(returned, sizeof(*returned))) return WBEM_E_INVALID_PARAMETER;
        if (timeout < -1) { (void)wmi_poke_u32(returned, 0); return WBEM_E_INVALID_PARAMETER; }
        if (count == 0) return wmi_poke_u32(returned, 0) ? S_OK : WBEM_E_INVALID_PARAMETER;
        size_t arr_bytes = 0;
        if (!tt::checked_mul((size_t)count, sizeof(IWbemClassObject *), &arr_bytes) || !tt_mem_writable(objs, arr_bytes))
            return WBEM_E_INVALID_PARAMETER;
        if (!wmi_poke_u32(returned, 0)) return WBEM_E_INVALID_PARAMETER;

        std::vector<IWbemClassObject *> taken;
        bool is_closed = false;
        HRESULT fin_err = S_OK;
        {
            tt::SysvScopedLock lk(lock_);
            if (queue_.empty() && !closed_) {
                if (timeout == 0)
                    return WBEM_S_TIMEDOUT;
                if (timeout > 0) {
                    struct timespec now_ts{};
                    clock_gettime(CLOCK_MONOTONIC, &now_ts);
                    int64_t dl_ns = (int64_t)now_ts.tv_sec * 1000000000LL + now_ts.tv_nsec + (int64_t)timeout * 1000000LL;
                    while (queue_.empty() && !closed_ && !tt_process_is_terminating() && !tt_process_only_exiter()) {
                        if (!tt_cond_wait_look(&cv_, &lock_, dl_ns)) break;
                    }
                } else {
                    while (queue_.empty() && !closed_ && !tt_process_is_terminating() && !tt_process_only_exiter())
                        tt_cond_wait_look(&cv_, &lock_);
                }
            }
            size_t avail = std::min<size_t>(queue_.size(), count);
            if (avail) {
                if (!tt::try_vec_grow(taken, avail)) return WBEM_E_OUT_OF_MEMORY;
                for (size_t i = 0; i < avail; i++) {
                    taken.push_back(queue_.front());
                    queue_.pop_front();
                }
            }
            is_closed = closed_;
            fin_err = err_;
        }

        ULONG n = (ULONG)taken.size();
        size_t write_bytes = (size_t)n * sizeof(IWbemClassObject *);
        bool wrote = true;
        if (n > 0) {
            if (!tt_mem_writable(objs, write_bytes) || !tt_mem_writable(returned, sizeof(*returned)) ||
                !tt_poke_copy(objs, taken.data(), write_bytes)) {
                wrote = false;
            } else if (!wmi_poke_u32(returned, n)) {
                tt_poke_zero(objs, write_bytes);
                wrote = false;
            }
        } else {
            if (!wmi_poke_u32(returned, 0)) wrote = false;
        }
        if (!wrote) {
            if (n > 0) {
                bool requeued = false;
                {
                    tt::SysvScopedLock lk(lock_);
                    size_t probe = ((taken.size() + 63u) / 64u + 2u) * 512u +
                                   ((queue_.size() + taken.size()) / 64u + 16u) * sizeof(void *);
                    if (!closed_ && tt::try_alloc_probe(probe)) {
                        for (size_t i = taken.size(); i-- > 0;) queue_.push_front(taken[i]);
                        pthread_cond_broadcast(&cv_);
                        requeued = true;
                    }
                }
                if (!requeued) {
                    for (IWbemClassObject *o : taken) if (o) o->Release();
                }
            }
            (void)wmi_poke_u32(returned, 0);
            return WBEM_E_INVALID_PARAMETER;
        }
        if (n == count) return S_OK;
        if (is_closed) return fin_err != S_OK ? fin_err : WBEM_S_FALSE;
        return WBEM_S_TIMEDOUT;
    }
    HRESULT WINAPI NextAsync(ULONG, IWbemObjectSink *) override { return WBEM_E_INVALID_OPERATION; }
    HRESULT WINAPI Clone(IEnumWbemClassObject **e) override
    {
        if (e) (void)tt::com_clear(e);
        return WBEM_E_INVALID_OPERATION;
    }
    HRESULT WINAPI Skip(LONG timeout, ULONG count) override
    {
        if (count == 0) return S_OK;
        ULONG skipped = 0;
        while (skipped < count) {
            IWbemClassObject *o = nullptr;
            ULONG got = 0;
            HRESULT hr = Next(timeout, 1, &o, &got);
            if (o) o->Release();
            if (got == 0) return hr;
            skipped += got;
        }
        return S_OK;
    }
};

static bool valid_namespace(const std::string &ns)
{
    return ieq(ns, "root") || ieq(ns, "root\\cimv2") || ieq(ns, "root\\default") ||
           ieq(ns, "root\\wmi") || ieq(ns, "root\\SecurityCenter") || ieq(ns, "root\\SecurityCenter2") ||
           ieq(ns, "root\\cimv2\\security\\microsofttpm") || ieq(ns, "root\\standardcimv2") ||
           ieq(ns, "root\\microsoft\\windows\\defender") || ieq(ns, "root\\microsoft\\windows\\storage") ||
           ieq(ns, "root\\microsoft\\windows\\deviceguard");
}

/* ------------------------------------------------------------------ IWbemServices */

class Services;
enum class WmiAsyncJobKind : uint8_t { Query, InstanceEnum, ClassEnum };
struct WmiAsyncJob;
static bool wmi_async_enqueue(WmiAsyncJob *job);
static void wmi_async_drain_com(void);

class Services final : public tt::Com<Services, IWbemServices> {
public:
    struct async_op { IWbemObjectSink *sink; bool cancelled; };
private:
    bool cimv2_;
    std::string ns_;
    pthread_mutex_t async_lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<std::shared_ptr<async_op>> active_ops_;
    std::vector<IWbemObjectSink *> notif_sinks_;
    ClientSecurity sec_{ static_cast<IWbemServices *>(this) };

    HRESULT run_assoc(const query &q, std::vector<object> &out)
    {
        if (!cimv2_) return WBEM_E_INVALID_CLASS;
        std::vector<object> src_all;
        collect(q.cls, src_all);
        if (src_all.size() == 1 && src_all[0].cls.empty()) {
            TT_TRACE("wmi: unknown class %s\n", q.cls.c_str());
            return WBEM_E_INVALID_CLASS;
        }
        std::vector<object> matched;
        for (auto &o : src_all) {
            o.ns = ns_;
            if (matches(o, q.where)) matched.push_back(std::move(o));
        }
        if (matched.empty()) return S_OK;

        auto want = [&](const char *ac, const char *rc) -> bool {
            return (q.assoc_class.empty() || ieq(q.assoc_class, ac)) &&
                   (q.result_class.empty() || ieq(q.result_class, rc));
        };
        auto emit = [&](object &&o) {
            o.ns = ns_;
            std::string rp = make_relpath(o);
            if (!rp.empty()) {
                for (const auto &e : out) if (ieq(make_relpath(e), rp)) return;
            }
            out.push_back(std::move(o));
        };

        if (ieq(q.cls, "Win32_LogicalDisk")) {
            if (want("Win32_LogicalDiskToPartition", "Win32_DiskPartition")) {
                std::vector<object> parts;
                collect("Win32_DiskPartition", parts);
                bool found = false;
                for (auto &p : parts) {
                    const prop *di = find_prop(p, "DiskIndex"), *pi = find_prop(p, "Index");
                    if (di && pi && di->n == 0 && pi->n == 0) { emit(std::move(p)); found = true; break; }
                }
                if (!found && !parts.empty()) emit(std::move(parts[0]));
            }
        } else if (ieq(q.cls, "Win32_DiskPartition")) {
            if (want("Win32_DiskDriveToDiskPartition", "Win32_DiskDrive")) {
                std::vector<object> drives;
                collect("Win32_DiskDrive", drives);
                for (const auto &m : matched) {
                    const prop *di = find_prop(m, "DiskIndex");
                    if (!di) continue;
                    for (const auto &d : drives) {
                        const prop *idx = find_prop(d, "Index");
                        if (idx && idx->n == di->n) { object copy = d; emit(std::move(copy)); }
                    }
                }
            }
            if (want("Win32_LogicalDiskToPartition", "Win32_LogicalDisk")) {
                bool need_c = false;
                for (const auto &m : matched) {
                    const prop *di = find_prop(m, "DiskIndex"), *pi = find_prop(m, "Index");
                    if (di && pi && di->n == 0 && pi->n == 0) { need_c = true; break; }
                }
                if (need_c) {
                    std::vector<object> lds;
                    collect("Win32_LogicalDisk", lds);
                    for (auto &ld : lds) emit(std::move(ld));
                }
            }
        } else if (ieq(q.cls, "Win32_DiskDrive")) {
            if (want("Win32_DiskDriveToDiskPartition", "Win32_DiskPartition")) {
                std::vector<object> parts;
                collect("Win32_DiskPartition", parts);
                for (const auto &m : matched) {
                    const prop *idx = find_prop(m, "Index");
                    if (!idx) continue;
                    for (const auto &p : parts) {
                        const prop *di = find_prop(p, "DiskIndex");
                        if (di && di->n == idx->n) { object copy = p; emit(std::move(copy)); }
                    }
                }
            }
        } else if (ieq(q.cls, "Win32_NetworkAdapter")) {
            if (want("Win32_NetworkAdapterSetting", "Win32_NetworkAdapterConfiguration")) {
                std::vector<object> cfgs;
                collect("Win32_NetworkAdapterConfiguration", cfgs);
                for (const auto &m : matched) {
                    const prop *idx = find_prop(m, "Index");
                    if (!idx) continue;
                    for (const auto &c : cfgs) {
                        const prop *ci = find_prop(c, "Index");
                        if (ci && ci->n == idx->n) { object copy = c; emit(std::move(copy)); }
                    }
                }
            }
        } else if (ieq(q.cls, "Win32_NetworkAdapterConfiguration")) {
            if (want("Win32_NetworkAdapterSetting", "Win32_NetworkAdapter")) {
                std::vector<object> nics;
                collect("Win32_NetworkAdapter", nics);
                for (const auto &m : matched) {
                    const prop *idx = find_prop(m, "Index");
                    if (!idx) continue;
                    for (const auto &n : nics) {
                        const prop *ni = find_prop(n, "Index");
                        if (ni && ni->n == idx->n) { object copy = n; emit(std::move(copy)); }
                    }
                }
            }
        }
        return S_OK;
    }
    HRESULT run_refs(const query &q, std::vector<object> &out)
    {
        if (!cimv2_) return WBEM_E_INVALID_CLASS;
        std::vector<object> src_all;
        collect(q.cls, src_all);
        if (src_all.size() == 1 && src_all[0].cls.empty()) {
            TT_TRACE("wmi: unknown class %s\n", q.cls.c_str());
            return WBEM_E_INVALID_CLASS;
        }
        std::vector<std::string> ref_paths;
        for (auto &o : src_all) {
            o.ns = ns_;
            if (matches(o, q.where))
                ref_paths.push_back("\\\\" + hostname_upper() + "\\root\\cimv2:" + make_relpath(o));
        }
        if (ref_paths.empty()) return S_OK;
        static const char *const kAssocClasses[] = {
            "Win32_DiskDriveToDiskPartition",
            "Win32_LogicalDiskToPartition",
            "Win32_NetworkAdapterSetting",
        };
        for (const char *ac : kAssocClasses) {
            if (!q.result_class.empty() && !ieq(q.result_class, ac)) continue;
            std::vector<object> assocs;
            collect(ac, assocs);
            for (auto &a : assocs) {
                bool hit = false;
                for (const prop &p : a.props) {
                    if (p.cim != CIM_REFERENCE || p.null) continue;
                    if (!q.role.empty() && !ieq(q.role, p.name)) continue;
                    for (const auto &rp : ref_paths) {
                        if (ieq(p.s, rp)) { hit = true; break; }
                    }
                    if (hit) break;
                }
                if (hit) {
                    a.ns = ns_;
                    out.push_back(std::move(a));
                }
            }
        }
        return S_OK;
    }
    static bool expr_mentions_prop(const expr *root, const char *name)
    {
        if (!root) return false;
        std::vector<const expr *> st;
        st.push_back(root);
        while (!st.empty()) {
            const expr *e = st.back(); st.pop_back();
            if (e->kind == expr::E_CMP) {
                if (ieq(e->prop, name)) return true;
            } else {
                if (e->lhs) st.push_back(e->lhs.get());
                if (e->rhs) st.push_back(e->rhs.get());
            }
        }
        return false;
    }
    static bool expr_extract_pid_eq(const expr *e, uint32_t *pid_out)
    {
        if (!e) return false;
        if (e->kind == expr::E_CMP) {
            if (e->op == "=" && (ieq(e->prop, "ProcessId") || ieq(e->prop, "Handle")) && !e->value.empty()) {
                char *end = nullptr;
                errno = 0;
                unsigned long long v = strtoull(e->value.c_str(), &end, 10);
                if (errno == 0 && end && *end == '\0' && v <= UINT32_MAX) {
                    *pid_out = (uint32_t)v;
                    return true;
                }
            }
            return false;
        }
        if (e->kind == expr::E_AND)
            return expr_extract_pid_eq(e->lhs.get(), pid_out) || expr_extract_pid_eq(e->rhs.get(), pid_out);
        return false;
    }
    static CollectHint build_collect_hint(const query &q, bool check_keys)
    {
        CollectHint h;
        if (!q.props.empty()) {
            auto wants = [&](const char *name) {
                for (const auto &p : q.props) if (ieq(p, name)) return true;
                return expr_mentions_prop(q.where.get(), name);
            };
            h.need_proc_threads = wants("ThreadCount") || wants("HandleCount");
            h.need_proc_ctime = wants("CreationDate");
            h.need_os_num_procs = wants("NumberOfProcesses");
            h.need_os_mem = wants("TotalVisibleMemorySize") || wants("FreePhysicalMemory") ||
                            wants("TotalVirtualMemorySize") || wants("FreeVirtualMemory");
        }
        if (!check_keys && ieq(q.cls, "Win32_Process"))
            h.has_pid_filter = expr_extract_pid_eq(q.where.get(), &h.pid_filter);
        return h;
    }
    HRESULT run_objects(const query &q, std::vector<object> &out, bool check_keys = false)
    {
        if (q.is_assoc) return run_assoc(q, out);
        if (q.is_refs) return run_refs(q, out);
        std::vector<object> all;
        if (ieq(q.cls, "__SystemSecurity")) {
            object o;
            o.cls = "__SystemSecurity";
            o.genus = WBEM_GENUS_INSTANCE;
            all.push_back(std::move(o));
        } else if (cimv2_) {
            CollectHint hint = build_collect_hint(q, check_keys);
            collect(q.cls, all, &hint);
        } else if (ieq(ns_, "root\\SecurityCenter") || ieq(ns_, "root\\SecurityCenter2")) {
            if (!ieq(q.cls, "AntiVirusProduct") && !ieq(q.cls, "FirewallProduct") && !ieq(q.cls, "AntiSpywareProduct"))
                return WBEM_E_INVALID_CLASS;
        } else if (ieq(ns_, "root\\wmi")) {
            if (!collect_wmi_ns(q.cls, all))
                return WBEM_E_INVALID_CLASS;
        } else if (ieq(ns_, "root\\cimv2\\security\\microsofttpm")) {
            if (!collect_tpm_ns(q.cls, all))
                return WBEM_E_INVALID_CLASS;
        } else if (ieq(ns_, "root\\standardcimv2")) {
            if (!ieq(q.cls, "MSFT_NetAdapter") && !ieq(q.cls, "MSFT_NetIPAddress") &&
                !ieq(q.cls, "MSFT_NetIPInterface") && !ieq(q.cls, "MSFT_NetRoute"))
                return WBEM_E_INVALID_CLASS;
        } else if (ieq(ns_, "root\\microsoft\\windows\\defender")) {
            if (!ieq(q.cls, "MSFT_MpComputerStatus") && !ieq(q.cls, "MSFT_MpPreference"))
                return WBEM_E_INVALID_CLASS;
        } else if (ieq(ns_, "root\\default")) {
            if (ieq(q.cls, "StdRegProv")) {
                object o;
                o.cls = "StdRegProv";
                o.genus = WBEM_GENUS_CLASS;
                all.push_back(std::move(o));
            } else if (ieq(q.cls, "SystemRestore")) {
                object o;
                o.cls = "SystemRestore";
                o.genus = WBEM_GENUS_CLASS;
                add_null(o, "CreationTime", CIM_STRING);
                add_null(o, "Description", CIM_STRING);
                add_null(o, "EventType", CIM_UINT32);
                add_null(o, "RestorePointType", CIM_UINT32);
                add_null(o, "SequenceNumber", CIM_UINT32);
                all.push_back(std::move(o));
            } else {
                return WBEM_E_INVALID_CLASS;
            }
        } else if (ieq(ns_, "root\\microsoft\\windows\\storage")) {
            if (!collect_storage_ns(q.cls, all))
                return WBEM_E_INVALID_CLASS;
        } else if (ieq(ns_, "root\\microsoft\\windows\\deviceguard")) {
            if (!collect_deviceguard_ns(q.cls, all))
                return WBEM_E_INVALID_CLASS;
        } else {
            return WBEM_E_INVALID_CLASS;
        }
        if (all.size() == 1 && all[0].cls.empty()) { TT_TRACE("wmi: unknown class %s\n", q.cls.c_str()); return WBEM_E_INVALID_CLASS; }
        if (const char *bad = check_keys ? unknown_where_prop(q.where.get(), all) : nullptr) { TT_TRACE("wmi: %s has no property %s\n", q.cls.c_str(), bad); return WBEM_E_INVALID_QUERY; }
        for (auto &o : all) {
            o.ns = ns_;
            if (!matches(o, q.where)) continue;
            if (!q.props.empty()) {   /* projected SELECT: keep class schema properties with unselected ones set to VT_NULL (Windows WMI parity) */
                auto is_selected = [&](const std::string &name) {
                    for (const auto &sel : q.props) if (ieq(sel, name)) return true;
                    return false;
                };
                if (is_selected("__RELPATH") || is_selected("__PATH"))
                    o.relpath_override = make_relpath(o);
                if (!is_selected("__NAMESPACE") && !is_selected("__PATH"))
                    o.ns.clear();
                if (!is_selected("__SERVER") && !is_selected("__PATH"))
                    o.null_server = true;
                for (prop &p : o.props) if (!is_selected(p.name)) set_null(p);
                for (const auto &n : q.props) {
                    if (n.size() >= 2 && n[0] == '_' && n[1] == '_') continue;   /* system properties are synthesized on Get() */
                    if (!find_prop(o, n)) add_null(o, n.c_str());
                }
            }
            out.push_back(std::move(o));
        }
        return S_OK;
    }
    HRESULT run(const query &q, LONG flags, IEnumWbemClassObject **e)
    {
        if (!e || !tt_mem_writable(e, sizeof(*e))) return WBEM_E_INVALID_PARAMETER;
        std::vector<object> out;
        HRESULT hr = run_objects(q, out);
        Enumerator *en = nullptr;
        if (hr != S_OK) {
            if (flags & WBEM_FLAG_RETURN_IMMEDIATELY) {
                en = new (std::nothrow) Enumerator(hr);
                if (!en) return WBEM_E_OUT_OF_MEMORY;
                if (!wmi_poke_ptr(e, static_cast<IEnumWbemClassObject *>(en))) { en->Release(); return WBEM_E_INVALID_PARAMETER; }
                return S_OK;
            }
            return hr;
        }
        en = new (std::nothrow) Enumerator(std::move(out));
        if (!en) return WBEM_E_OUT_OF_MEMORY;
        if (!wmi_poke_ptr(e, static_cast<IEnumWbemClassObject *>(en))) { en->Release(); return WBEM_E_INVALID_PARAMETER; }
        return S_OK;
    }
    HRESULT resolve_object_path(BSTR path, ClassObject **out_obj)
    {
        *out_obj = nullptr;
        std::string p = u8(path);
        /* skip optional \\server\ or //server/ prefix before scanning for namespace ':' */
        size_t scan = 0;
        if (p.size() >= 2 && ((p[0] == '\\' && p[1] == '\\') || (p[0] == '/' && p[1] == '/'))) {
            size_t s = p.find_first_of("\\/", 2);
            if (s == std::string::npos) return WBEM_E_INVALID_OBJECT_PATH;
            scan = s + 1;
        }
        size_t colon = std::string::npos;
        for (size_t i = scan; i < p.size(); i++) {
            char c = p[i];
            if (c == ':') { colon = i; break; }
            if (c == '.' || c == '=' || c == '"' || c == '\'') break;
        }
        if (colon != std::string::npos) {
            std::string ns = p.substr(scan, colon - scan);
            for (char &c : ns) if (c == '/') c = '\\';
            if (!valid_namespace(ns)) return WBEM_E_INVALID_NAMESPACE;
            p = p.substr(colon + 1);
        } else if (scan > 0) return WBEM_E_INVALID_OBJECT_PATH;
        if (p.empty()) return WBEM_E_INVALID_OBJECT_PATH;

        size_t sep = p.find_first_of(".=");
        query q; q.cls = p.substr(0, sep);
        if (q.cls.empty()) return WBEM_E_INVALID_OBJECT_PATH;
        for (unsigned char ch : q.cls) {
            if (!isalnum(ch) && ch != '_') return WBEM_E_INVALID_OBJECT_PATH;
        }

        auto parse_val = [](const std::string &s, size_t &vp, bool allow_comma, std::string &out) -> bool {
            while (vp < s.size() && isspace((unsigned char)s[vp])) vp++;
            if (vp >= s.size()) return false;
            out.clear();
            if (s[vp] == '"' || s[vp] == '\'') {
                char qc = s[vp++];
                while (vp < s.size() && s[vp] != qc) {
                    if (s[vp] == '\\' && vp + 1 < s.size()) vp++;
                    out += s[vp++];
                }
                if (vp >= s.size() || s[vp] != qc) return false;
                vp++;
            } else {
                size_t start = vp;
                while (vp < s.size() && (!allow_comma || s[vp] != ',') && !isspace((unsigned char)s[vp])) vp++;
                if (vp == start) return false;
                out = s.substr(start, vp - start);
            }
            while (vp < s.size() && isspace((unsigned char)s[vp])) vp++;
            return true;
        };

        bool implied_unknown_key = false;
        if (sep != std::string::npos) {
            if (p[sep] == '=') {
                size_t vp = sep + 1;
                while (vp < p.size() && isspace((unsigned char)p[vp])) vp++;
                if (vp >= p.size()) return WBEM_E_INVALID_OBJECT_PATH;
                if (p[vp] == '@') {
                    vp++;
                    while (vp < p.size() && isspace((unsigned char)p[vp])) vp++;
                    if (vp != p.size()) return WBEM_E_INVALID_OBJECT_PATH;
                } else {
                    std::string val;
                    if (!parse_val(p, vp, false, val) || vp != p.size()) return WBEM_E_INVALID_OBJECT_PATH;
                    const char *kp = primary_key_prop(q.cls);
                    if (kp) { if (!add_where_eq(q.where, kp, val, true)) return WBEM_E_OUT_OF_MEMORY; }
                    else implied_unknown_key = true;
                }
            } else {
                std::string rest = p.substr(sep + 1);
                if (rest.empty()) return WBEM_E_INVALID_OBJECT_PATH;
                size_t pos = 0;
                while (pos < rest.size()) {
                    while (pos < rest.size() && isspace((unsigned char)rest[pos])) pos++;
                    size_t eq = rest.find('=', pos);
                    if (eq == std::string::npos) return WBEM_E_INVALID_OBJECT_PATH;
                    std::string k = rest.substr(pos, eq - pos);
                    while (!k.empty() && isspace((unsigned char)k.back())) k.pop_back();
                    if (k.empty()) return WBEM_E_INVALID_OBJECT_PATH;
                    size_t vp = eq + 1;
                    std::string unesc;
                    if (!parse_val(rest, vp, true, unesc)) return WBEM_E_INVALID_OBJECT_PATH;
                    if (!add_where_eq(q.where, k, unesc, true)) return WBEM_E_OUT_OF_MEMORY;
                    if (vp < rest.size()) {
                        if (rest[vp] != ',') return WBEM_E_INVALID_OBJECT_PATH;
                        vp++;
                        while (vp < rest.size() && isspace((unsigned char)rest[vp])) vp++;
                        if (vp >= rest.size()) return WBEM_E_INVALID_OBJECT_PATH;
                    }
                    pos = vp;
                }
            }
        }
        std::vector<object> objs;
        HRESULT hr = run_objects(q, objs, true);
        if (hr == WBEM_E_INVALID_CLASS) return WBEM_E_NOT_FOUND;
        if (hr == WBEM_E_INVALID_QUERY) return WBEM_E_INVALID_OBJECT_PATH;   /* a key the class does not have */
        if (hr != S_OK) return hr;
        if (implied_unknown_key) return WBEM_E_INVALID_OBJECT_PATH;
        if (objs.empty()) {
            if (sep != std::string::npos) return WBEM_E_NOT_FOUND;
            const char *const *list = nullptr;
            size_t count = 0;
            ns_class_list(list, count);
            const char *canon = q.cls.c_str();
            for (size_t i = 0; i < count; i++)
                if (ieq(list[i], q.cls)) { canon = list[i]; break; }
            auto *co = new (std::nothrow) ClassObject(make_class_def(canon));
            if (!co) return WBEM_E_OUT_OF_MEMORY;
            *out_obj = co;
            return S_OK;
        }
        if (sep == std::string::npos) {   /* the class definition: no instance values */
            objs[0].genus = WBEM_GENUS_CLASS;
            for (prop &pr : objs[0].props) set_null(pr);
        }
        auto *co = new (std::nothrow) ClassObject(std::move(objs[0]));
        if (!co) return WBEM_E_OUT_OF_MEMORY;
        *out_obj = co;
        return S_OK;
    }
public:
    static bool is_op_cancelled(const std::shared_ptr<async_op> &op)
    {
        return __atomic_load_n(&op->cancelled, __ATOMIC_ACQUIRE);
    }
    void unlink_async_op(const std::shared_ptr<async_op> &op)
    {
        tt::SysvScopedLock lk2(async_lock_);
        for (auto it = active_ops_.begin(); it != active_ops_.end(); ++it)
            if (*it == op) { active_ops_.erase(it); break; }
        lk2.unlock();
    }
    void unlink_async_op_plain(const std::shared_ptr<async_op> &op)
    {
        tt::PlainLock lk2(async_lock_);
        for (auto it = active_ops_.begin(); it != active_ops_.end(); ++it)
            if (*it == op) { active_ops_.erase(it); break; }
        lk2.unlock();
    }
    void deliver_async_op(IWbemObjectSink *sink, LONG flags, HRESULT query_hr, std::vector<object> &&objs,
                          const std::shared_ptr<async_op> &op, bool &op_unlinked)
    {
        struct DeliverCtx {
            IWbemObjectSink *sink;
            LONG flags;
            HRESULT query_hr;
            HRESULT final_hr;
            std::vector<object> *objs;
            const std::shared_ptr<async_op> *op;
            IWbemClassObject *cur;
        } ctx{ sink, flags, query_hr, query_hr, &objs, &op, nullptr };
        DWORD ex = 0;
        bool ok = tt_seh_guard([](void *arg) {
            DeliverCtx *c = (DeliverCtx *)arg;
            if (is_op_cancelled(*c->op)) {
                c->final_hr = WBEM_E_CALL_CANCELLED;
                return;
            }
            if (SUCCEEDED(c->query_hr)) {
                if (c->flags & WBEM_FLAG_SEND_STATUS) {
                    tt::AppCall app;
                    c->sink->SetStatus(WBEM_STATUS_PROGRESS, 0, nullptr, nullptr);
                }
                for (size_t i = 0; i < c->objs->size(); i++) {
                    if (is_op_cancelled(*c->op)) { c->final_hr = WBEM_E_CALL_CANCELLED; break; }
                    c->cur = new (std::nothrow) ClassObject(std::move((*c->objs)[i]));
                    if (!c->cur) { c->final_hr = WBEM_E_OUT_OF_MEMORY; break; }
                    IWbemClassObject *o = c->cur;
                    { tt::AppCall app; c->sink->Indicate(1, &o); }
                    c->cur->Release();
                    c->cur = nullptr;
                }
                if (is_op_cancelled(*c->op)) c->final_hr = WBEM_E_CALL_CANCELLED;
            }
        }, &ctx, nullptr, nullptr, &ex);
        if (ctx.cur) { ctx.cur->Release(); ctx.cur = nullptr; }
        unlink_async_op(op);
        __atomic_store_n(&op_unlinked, true, __ATOMIC_RELEASE);

        if (ok && !tt_process_is_terminating()) {
            struct StatusCtx { IWbemObjectSink *sink; HRESULT hr; } sctx{ sink, ctx.final_hr };
            tt_seh_guard([](void *arg) {
                StatusCtx *s = (StatusCtx *)arg;
                tt::AppCall app;
                s->sink->SetStatus(WBEM_STATUS_COMPLETE, s->hr, nullptr, nullptr);
            }, &sctx, nullptr, nullptr, &ex);
        }
    }
    void run_async_payload(WmiAsyncJobKind kind, const std::string &text, bool query_valid,
                           LONG flags, IWbemObjectSink *sink, const std::shared_ptr<async_op> &op,
                           bool &op_unlinked)
    {
        std::vector<object> objs;
        HRESULT hr = S_OK;
        if (is_op_cancelled(op)) {
            hr = WBEM_E_CALL_CANCELLED;
        } else if (kind == WmiAsyncJobKind::ClassEnum) {
            hr = collect_class_defs(text, flags, objs);
        } else if (kind == WmiAsyncJobKind::InstanceEnum) {
            query q;
            q.cls = text;
            hr = run_objects(q, objs);
        } else {
            if (!query_valid) {
                hr = WBEM_E_INVALID_QUERY;
            } else {
                query q = parse_wql(text);
                hr = q.ok ? run_objects(q, objs) : WBEM_E_INVALID_QUERY;
            }
        }
        deliver_async_op(sink, flags, hr, std::move(objs), op, op_unlinked);
    }
private:
    HRESULT queue_async(WmiAsyncJobKind kind, std::string &&text, bool query_valid, LONG flags, IWbemObjectSink *sink);
public:
    explicit Services(bool cimv2, std::string ns = "ROOT\\CIMV2") : cimv2_(cimv2), ns_(std::move(ns)) {}
    ~Services()
    {
        std::vector<IWbemObjectSink *> rem;
        if (tt_unwind_ending) {
            tt::PlainLock lk2(async_lock_);
            rem.swap(notif_sinks_);
            lk2.unlock();
        } else {
            tt::SysvScopedLock lk2(async_lock_);
            rem.swap(notif_sinks_);
            lk2.unlock();
            for (IWbemObjectSink *s : rem) {
                if (tt_probe_com_iface(s, 3, true)) sink_release_guarded(s);
            }
        }
        pthread_mutex_destroy(&async_lock_);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        const GUID *piid = tt_refiid_ptr(iid);
        HRESULT hr = tt_com_qi_check1(piid, out, &IID_IClientSecurity, false);
        if (hr == S_OK)
            return tt::com_publish(out, static_cast<IClientSecurity *>(&sec_), this);
        if (hr != E_NOINTERFACE) return hr;
        return qi(iid, out, { &IID_IWbemServices });
    }
    HRESULT WINAPI OpenNamespace(BSTR ns, LONG flags, IWbemContext *, IWbemServices **out, IWbemCallResult **res) override
    {
        if (res && !tt_mem_writable(res, sizeof(*res))) return WBEM_E_INVALID_PARAMETER;
        if (out && !tt_mem_writable(out, sizeof(*out))) return WBEM_E_INVALID_PARAMETER;
        if (res && !tt::com_clear(res)) return WBEM_E_INVALID_PARAMETER;
        if (out && !tt::com_clear(out)) return WBEM_E_INVALID_PARAMETER;
        bool semisync = (flags & WBEM_FLAG_RETURN_IMMEDIATELY) != 0 && res != nullptr;
        std::string n;
        if ((!semisync && !out) || !ClassObject::probe_wstr(ns, n, false)) return WBEM_E_INVALID_PARAMETER;
        for (char &c : n) if (c == '/') c = '\\';
        size_t lead = n.find_first_not_of('\\');
        if (lead == std::string::npos) n.clear();
        else if (lead) n.erase(0, lead);
        while (!n.empty() && n.back() == '\\') n.pop_back();
        if (n.empty()) return WBEM_E_INVALID_PARAMETER;
        std::string full = n;
        bool has_root = ieq(n, "root") || (n.size() > 5 && ieq(n.substr(0, 5), "root\\"));
        if (!has_root && !ns_.empty()) full = ns_ + "\\" + n;
        bool c2 = ieq(full, "root\\cimv2");
        if (!valid_namespace(full)) {
            if (semisync) {
                CallResult *cr = new (std::nothrow) CallResult(WBEM_E_INVALID_NAMESPACE, nullptr, nullptr);
                if (!cr) return WBEM_E_OUT_OF_MEMORY;
                if (!wmi_poke_ptr(res, static_cast<IWbemCallResult *>(cr))) { cr->Release(); return WBEM_E_INVALID_PARAMETER; }
                return S_OK;
            }
            return WBEM_E_INVALID_NAMESPACE;
        }
        Services *s = new (std::nothrow) Services(c2, c2 ? "ROOT\\CIMV2" : full);
        if (!s) return WBEM_E_OUT_OF_MEMORY;
        if (semisync) {
            CallResult *cr = new (std::nothrow) CallResult(S_OK, nullptr, s);
            s->Release();
            if (!cr) return WBEM_E_OUT_OF_MEMORY;
            if (!wmi_poke_ptr(res, static_cast<IWbemCallResult *>(cr))) { cr->Release(); return WBEM_E_INVALID_PARAMETER; }
        } else {
            if (!wmi_poke_ptr(out, static_cast<IWbemServices *>(s))) { s->Release(); return WBEM_E_INVALID_PARAMETER; }
        }
        return S_OK;
    }
    HRESULT WINAPI CancelAsyncCall(IWbemObjectSink *sink) override
    {
        if (!sink) return WBEM_E_INVALID_PARAMETER;
        std::vector<IWbemObjectSink *> to_rel;
        tt::SysvScopedLock lk2(async_lock_);
        for (const auto &op : active_ops_) if (op->sink == sink) __atomic_store_n(&op->cancelled, true, __ATOMIC_RELEASE);
        size_t matches = 0;
        for (IWbemObjectSink *s : notif_sinks_) if (s == sink) matches++;
        if (matches) {
            if (!tt::try_vec_grow(to_rel, matches)) { lk2.unlock(); return WBEM_E_OUT_OF_MEMORY; }
            for (auto it = notif_sinks_.begin(); it != notif_sinks_.end(); ) {
                if (*it == sink) { to_rel.push_back(*it); it = notif_sinks_.erase(it); }
                else ++it;
            }
        }
        lk2.unlock();
        for (IWbemObjectSink *s : to_rel) {
            if (tt_probe_com_iface(s, 3, true)) sink_release_guarded(s);
        }
        wmi_async_drain_com();
        return S_OK;
    }
    HRESULT WINAPI QueryObjectSink(LONG, IWbemObjectSink **s) override
    {
        if (s && !tt::com_clear(s)) return WBEM_E_INVALID_PARAMETER;
        return WBEM_E_NOT_SUPPORTED;
    }
    HRESULT WINAPI GetObject(BSTR path, LONG flags, IWbemContext *, IWbemClassObject **obj, IWbemCallResult **res) override
    {
        if (res && !tt_mem_writable(res, sizeof(*res))) return WBEM_E_INVALID_PARAMETER;
        if (obj && !tt_mem_writable(obj, sizeof(*obj))) return WBEM_E_INVALID_PARAMETER;
        if (res && !tt::com_clear(res)) return WBEM_E_INVALID_PARAMETER;
        if (obj && !tt::com_clear(obj)) return WBEM_E_INVALID_PARAMETER;
        bool semisync = (flags & WBEM_FLAG_RETURN_IMMEDIATELY) != 0 && res != nullptr;
        if (!semisync && !obj) return WBEM_E_INVALID_PARAMETER;
        size_t plen = 0;
        if (path && !tt_peek_len(path, &plen)) return WBEM_E_INVALID_PARAMETER;
        tt_set_last_error(0);
        ClassObject *co = nullptr;
        HRESULT hr;
        if (!path || !plen) {
            object blank;
            blank.genus = WBEM_GENUS_CLASS;
            co = new (std::nothrow) ClassObject(std::move(blank));
            hr = co ? S_OK : WBEM_E_OUT_OF_MEMORY;
        } else {
            hr = resolve_object_path(path, &co);
        }
        if (semisync) {
            CallResult *cr = new (std::nothrow) CallResult(hr, co, nullptr, (SUCCEEDED(hr) && path) ? u16(u8(path)) : std::u16string{});
            if (co) co->Release();
            if (!cr) return WBEM_E_OUT_OF_MEMORY;
            if (!wmi_poke_ptr(res, static_cast<IWbemCallResult *>(cr))) { cr->Release(); return WBEM_E_INVALID_PARAMETER; }
            return S_OK;
        }
        if (hr == S_OK && obj) {
            if (!wmi_poke_ptr(obj, static_cast<IWbemClassObject *>(co))) {
                if (co) co->Release();
                return WBEM_E_INVALID_PARAMETER;
            }
        } else if (co) {
            co->Release();
        }
        return hr;
    }
    HRESULT WINAPI GetObjectAsync(BSTR path, LONG flags, IWbemContext *, IWbemObjectSink *sink) override
    {
        size_t plen = 0;
        if (!sink || !tt_probe_com_iface(sink, 5, true)) return WBEM_E_INVALID_PARAMETER;
        if (path && !tt_peek_len(path, &plen)) return WBEM_E_INVALID_PARAMETER;
        tt::SelfPin<Services> self(this);
        ClassObject *co = nullptr;
        HRESULT hr;
        if (!path || !plen) {
            object blank;
            blank.genus = WBEM_GENUS_CLASS;
            co = new (std::nothrow) ClassObject(std::move(blank));
            hr = co ? S_OK : WBEM_E_OUT_OF_MEMORY;
        } else {
            hr = resolve_object_path(path, &co);
        }
        if (!sink_addref_guarded(sink)) { if (co) co->Release(); return S_OK; }
        auto op = tt::try_make_shared<async_op>(async_op{ sink, false });
        if (!op) { if (co) co->Release(); sink_release_guarded(sink); return WBEM_E_OUT_OF_MEMORY; }
        tt::SysvScopedLock lk2(async_lock_);
        if (!tt::try_vec_grow(active_ops_, active_ops_.size() + 1)) {
            lk2.unlock();
            if (co) co->Release();
            sink_release_guarded(sink);
            return WBEM_E_OUT_OF_MEMORY;
        }
        active_ops_.push_back(op);
        lk2.unlock();
        struct ObjCtx {
            Services *svc;
            IWbemObjectSink *sink;
            LONG flags;
            HRESULT hr;
            HRESULT final_hr;
            ClassObject *co;
            std::shared_ptr<async_op> *op;
        } ctx{ this, sink, flags, hr, hr, co, &op };
        DWORD ex = 0;
        bool ok = tt_seh_guard([](void *arg) {
            ObjCtx *c = (ObjCtx *)arg;
            if (SUCCEEDED(c->hr)) {
                if (c->flags & WBEM_FLAG_SEND_STATUS) {
                    tt::AppCall app;
                    c->sink->SetStatus(WBEM_STATUS_PROGRESS, 0, nullptr, nullptr);
                }
                tt::SysvScopedLock lk3(c->svc->async_lock_);
                bool cancelled = (*c->op)->cancelled;
                lk3.unlock();
                if (cancelled) {
                    c->final_hr = WBEM_E_CALL_CANCELLED;
                } else if (c->co) {
                    IWbemClassObject *o = c->co;
                    { tt::AppCall app; c->sink->Indicate(1, &o); }
                    tt::SysvScopedLock lk4(c->svc->async_lock_);
                    if ((*c->op)->cancelled) c->final_hr = WBEM_E_CALL_CANCELLED;
                    lk4.unlock();
                }
            }
        }, &ctx, nullptr, nullptr, &ex);
        if (co) co->Release();
        unlink_async_op(op);
        if (ok) {
            struct StatusCtx { IWbemObjectSink *sink; HRESULT hr; } sctx{ sink, ctx.final_hr };
            tt_seh_guard([](void *arg) {
                StatusCtx *s = (StatusCtx *)arg;
                tt::AppCall app;
                s->sink->SetStatus(WBEM_STATUS_COMPLETE, s->hr, nullptr, nullptr);
            }, &sctx, nullptr, nullptr, &ex);
        }
        tt_seh_guard([](void *arg) {
            tt::AppCall app;
            ((IWbemObjectSink *)arg)->Release();
        }, sink, nullptr, nullptr, &ex);
        return S_OK;
    }
    HRESULT WINAPI PutClass(IWbemClassObject *, LONG flags, IWbemContext *, IWbemCallResult **res) override
    {
        if (res && !tt_mem_writable(res, sizeof(*res))) return WBEM_E_INVALID_PARAMETER;
        if (res && (flags & WBEM_FLAG_RETURN_IMMEDIATELY)) {
            CallResult *cr = new (std::nothrow) CallResult(WBEM_E_ACCESS_DENIED, nullptr, nullptr);
            if (!cr) return WBEM_E_OUT_OF_MEMORY;
            if (!wmi_poke_ptr(res, static_cast<IWbemCallResult *>(cr))) { cr->Release(); return WBEM_E_INVALID_PARAMETER; }
            return S_OK;
        }
        if (res && !tt::com_clear(res)) return WBEM_E_INVALID_PARAMETER;
        return WBEM_E_ACCESS_DENIED;
    }
    HRESULT WINAPI PutClassAsync(IWbemClassObject *, LONG, IWbemContext *, IWbemObjectSink *sink) override
    {
        return deliver_status_async(sink, WBEM_E_ACCESS_DENIED);
    }
    HRESULT WINAPI DeleteClass(BSTR, LONG flags, IWbemContext *, IWbemCallResult **res) override
    {
        if (res && !tt_mem_writable(res, sizeof(*res))) return WBEM_E_INVALID_PARAMETER;
        if (res && (flags & WBEM_FLAG_RETURN_IMMEDIATELY)) {
            CallResult *cr = new (std::nothrow) CallResult(WBEM_E_ACCESS_DENIED, nullptr, nullptr);
            if (!cr) return WBEM_E_OUT_OF_MEMORY;
            if (!wmi_poke_ptr(res, static_cast<IWbemCallResult *>(cr))) { cr->Release(); return WBEM_E_INVALID_PARAMETER; }
            return S_OK;
        }
        if (res && !tt::com_clear(res)) return WBEM_E_INVALID_PARAMETER;
        return WBEM_E_ACCESS_DENIED;
    }
    HRESULT WINAPI DeleteClassAsync(BSTR, LONG, IWbemContext *, IWbemObjectSink *sink) override
    {
        return deliver_status_async(sink, WBEM_E_ACCESS_DENIED);
    }
    void ns_class_list(const char *const *&list, size_t &count) const
    {
        static const char *const kCimv2Classes[] = {
            "__SystemSecurity",
            "CIM_ManagedSystemElement", "CIM_LogicalElement", "CIM_LogicalDevice",
            "CIM_OperatingSystem", "CIM_Processor", "CIM_System", "CIM_ComputerSystem",
            "CIM_UnitaryComputerSystem", "CIM_Process", "CIM_StorageExtent", "CIM_LogicalDisk",
            "Win32_Processor", "Win32_BaseBoard", "Win32_BIOS", "Win32_ComputerSystemProduct",
            "Win32_ComputerSystem", "Win32_OperatingSystem", "Win32_DiskDrive", "Win32_PhysicalMedia",
            "Win32_LogicalDisk", "Win32_NetworkAdapter", "Win32_NetworkAdapterConfiguration",
            "Win32_IP4RouteTable", "Win32_VideoController", "Win32_SoundDevice", "Win32_PhysicalMemory",
            "Win32_PhysicalMemoryArray", "Win32_SystemEnclosure", "Win32_PointingDevice", "Win32_Keyboard",
            "Win32_DesktopMonitor", "Win32_DiskPartition", "Win32_Volume", "Win32_MotherboardDevice",
            "Win32_USBController", "Win32_USBHub", "Win32_PnPEntity", "Win32_Printer", "Win32_Bus",
            "Win32_Process", "Win32_Service", "Win32_SystemDriver", "Win32_PageFileUsage",
            "Win32_WinSAT", "Win32_PerfFormattedData_PerfOS_Processor", "Win32_PerfFormattedData_PerfOS_Memory",
            "Win32_InstalledWin32Program", "Win32_InstalledStoreProgram", "Win32_Product",
            "Win32_DiskDriveToDiskPartition", "Win32_LogicalDiskToPartition", "Win32_NetworkAdapterSetting",
        };
        static const char *const kDefaultClasses[] = { "__SystemSecurity", "StdRegProv", "SystemRestore" };
        static const char *const kWmiClasses[] = {
            "__SystemSecurity", "MSSmBios_RawSMBiosTables", "WmiMonitorID",
            "WmiMonitorBasicDisplayParams", "MSAcpi_ThermalZoneTemperature",
        };
        static const char *const kSecCenterClasses[] = {
            "__SystemSecurity", "AntiVirusProduct", "FirewallProduct", "AntiSpywareProduct",
        };
        static const char *const kTpmClasses[] = { "__SystemSecurity", "Win32_Tpm" };
        static const char *const kStdCimv2Classes[] = {
            "__SystemSecurity", "MSFT_NetAdapter", "MSFT_NetIPAddress", "MSFT_NetIPInterface", "MSFT_NetRoute",
        };
        static const char *const kDefenderClasses[] = { "__SystemSecurity", "MSFT_MpComputerStatus", "MSFT_MpPreference" };
        static const char *const kStorageClasses[] = { "__SystemSecurity", "MSFT_Disk", "MSFT_Partition", "MSFT_PhysicalDisk" };
        static const char *const kDevGuardClasses[] = { "__SystemSecurity", "Win32_DeviceGuard" };
        static const char *const kRootClasses[] = { "__SystemSecurity", "__Namespace" };

        if (cimv2_) { list = kCimv2Classes; count = sizeof(kCimv2Classes) / sizeof(kCimv2Classes[0]); }
        else if (ieq(ns_, "root\\default")) { list = kDefaultClasses; count = sizeof(kDefaultClasses) / sizeof(kDefaultClasses[0]); }
        else if (ieq(ns_, "root\\wmi")) { list = kWmiClasses; count = sizeof(kWmiClasses) / sizeof(kWmiClasses[0]); }
        else if (ieq(ns_, "root\\SecurityCenter") || ieq(ns_, "root\\SecurityCenter2")) { list = kSecCenterClasses; count = sizeof(kSecCenterClasses) / sizeof(kSecCenterClasses[0]); }
        else if (ieq(ns_, "root\\cimv2\\security\\microsofttpm")) { list = kTpmClasses; count = sizeof(kTpmClasses) / sizeof(kTpmClasses[0]); }
        else if (ieq(ns_, "root\\standardcimv2")) { list = kStdCimv2Classes; count = sizeof(kStdCimv2Classes) / sizeof(kStdCimv2Classes[0]); }
        else if (ieq(ns_, "root\\microsoft\\windows\\defender")) { list = kDefenderClasses; count = sizeof(kDefenderClasses) / sizeof(kDefenderClasses[0]); }
        else if (ieq(ns_, "root\\microsoft\\windows\\storage")) { list = kStorageClasses; count = sizeof(kStorageClasses) / sizeof(kStorageClasses[0]); }
        else if (ieq(ns_, "root\\microsoft\\windows\\deviceguard")) { list = kDevGuardClasses; count = sizeof(kDevGuardClasses) / sizeof(kDevGuardClasses[0]); }
        else { list = kRootClasses; count = sizeof(kRootClasses) / sizeof(kRootClasses[0]); }
    }
    object make_class_def(const char *cls, const std::vector<std::string> *der_in = nullptr) const
    {
        object o;
        o.cls = cls;
        o.ns = ns_;
        o.genus = WBEM_GENUS_CLASS;
        std::vector<std::string> der_local;
        const std::vector<std::string> &der = der_in ? *der_in : (der_local = class_derivation(o));
        if (const char *kp = primary_key_prop(o.cls)) add_null(o, kp, CIM_STRING);
        for (const auto &e : kCimProps) {
            bool include_props = ieq(o.cls, e.cls);
            if (!include_props) {
                for (const std::string &d : der) if (ieq(d, e.cls)) { include_props = true; break; }
            }
            if (!include_props) continue;
            for (const char *p = e.props;;) {
                const char *sp = strchr(p, ' ');
                std::string pn(p, sp ? (size_t)(sp - p) : strlen(p));
                if (!find_prop(o, pn)) add_null(o, pn.c_str(), CIM_STRING);
                if (!sp) break;
                p = sp + 1;
            }
        }
        return o;
    }
    HRESULT collect_class_defs(const std::string &superclass, LONG flags, std::vector<object> &out)
    {
        const char *const *list = nullptr;
        size_t count = 0;
        ns_class_list(list, count);

        if (!superclass.empty()) {
            bool known = false;
            for (size_t i = 0; i < count; i++) if (ieq(list[i], superclass)) { known = true; break; }
            if (!known) return WBEM_E_INVALID_CLASS;
        }
        bool shallow = (flags & 1 /* WBEM_FLAG_SHALLOW */) != 0;
        for (size_t i = 0; i < count; i++) {
            object tmp;
            tmp.cls = list[i];
            std::vector<std::string> der = class_derivation(tmp);
            bool match = false;
            if (superclass.empty()) {
                match = !shallow || der.empty();
            } else if (shallow) {
                match = !der.empty() && ieq(der[0], superclass);
            } else {
                for (const std::string &d : der) if (ieq(d, superclass)) { match = true; break; }
            }
            if (!match) continue;
            out.push_back(make_class_def(list[i], &der));
        }
        return S_OK;
    }
    HRESULT WINAPI CreateClassEnum(BSTR superclass, LONG flags, IWbemContext *, IEnumWbemClassObject **e) override
    {
        if (!e || !tt_mem_writable(e, sizeof(*e))) return WBEM_E_INVALID_PARAMETER;
        if (!tt::com_clear(e)) return WBEM_E_INVALID_PARAMETER;
        std::string sup;
        if (superclass && !ClassObject::probe_wstr(superclass, sup)) return WBEM_E_INVALID_PARAMETER;
        std::vector<object> objs;
        HRESULT hr = collect_class_defs(sup, flags, objs);
        if (hr != S_OK) {
            if (flags & WBEM_FLAG_RETURN_IMMEDIATELY) {
                Enumerator *en = new (std::nothrow) Enumerator(hr);
                if (!en) return WBEM_E_OUT_OF_MEMORY;
                if (!wmi_poke_ptr(e, static_cast<IEnumWbemClassObject *>(en))) { en->Release(); return WBEM_E_INVALID_PARAMETER; }
                return S_OK;
            }
            return hr;
        }
        Enumerator *en = new (std::nothrow) Enumerator(std::move(objs));
        if (!en) return WBEM_E_OUT_OF_MEMORY;
        if (!wmi_poke_ptr(e, static_cast<IEnumWbemClassObject *>(en))) { en->Release(); return WBEM_E_INVALID_PARAMETER; }
        return S_OK;
    }
    HRESULT WINAPI CreateClassEnumAsync(BSTR superclass, LONG flags, IWbemContext *, IWbemObjectSink *sink) override
    {
        if (!sink || !tt_probe_com_iface(sink, 5, true)) return WBEM_E_INVALID_PARAMETER;
        std::string sup;
        if (superclass && !ClassObject::probe_wstr(superclass, sup)) return WBEM_E_INVALID_PARAMETER;
        return queue_async(WmiAsyncJobKind::ClassEnum, std::move(sup), true, flags, sink);
    }
    HRESULT WINAPI PutInstance(IWbemClassObject *, LONG flags, IWbemContext *, IWbemCallResult **res) override
    {
        if (res && !tt_mem_writable(res, sizeof(*res))) return WBEM_E_INVALID_PARAMETER;
        if (res && (flags & WBEM_FLAG_RETURN_IMMEDIATELY)) {
            CallResult *cr = new (std::nothrow) CallResult(WBEM_E_ACCESS_DENIED, nullptr, nullptr);
            if (!cr) return WBEM_E_OUT_OF_MEMORY;
            if (!wmi_poke_ptr(res, static_cast<IWbemCallResult *>(cr))) { cr->Release(); return WBEM_E_INVALID_PARAMETER; }
            return S_OK;
        }
        if (res && !tt::com_clear(res)) return WBEM_E_INVALID_PARAMETER;
        return WBEM_E_ACCESS_DENIED;
    }
    HRESULT WINAPI PutInstanceAsync(IWbemClassObject *, LONG, IWbemContext *, IWbemObjectSink *sink) override
    {
        return deliver_status_async(sink, WBEM_E_ACCESS_DENIED);
    }
    HRESULT WINAPI DeleteInstance(BSTR, LONG flags, IWbemContext *, IWbemCallResult **res) override
    {
        if (res && !tt_mem_writable(res, sizeof(*res))) return WBEM_E_INVALID_PARAMETER;
        if (res && (flags & WBEM_FLAG_RETURN_IMMEDIATELY)) {
            CallResult *cr = new (std::nothrow) CallResult(WBEM_E_ACCESS_DENIED, nullptr, nullptr);
            if (!cr) return WBEM_E_OUT_OF_MEMORY;
            if (!wmi_poke_ptr(res, static_cast<IWbemCallResult *>(cr))) { cr->Release(); return WBEM_E_INVALID_PARAMETER; }
            return S_OK;
        }
        if (res && !tt::com_clear(res)) return WBEM_E_INVALID_PARAMETER;
        return WBEM_E_ACCESS_DENIED;
    }
    HRESULT WINAPI DeleteInstanceAsync(BSTR, LONG, IWbemContext *, IWbemObjectSink *sink) override
    {
        return deliver_status_async(sink, WBEM_E_ACCESS_DENIED);
    }
    HRESULT WINAPI CreateInstanceEnum(BSTR cls, LONG flags, IWbemContext *, IEnumWbemClassObject **e) override
    {
        if (!e || !tt_mem_writable(e, sizeof(*e))) return WBEM_E_INVALID_PARAMETER;
        std::string cls_s;
        if (!ClassObject::probe_wstr(cls, cls_s)) return WBEM_E_INVALID_PARAMETER;
        if (!tt::com_clear(e)) return WBEM_E_INVALID_PARAMETER;
        query q; q.cls = std::move(cls_s);
        TT_TRACE("wmi: instances of %s\n", q.cls.c_str());
        return run(q, flags, e);
    }
    HRESULT WINAPI CreateInstanceEnumAsync(BSTR cls, LONG flags, IWbemContext *, IWbemObjectSink *sink) override
    {
        std::string cls_s;
        if (!sink || !tt_probe_com_iface(sink, 5, true) || !ClassObject::probe_wstr(cls, cls_s)) return WBEM_E_INVALID_PARAMETER;
        TT_TRACE("wmi: instances async of %s\n", cls_s.c_str());
        return queue_async(WmiAsyncJobKind::InstanceEnum, std::move(cls_s), true, flags, sink);
    }
    enum class WqlProbe { Ok, BadPtr, Empty, Oom };
    static WqlProbe probe_wql_text(BSTR text, std::string &utf8_out)
    {
        utf8_out.clear();
        if (!text) return WqlProbe::BadPtr;
        size_t tlen = 0;
        if (!tt_peek_len(text, &tlen)) return WqlProbe::BadPtr;
        if (tlen == 0) return WqlProbe::Empty;
        size_t bytes = 0;
        if (tlen > (size_t)INT_MAX || !tt::checked_mul(tlen + 1, sizeof(char16_t), &bytes) || !tt::try_alloc_probe(bytes))
            return WqlProbe::Oom;
        std::u16string snap(tlen, u'\0');
        memcpy(&snap[0], text, tlen * sizeof(WCHAR));
        int need = tt_utf16_to_utf8(reinterpret_cast<const WCHAR *>(snap.data()), (int)snap.size(), nullptr, 0);
        if (need < 0 || (need > 0 && !tt::try_alloc_probe((size_t)need + 1))) return WqlProbe::Oom;
        utf8_out = tt_u16_to_utf8(snap);
        return WqlProbe::Ok;
    }
    HRESULT WINAPI ExecQuery(BSTR lang, BSTR text, LONG flags, IWbemContext *, IEnumWbemClassObject **e) override
    {
        std::u16string lang_u16;
        if (!e || !tt_mem_writable(e, sizeof(*e)) ||
            !lang || !tt_peek_guest_wstr(lang, lang_u16) || lang_u16.empty())
            return WBEM_E_INVALID_PARAMETER;
        std::string t;
        WqlProbe tp = probe_wql_text(text, t);
        if (tp == WqlProbe::BadPtr || tp == WqlProbe::Empty) return WBEM_E_INVALID_PARAMETER;
        tt_set_last_error(0);
        if (!tt::com_clear(e)) return WBEM_E_INVALID_PARAMETER;
        if (!ieq(tt_u16_to_utf8(lang_u16), "WQL")) return WBEM_E_INVALID_QUERY_TYPE;
        if (tp == WqlProbe::Oom) return WBEM_E_OUT_OF_MEMORY;
        TT_TRACE("wmi: %s\n", t.c_str());
        query q = parse_wql(t);
        if (!q.ok) {
            TT_TRACE("wmi: cannot parse query\n");
            if (flags & WBEM_FLAG_RETURN_IMMEDIATELY) {
                Enumerator *en = new (std::nothrow) Enumerator(WBEM_E_INVALID_QUERY);
                if (!en) return WBEM_E_OUT_OF_MEMORY;
                if (!wmi_poke_ptr(e, static_cast<IEnumWbemClassObject *>(en))) { en->Release(); return WBEM_E_INVALID_PARAMETER; }
                return S_OK;
            }
            return WBEM_E_INVALID_QUERY;
        }
        return run(q, flags, e);
    }
    HRESULT WINAPI ExecQueryAsync(BSTR lang, BSTR text, LONG flags, IWbemContext *, IWbemObjectSink *sink) override
    {
        std::u16string lang_u16;
        if (!sink || !tt_probe_com_iface(sink, 5, true)) return WBEM_E_INVALID_PARAMETER;
        if (lang && !tt_peek_guest_wstr(lang, lang_u16)) return WBEM_E_INVALID_PARAMETER;
        std::string t;
        WqlProbe tp = probe_wql_text(text, t);
        if (tp == WqlProbe::BadPtr) return WBEM_E_INVALID_PARAMETER;
        if (lang && !ieq(tt_u16_to_utf8(lang_u16), "WQL")) return WBEM_E_INVALID_QUERY_TYPE;
        if (tp == WqlProbe::Oom) return WBEM_E_OUT_OF_MEMORY;
        if (tp == WqlProbe::Ok) TT_TRACE("wmi: async %s\n", t.c_str());
        return queue_async(WmiAsyncJobKind::Query, std::move(t), tp == WqlProbe::Ok, flags, sink);
    }
    HRESULT WINAPI ExecNotificationQuery(BSTR lang, BSTR text, LONG flags, IWbemContext *, IEnumWbemClassObject **e) override
    {
        std::u16string lang_u16;
        if (!e || !tt_mem_writable(e, sizeof(*e)) ||
            !lang || !tt_peek_guest_wstr(lang, lang_u16) || lang_u16.empty())
            return WBEM_E_INVALID_PARAMETER;
        if (!tt::com_clear(e)) return WBEM_E_INVALID_PARAMETER;
        constexpr LONG kReqFlags = WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY;
        if ((flags & kReqFlags) != kReqFlags) return WBEM_E_INVALID_PARAMETER;
        std::string t;
        WqlProbe tp = probe_wql_text(text, t);
        if (tp == WqlProbe::BadPtr || tp == WqlProbe::Empty) return WBEM_E_INVALID_PARAMETER;
        if (!ieq(tt_u16_to_utf8(lang_u16), "WQL")) return WBEM_E_INVALID_QUERY_TYPE;
        if (tp == WqlProbe::Oom) return WBEM_E_OUT_OF_MEMORY;
        if (!parse_wql(t, true).ok) return WBEM_E_UNPARSABLE_QUERY;
        constexpr size_t ne_probe = sizeof(NotifEnumerator) + 512u + 32u * sizeof(void *);
        auto *en = tt::try_alloc_probe(ne_probe) ? new (std::nothrow) NotifEnumerator(this) : nullptr;
        if (!en) return WBEM_E_OUT_OF_MEMORY;
        tt::SysvScopedLock lk2(async_lock_);
        if (!tt::try_vec_grow(notif_sinks_, notif_sinks_.size() + 1)) {
            lk2.unlock();
            en->Release();
            return WBEM_E_OUT_OF_MEMORY;
        }
        notif_sinks_.push_back(en->sink());
        lk2.unlock();
        if (!wmi_poke_ptr(e, static_cast<IEnumWbemClassObject *>(en))) {
            en->Release();
            return WBEM_E_INVALID_PARAMETER;
        }
        return S_OK;
    }
    HRESULT WINAPI ExecNotificationQueryAsync(BSTR lang, BSTR text, LONG, IWbemContext *, IWbemObjectSink *sink) override
    {
        std::u16string lang_u16;
        if (!sink || !tt_probe_com_iface(sink, 5, true) ||
            !lang || !tt_peek_guest_wstr(lang, lang_u16) || lang_u16.empty())
            return WBEM_E_INVALID_PARAMETER;
        std::string t;
        WqlProbe tp = probe_wql_text(text, t);
        if (tp == WqlProbe::BadPtr || tp == WqlProbe::Empty) return WBEM_E_INVALID_PARAMETER;
        if (!ieq(tt_u16_to_utf8(lang_u16), "WQL")) return WBEM_E_INVALID_QUERY_TYPE;
        if (tp == WqlProbe::Oom) return WBEM_E_OUT_OF_MEMORY;
        if (!parse_wql(t, true).ok) return WBEM_E_UNPARSABLE_QUERY;
        tt::SelfPin<Services> self(this);
        if (!sink_addref_guarded(sink)) return S_OK;
        tt::SysvScopedLock lk2(async_lock_);
        if (!tt::try_vec_grow(notif_sinks_, notif_sinks_.size() + 1)) {
            lk2.unlock();
            sink_release_guarded(sink);
            return WBEM_E_OUT_OF_MEMORY;
        }
        notif_sinks_.push_back(sink);
        lk2.unlock();
        return S_OK;
    }
    /* a Win32_Process instance's ProcessId (0: none) */
    static DWORD process_id_of(ClassObject *target)
    {
        DWORD pid = 0;
        VARIANT v;
        tt_VariantInit(&v);
        if (SUCCEEDED(target->Get((const WCHAR *)u"ProcessId", 0, &v, nullptr, nullptr)) && (v.vt == VT_I4 || v.vt == VT_UI4))
            pid = (DWORD)v.ulVal;
        tt_VariantClear(&v);
        return pid;
    }
    /* Idle and System: their token is LocalSystem's, which a standard user may not query (ReturnValue 2, as Windows) */
    static bool owner_denied(ClassObject *target)
    {
        DWORD pid = process_id_of(target);
        return !pid || tt_system_process(tt_linux_id(pid));
    }
    static HRESULT make_out_co(ClassObject **out_co, object &&out)
    {
        auto *co = new (std::nothrow) ClassObject(std::move(out));
        if (!co) return WBEM_E_OUT_OF_MEMORY;
        *out_co = co;
        return S_OK;
    }
    HRESULT exec_method_impl(BSTR path, BSTR method, IWbemContext *ctx, IWbemClassObject *in_params, ClassObject **out_co)
    {
        *out_co = nullptr;
        if (in_params && !tt_probe_com_iface(in_params, 5, true)) return WBEM_E_INVALID_PARAMETER;
        ClassObject *target = nullptr;
        HRESULT hr = resolve_object_path(path, &target);
        if (FAILED(hr) || !target) return FAILED(hr) ? hr : WBEM_E_NOT_FOUND;
        VARIANT cls_v;
        tt_VariantInit(&cls_v);
        std::string cls;
        if (SUCCEEDED(target->Get((const WCHAR *)u"__CLASS", 0, &cls_v, nullptr, nullptr)) && cls_v.vt == VT_BSTR && cls_v.bstrVal)
            cls = u8(cls_v.bstrVal);
        tt_VariantClear(&cls_v);
        LONG genus = WBEM_GENUS_CLASS;
        VARIANT gen_v;
        tt_VariantInit(&gen_v);
        if (SUCCEEDED(target->Get((const WCHAR *)u"__GENUS", 0, &gen_v, nullptr, nullptr)) && (gen_v.vt == VT_I4 || gen_v.vt == VT_UI4))
            genus = gen_v.lVal;
        tt_VariantClear(&gen_v);
        std::string m = u8(method);
        object out;
        out.cls = "__PARAMETERS";
        out.genus = WBEM_GENUS_INSTANCE;
        if (ieq(cls, "Win32_Service")) {
            if (genus != WBEM_GENUS_INSTANCE) {
                target->Release();
                return WBEM_E_INVALID_METHOD;
            }
            std::u16string svc_name;
            VARIANT nv;
            tt_VariantInit(&nv);
            if (SUCCEEDED(target->Get((const WCHAR *)u"Name", 0, &nv, nullptr, nullptr)) && nv.vt == VT_BSTR && nv.bstrVal)
                svc_name.assign((const char16_t *)nv.bstrVal);
            tt_VariantClear(&nv);
            target->Release();
            using oscm_t = HANDLE (WINAPI *)(const WCHAR *, const WCHAR *, DWORD);
            using osvc_t = HANDLE (WINAPI *)(HANDLE, const WCHAR *, DWORD);
            using ssvc_t = BOOL (WINAPI *)(HANDLE, DWORD, const WCHAR **);
            using csvc_t = BOOL (WINAPI *)(HANDLE, DWORD, void *);
            using ccfg_t = BOOL (WINAPI *)(HANDLE, DWORD, DWORD, DWORD, const WCHAR *, const WCHAR *, DWORD *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
            using csh_t = BOOL (WINAPI *)(HANDLE);
            using gle_t = DWORD (WINAPI *)(void);
            auto pOscm = (oscm_t)TT_BL_CACHED("advapi32", "OpenSCManagerW");
            auto pOsvc = (osvc_t)TT_BL_CACHED("advapi32", "OpenServiceW");
            auto pStart = (ssvc_t)TT_BL_CACHED("advapi32", "StartServiceW");
            auto pCtrl = (csvc_t)TT_BL_CACHED("advapi32", "ControlService");
            auto pChg = (ccfg_t)TT_BL_CACHED("advapi32", "ChangeServiceConfigW");
            auto pCsh = (csh_t)TT_BL_CACHED("advapi32", "CloseServiceHandle");
            auto pGle = (gle_t)TT_BL_CACHED("kernel32", "GetLastError");
            if (ieq(m, "StartService") || ieq(m, "StopService") || ieq(m, "PauseService") || ieq(m, "ResumeService")) {
                LONG rc = 3; /* Cannot Accept Control */
                DWORD want_acc = ieq(m, "StartService") ? 0x0010u : (ieq(m, "StopService") ? 0x0020u : 0x0040u);
                HANDLE scm = (pOscm && pOsvc && pCsh && !svc_name.empty()) ? pOscm(nullptr, nullptr, 0x0001u /* SC_MANAGER_CONNECT */) : nullptr;
                if (scm) {
                    HANDLE sh = pOsvc(scm, (const WCHAR *)svc_name.c_str(), want_acc);
                    if (sh) {
                        BOOL ok = FALSE;
                        DWORD st[7] = {};
                        if (ieq(m, "StartService")) ok = pStart ? pStart(sh, 0, nullptr) : FALSE;
                        else if (ieq(m, "StopService")) ok = pCtrl ? pCtrl(sh, 1 /* SERVICE_CONTROL_STOP */, st) : FALSE;
                        else if (ieq(m, "PauseService")) ok = pCtrl ? pCtrl(sh, 2 /* SERVICE_CONTROL_PAUSE */, st) : FALSE;
                        else ok = pCtrl ? pCtrl(sh, 3 /* SERVICE_CONTROL_CONTINUE */, st) : FALSE;
                        if (ok) rc = 0;
                        else {
                            DWORD err = pGle ? pGle() : 0;
                            if (err == 5) rc = 2; /* Access Denied */
                            else if (err == 1056) rc = 10; /* Already Running */
                            else if (err == 1062) rc = 5; /* Not Active */
                            else if (err == 1052) rc = 3; /* Cannot Accept Control */
                            else rc = 1; /* Not Supported */
                        }
                        pCsh(sh);
                    } else {
                        DWORD err = pGle ? pGle() : 0;
                        rc = (err == 5) ? 2 : 1;
                    }
                    pCsh(scm);
                }
                add_i(out, "ReturnValue", rc, CIM_UINT32);
                return make_out_co(out_co, std::move(out));
            }
            if (ieq(m, "ChangeStartMode")) {
                std::string smode;
                if (in_params) {
                    VARIANT sv;
                    tt_VariantInit(&sv);
                    HRESULT ghr = wmi_guest_get(in_params, u"StartMode", &sv);
                    if (SUCCEEDED(ghr) && sv.vt == VT_BSTR && sv.bstrVal)
                        smode = u8(sv.bstrVal);
                    tt_VariantClear(&sv);
                }
                DWORD stype = 0xFFFFFFFFu;
                if (ieq(smode, "Boot")) stype = 0;
                else if (ieq(smode, "System")) stype = 1;
                else if (ieq(smode, "Automatic")) stype = 2;
                else if (ieq(smode, "Manual")) stype = 3;
                else if (ieq(smode, "Disabled")) stype = 4;
                LONG rc = 21; /* Invalid Parameter */
                if (stype != 0xFFFFFFFFu) {
                    rc = 2;
                    HANDLE scm = (pOscm && pOsvc && pChg && pCsh && !svc_name.empty()) ? pOscm(nullptr, nullptr, 0x0001u) : nullptr;
                    if (scm) {
                        HANDLE sh = pOsvc(scm, (const WCHAR *)svc_name.c_str(), 0x0002u /* SERVICE_CHANGE_CONFIG */);
                        if (sh) {
                            BOOL ok = pChg(sh, 0xFFFFFFFFu, stype, 0xFFFFFFFFu, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
                            rc = ok ? 0 : ((pGle && pGle() == 5) ? 2 : 1);
                            pCsh(sh);
                        }
                        pCsh(scm);
                    }
                }
                add_i(out, "ReturnValue", rc, CIM_UINT32);
                return make_out_co(out_co, std::move(out));
            }
            return WBEM_E_METHOD_NOT_IMPLEMENTED;
        }
        if (ieq(cls, "StdRegProv")) {
            target->Release();
            uint32_t hdef = 0x80000002u; /* HKEY_LOCAL_MACHINE */
            std::u16string subkey, valname;
            if (in_params) {
                VARIANT v;
                HRESULT ghr;
                tt_VariantInit(&v);
                ghr = wmi_guest_get(in_params, u"hDefKey", &v);
                if (SUCCEEDED(ghr)) {
                    if (v.vt == VT_I4 || v.vt == VT_UI4) hdef = (uint32_t)v.ulVal;
                }
                tt_VariantClear(&v);
                tt_VariantInit(&v);
                ghr = wmi_guest_get(in_params, u"sSubKeyName", &v);
                if (SUCCEEDED(ghr) && v.vt == VT_BSTR && v.bstrVal)
                    subkey.assign((const char16_t *)v.bstrVal);
                tt_VariantClear(&v);
                tt_VariantInit(&v);
                ghr = wmi_guest_get(in_params, u"sValueName", &v);
                if (SUCCEEDED(ghr) && v.vt == VT_BSTR && v.bstrVal)
                    valname.assign((const char16_t *)v.bstrVal);
                tt_VariantClear(&v);
            }
            DWORD view = 0;   /* the half of the registry the caller asked for (__ProviderArchitecture); else the program's */
            if (ctx && tt_probe_com_iface(ctx, 10, true)) {
                VARIANT v;
                tt_VariantInit(&v);
                HRESULT ghr = wmi_guest_ctx_get(ctx, u"__ProviderArchitecture", &v);
                if (SUCCEEDED(ghr) && (v.vt == VT_I4 || v.vt == VT_UI4)) view = v.ulVal == 32 ? 0x200 /* KEY_WOW64_32KEY */ : v.ulVal == 64 ? 0x100 /* KEY_WOW64_64KEY */ : 0;
                tt_VariantClear(&v);
            }
            bool valid_hdef = (hdef >= 0x80000000u && hdef <= 0x80000005u);
            HANDLE root = valid_hdef ? (HANDLE)(intptr_t)(int32_t)hdef : nullptr;
            using rck_t = LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
            using rdk_t = LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD);
            using rok_t = LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
            using rqv_t = LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
            using rsv_t = LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
            using rdv_t = LONG (WINAPI *)(HANDLE, const WCHAR *);
            using rcls_t = LONG (WINAPI *)(HANDLE);
            auto pRck = (rck_t)TT_BL_CACHED("advapi32", "RegCreateKeyExW");
            auto pRdk = (rdk_t)TT_BL_CACHED("advapi32", "RegDeleteKeyExW");
            auto pRok = (rok_t)TT_BL_CACHED("advapi32", "RegOpenKeyExW");
            auto pRqv = (rqv_t)TT_BL_CACHED("advapi32", "RegQueryValueExW");
            auto pRsv = (rsv_t)TT_BL_CACHED("advapi32", "RegSetValueExW");
            auto pRdv = (rdv_t)TT_BL_CACHED("advapi32", "RegDeleteValueW");
            auto pRcls = (rcls_t)TT_BL_CACHED("advapi32", "RegCloseKey");
            if (ieq(m, "SetStringValue") || ieq(m, "SetExpandedStringValue")) {
                LONG rc = !valid_hdef ? 6 : 0;
                std::u16string sval;
                bool has_val = false;
                if (rc == 0 && in_params) {
                    VARIANT v; tt_VariantInit(&v);
                    HRESULT ghr = wmi_guest_get(in_params, u"sValue", &v);
                    if (SUCCEEDED(ghr) && v.vt == VT_BSTR) {
                        if (v.bstrVal) sval.assign((const char16_t *)v.bstrVal);
                        has_val = true;
                    }
                    tt_VariantClear(&v);
                }
                if (rc == 0 && !has_val) rc = 87 /* ERROR_INVALID_PARAMETER */;
                if (rc == 0) {
                    HANDLE hk = nullptr;
                    rc = pRok ? pRok(root, (const WCHAR *)subkey.c_str(), 0, 0x2u /* KEY_SET_VALUE */ | view, &hk) : 1;
                    if (rc == 0 && hk) {
                        DWORD rty = ieq(m, "SetExpandedStringValue") ? 2u /* REG_EXPAND_SZ */ : 1u /* REG_SZ */;
                        rc = pRsv ? pRsv(hk, (const WCHAR *)valname.c_str(), 0, rty, (const BYTE *)sval.c_str(), (DWORD)((sval.size() + 1) * sizeof(WCHAR))) : 1;
                        if (pRcls) pRcls(hk);
                    }
                }
                add_i(out, "ReturnValue", rc, CIM_UINT32);
                return make_out_co(out_co, std::move(out));
            }
            if (ieq(m, "SetDWORDValue") || ieq(m, "SetQWORDValue")) {
                const bool is_qw = ieq(m, "SetQWORDValue");
                LONG rc = !valid_hdef ? 6 : 0;
                uint64_t uv = 0;
                bool has_val = false;
                if (rc == 0 && in_params) {
                    VARIANT v; tt_VariantInit(&v);
                    HRESULT ghr = wmi_guest_get(in_params, u"uValue", &v);
                    if (SUCCEEDED(ghr)) {
                        if (v.vt == VT_I4 || v.vt == VT_INT) { uv = (uint32_t)v.lVal; has_val = true; }
                        else if (v.vt == VT_UI4 || v.vt == VT_UINT) { uv = (uint32_t)v.ulVal; has_val = true; }
                        else if (v.vt == VT_I2) { uv = (uint16_t)v.iVal; has_val = true; }
                        else if (v.vt == VT_UI2) { uv = v.uiVal; has_val = true; }
                        else if (v.vt == VT_UI1) { uv = v.bVal; has_val = true; }
                        else if (v.vt == VT_I8) { uv = (uint64_t)v.llVal; has_val = true; }
                        else if (v.vt == VT_UI8) { uv = v.ullVal; has_val = true; }
                        else if (v.vt == VT_BSTR && v.bstrVal && v.bstrVal[0]) {
                            std::string s = u8(v.bstrVal);
                            tt::KeepErrno ke;
                            char *end = nullptr; errno = 0;
                            unsigned long long parsed = strtoull(s.c_str(), &end, 10);
                            if (s[0] != '-' && end != s.c_str() && *end == '\0' && errno != ERANGE) {
                                uv = (uint64_t)parsed; has_val = true;
                            }
                        }
                    }
                    tt_VariantClear(&v);
                }
                if (rc == 0 && !has_val) rc = 87;
                if (rc == 0) {
                    HANDLE hk = nullptr;
                    rc = pRok ? pRok(root, (const WCHAR *)subkey.c_str(), 0, 0x2u /* KEY_SET_VALUE */ | view, &hk) : 1;
                    if (rc == 0 && hk) {
                        if (is_qw) {
                            rc = pRsv ? pRsv(hk, (const WCHAR *)valname.c_str(), 0, 11u /* REG_QWORD */, (const BYTE *)&uv, 8) : 1;
                        } else {
                            DWORD dv = (DWORD)uv;
                            rc = pRsv ? pRsv(hk, (const WCHAR *)valname.c_str(), 0, 4u /* REG_DWORD */, (const BYTE *)&dv, 4) : 1;
                        }
                        if (pRcls) pRcls(hk);
                    }
                }
                add_i(out, "ReturnValue", rc, CIM_UINT32);
                return make_out_co(out_co, std::move(out));
            }
            if (ieq(m, "SetBinaryValue") || ieq(m, "SetMultiStringValue")) {
                const bool is_bin = ieq(m, "SetBinaryValue");
                LONG rc = !valid_hdef ? 6 : 0;
                prop vp;
                bool has_val = false;
                if (rc == 0 && in_params) {
                    VARIANT v; tt_VariantInit(&v);
                    HRESULT ghr = is_bin ? wmi_guest_get(in_params, u"uValue", &v) : wmi_guest_get(in_params, u"sValue", &v);
                    if (SUCCEEDED(ghr) && (v.vt & VT_ARRAY) && v.parray) {
                        LONG cim = is_bin ? (CIM_UINT8 | CIM_FLAG_ARRAY) : (CIM_STRING | CIM_FLAG_ARRAY);
                        if (prop_from_variant(vp, &v, cim) && !vp.null) has_val = true;
                    }
                    tt_VariantClear(&v);
                }
                if (rc == 0 && !has_val) rc = 87;
                if (rc == 0) {
                    HANDLE hk = nullptr;
                    rc = pRok ? pRok(root, (const WCHAR *)subkey.c_str(), 0, 0x2u /* KEY_SET_VALUE */ | view, &hk) : 1;
                    if (rc == 0 && hk) {
                        if (is_bin) {
                            rc = pRsv ? pRsv(hk, (const WCHAR *)valname.c_str(), 0, 3u /* REG_BINARY */, vp.bytes.data(), (DWORD)vp.bytes.size()) : 1;
                        } else {
                            std::vector<WCHAR> msz;
                            for (const auto &s : vp.strs) {
                                std::u16string ws = tt_utf8_to_u16(s);
                                msz.insert(msz.end(), (const WCHAR *)ws.data(), (const WCHAR *)ws.data() + ws.size());
                                msz.push_back(0);
                            }
                            if (msz.empty()) msz.push_back(0);
                            msz.push_back(0);
                            rc = pRsv ? pRsv(hk, (const WCHAR *)valname.c_str(), 0, 7u /* REG_MULTI_SZ */, (const BYTE *)msz.data(), (DWORD)(msz.size() * sizeof(WCHAR))) : 1;
                        }
                        if (pRcls) pRcls(hk);
                    }
                }
                add_i(out, "ReturnValue", rc, CIM_UINT32);
                return make_out_co(out_co, std::move(out));
            }
            if (ieq(m, "DeleteValue")) {
                HANDLE hk = nullptr;
                LONG rc = !valid_hdef ? 6 : (pRok ? pRok(root, (const WCHAR *)subkey.c_str(), 0, 0x2u /* KEY_SET_VALUE */ | view, &hk) : 1);
                if (rc == 0 && hk) {
                    rc = pRdv ? pRdv(hk, (const WCHAR *)valname.c_str()) : 1;
                    if (pRcls) pRcls(hk);
                }
                add_i(out, "ReturnValue", rc, CIM_UINT32);
                return make_out_co(out_co, std::move(out));
            }
            if (ieq(m, "CheckAccess")) {
                DWORD req = 3u /* KEY_QUERY_VALUE | KEY_SET_VALUE */;
                if (in_params) {
                    VARIANT v; tt_VariantInit(&v);
                    HRESULT ghr = wmi_guest_get(in_params, u"uRequired", &v);
                    if (SUCCEEDED(ghr) && (v.vt == VT_I4 || v.vt == VT_UI4)) req = (DWORD)v.ulVal;
                    tt_VariantClear(&v);
                }
                HANDLE hk = nullptr;
                LONG rc = !valid_hdef ? 6 : (pRok ? pRok(root, (const WCHAR *)subkey.c_str(), 0, req | view, &hk) : 1);
                bool granted = false;
                if (rc == 0 && hk) {
                    granted = true;
                    if (pRcls) pRcls(hk);
                } else if (rc == 5 /* ERROR_ACCESS_DENIED */) {
                    rc = 0;
                    granted = false;
                }
                add_b(out, "bGranted", granted);
                add_i(out, "ReturnValue", rc, CIM_UINT32);
                return make_out_co(out_co, std::move(out));
            }
            if (ieq(m, "CreateKey")) {
                HANDLE hk = nullptr;
                LONG rc = !valid_hdef ? 6 : (pRck ? pRck(root, (const WCHAR *)subkey.c_str(), 0, nullptr, 0, 0x20019u /* KEY_READ */ | 0x20006u /* KEY_WRITE */ | view, nullptr, &hk, nullptr) : 1);
                if (rc == 0 && hk && pRcls) pRcls(hk);
                add_i(out, "ReturnValue", rc, CIM_UINT32);
                return make_out_co(out_co, std::move(out));
            }
            if (ieq(m, "DeleteKey")) {
                LONG rc = !valid_hdef ? 6 : (pRdk ? pRdk(root, (const WCHAR *)subkey.c_str(), view, 0) : 1);
                add_i(out, "ReturnValue", rc, CIM_UINT32);
                return make_out_co(out_co, std::move(out));
            }
            if (ieq(m, "EnumKey")) {
                HANDLE hk = nullptr;
                LONG rc = !valid_hdef ? 6 : (pRok ? pRok(root, (const WCHAR *)subkey.c_str(), 0, 0x20019u /* KEY_READ */ | view, &hk) : 1);
                std::vector<std::string> names;
                if (rc == 0 && hk) {
                    std::vector<std::u16string> subs;
                    rc = tt_reg_list_keys(hk, subs);
                    for (const auto &n : subs) names.push_back(u8((const WCHAR *)n.c_str()));
                    if (pRcls) pRcls(hk);
                }
                add_i(out, "ReturnValue", rc, CIM_UINT32);
                if (rc == 0 && !names.empty()) add_s_arr(out, "sNames", std::move(names));
                else add_null(out, "sNames", CIM_STRING | CIM_FLAG_ARRAY);
                return make_out_co(out_co, std::move(out));
            }
            if (ieq(m, "EnumValues")) {
                HANDLE hk = nullptr;
                LONG rc = !valid_hdef ? 6 : (pRok ? pRok(root, (const WCHAR *)subkey.c_str(), 0, 0x20019u /* KEY_READ */ | view, &hk) : 1);
                std::vector<std::string> names;
                std::vector<int32_t> types;
                if (rc == 0 && hk) {
                    std::vector<tt_reg_item> items;
                    rc = tt_reg_list_values(hk, items);
                    for (const auto &i : items) {
                        names.push_back(u8((const WCHAR *)i.name.c_str()));
                        types.push_back((int32_t)i.type);
                    }
                    if (pRcls) pRcls(hk);
                }
                add_i(out, "ReturnValue", rc, CIM_UINT32);
                if (rc == 0 && !names.empty()) {
                    add_s_arr(out, "sNames", std::move(names));
                    add_i32_arr(out, "Types", std::move(types), CIM_SINT32 | CIM_FLAG_ARRAY);
                } else {
                    add_null(out, "sNames", CIM_STRING | CIM_FLAG_ARRAY);
                    add_null(out, "Types", CIM_SINT32 | CIM_FLAG_ARRAY);
                }
                return make_out_co(out_co, std::move(out));
            }
            if (ieq(m, "GetStringValue") || ieq(m, "GetExpandedStringValue") ||
                ieq(m, "GetDWORDValue") || ieq(m, "GetQWORDValue") ||
                ieq(m, "GetBinaryValue") || ieq(m, "GetMultiStringValue")) {
                HANDLE hk = nullptr;
                LONG rc = !valid_hdef ? 6 : (pRok ? pRok(root, (const WCHAR *)subkey.c_str(), 0, 0x20019u /* KEY_READ */ | view, &hk) : 1);
                DWORD vtype = 0, cb = 0;
                std::unique_ptr<BYTE[]> data;
                if (rc == 0 && hk && pRqv) {
                    rc = pRqv(hk, (const WCHAR *)valname.c_str(), nullptr, &vtype, nullptr, &cb);
                    for (int tries = 0; rc == 0 && tries < 8; tries++) {
                        size_t alloc_sz = 0;
                        if (!tt::checked_add((size_t)cb, (size_t)4, &alloc_sz)) {
                            rc = 8 /* ERROR_NOT_ENOUGH_MEMORY */;
                            break;
                        }
                        std::unique_ptr<BYTE[]> nb(new (std::nothrow) BYTE[alloc_sz]());
                        if (!nb) {
                            rc = 8 /* ERROR_NOT_ENOUGH_MEMORY */;
                            break;
                        }
                        DWORD cb2 = cb;
                        rc = pRqv(hk, (const WCHAR *)valname.c_str(), nullptr, &vtype, nb.get(), &cb2);
                        if (rc == 234 /* ERROR_MORE_DATA */ && cb2 > cb && tries < 7) {
                            cb = cb2;
                            rc = 0;
                            continue;
                        }
                        if (rc == 0) {
                            cb = cb2;
                            data = std::move(nb);
                        }
                        break;
                    }
                    if (pRcls) pRcls(hk);
                }
                if (ieq(m, "GetStringValue") || ieq(m, "GetExpandedStringValue")) {
                    if (rc == 0 && data && (vtype == 1 /* REG_SZ */ || vtype == 2 /* REG_EXPAND_SZ */)) {
                        const WCHAR *ws = (const WCHAR *)data.get();
                        std::string sval;
                        bool expanded = false;
                        if (ieq(m, "GetExpandedStringValue") && vtype == 2) {
                            std::string raw = u8(ws);
                            tt::TryBuf eb;
                            bool ok_e = true;
                            for (size_t i = 0; i < raw.size() && ok_e; ) {
                                if (raw[i] != '%') {
                                    size_t j = raw.find('%', i);
                                    if (j == std::string::npos) j = raw.size();
                                    ok_e = eb.append(raw.data() + i, j - i);
                                    i = j;
                                } else {
                                    size_t j = raw.find('%', i + 1);
                                    if (j == std::string::npos) {
                                        ok_e = eb.append(raw.data() + i, raw.size() - i);
                                        i = raw.size();
                                    } else if (j == i + 1) {
                                        ok_e = eb.append("%", 1);
                                        i++;
                                    } else {
                                        std::string vn(raw.data() + i + 1, j - i - 1);
                                        char *ev = tt_env_get(vn.c_str());
                                        if (ev) {
                                            ok_e = eb.append(ev, strlen(ev));
                                            free(ev);
                                        } else {
                                            ok_e = eb.append(raw.data() + i, j - i + 1);
                                        }
                                        i = j + 1;
                                    }
                                }
                            }
                            if (ok_e) { sval.assign(eb.data() ? eb.data() : "", eb.size()); expanded = true; }
                        }
                        if (!expanded) sval = u8(ws);
                        add_s(out, "sValue", sval, CIM_STRING);
                    } else {
                        if (rc == 0) rc = 13 /* ERROR_INVALID_DATA */;
                        add_null(out, "sValue", CIM_STRING);
                    }
                } else if (ieq(m, "GetDWORDValue")) {
                    if (rc == 0 && data && vtype == 4 /* REG_DWORD */ && cb >= 4) {
                        DWORD dv = 0; memcpy(&dv, data.get(), 4);
                        add_i(out, "uValue", (long long)dv, CIM_UINT32);
                    } else {
                        if (rc == 0) rc = 13;
                        add_null(out, "uValue", CIM_UINT32);
                    }
                } else if (ieq(m, "GetQWORDValue")) {
                    if (rc == 0 && data && vtype == 11 /* REG_QWORD */ && cb >= 8) {
                        uint64_t qv = 0; memcpy(&qv, data.get(), 8);
                        add_u64(out, "uValue", qv);
                    } else {
                        if (rc == 0) rc = 13;
                        add_null(out, "uValue", CIM_UINT64);
                    }
                } else if (ieq(m, "GetBinaryValue")) {
                    if (rc == 0 && data && vtype == 3 /* REG_BINARY */) {
                        std::vector<BYTE> bv(data.get(), data.get() + cb);
                        add_u8_arr(out, "uValue", std::move(bv));
                    } else {
                        if (rc == 0) rc = 13;
                        add_null(out, "uValue", CIM_UINT8 | CIM_FLAG_ARRAY);
                    }
                } else { /* GetMultiStringValue */
                    if (rc == 0 && data && vtype == 7 /* REG_MULTI_SZ */) {
                        std::vector<std::string> mv;
                        const WCHAR *wp = (const WCHAR *)data.get();
                        size_t wc = cb / sizeof(WCHAR), pos = 0;
                        while (pos < wc && wp[pos]) {
                            size_t start = pos;
                            while (pos < wc && wp[pos]) pos++;
                            std::u16string seg(wp + start, wp + pos);
                            mv.push_back(u8((const WCHAR *)seg.c_str()));
                            if (pos < wc) pos++;
                        }
                        add_s_arr(out, "sValue", std::move(mv));
                    } else {
                        if (rc == 0) rc = 13;
                        add_null(out, "sValue", CIM_STRING | CIM_FLAG_ARRAY);
                    }
                }
                add_i(out, "ReturnValue", rc, CIM_UINT32);
                return make_out_co(out_co, std::move(out));
            }
            return WBEM_E_METHOD_NOT_IMPLEMENTED;
        }
        if (ieq(cls, "__SystemSecurity")) {
            target->Release();
            if (ieq(m, "GetSD")) {
                /* Self-relative SECURITY_DESCRIPTOR_RELATIVE: Owner=Group=BUILTIN\Administrators (S-1-5-32-544),
                 * DACL with 1 ACCESS_ALLOWED_ACE granting BUILTIN\Administrators full WMI namespace access. */
                static const uint8_t kAdminSd[84] = {
                    0x01, 0x00, 0x04, 0x80,
                    20, 0, 0, 0,
                    36, 0, 0, 0,
                    0, 0, 0, 0,
                    52, 0, 0, 0,
                    0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
                    0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00,
                    0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
                    0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00,
                    0x02, 0x00, 0x20, 0x00, 0x01, 0x00, 0x00, 0x00,
                    0x00, 0x02, 0x18, 0x00, 0x3F, 0x00, 0x06, 0x00,
                    0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
                    0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00,
                };
                std::vector<uint8_t> sd_bytes(kAdminSd, kAdminSd + sizeof(kAdminSd));
                add_u8_arr(out, "SD", std::move(sd_bytes));
                add_id_qual(out.props.back(), 0);
                add_i(out, "ReturnValue", 0, CIM_UINT32);
                return make_out_co(out_co, std::move(out));
            }
            return WBEM_E_METHOD_NOT_IMPLEMENTED;
        }
        if (ieq(cls, "SystemRestore")) {
            target->Release();
            if (ieq(m, "Enable") || ieq(m, "Disable")) {
                if (!in_params) return (HRESULT)0x8004102F /* WBEM_E_INVALID_METHOD_PARAMETERS */;
                LONG rc = 0;
                VARIANT v;
                tt_VariantInit(&v);
                HRESULT ghr = wmi_guest_get(in_params, u"Drive", &v);
                if (SUCCEEDED(ghr) && v.vt != VT_NULL && v.vt != VT_EMPTY) {
                    size_t dlen = 0;
                    if (v.vt != VT_BSTR) {
                        rc = 87; /* ERROR_INVALID_PARAMETER */
                    } else if (v.bstrVal) {
                        if (!tt_peek_len(v.bstrVal, &dlen)) {
                            rc = 87;
                        } else if (dlen > 0) {
                            WCHAR c0 = v.bstrVal[0];
                            bool letter = (c0 >= u'A' && c0 <= u'Z') || (c0 >= u'a' && c0 <= u'z');
                            if (dlen < 2 || !letter || v.bstrVal[1] != u':') rc = 15; /* ERROR_INVALID_DRIVE */
                        }
                    }
                }
                tt_VariantClear(&v);
                add_i(out, "ReturnValue", rc, CIM_UINT32);
                return make_out_co(out_co, std::move(out));
            }
            return WBEM_E_METHOD_NOT_IMPLEMENTED;
        }
        if (!ieq(cls, "Win32_Process")) {
            target->Release();
            return WBEM_E_METHOD_NOT_IMPLEMENTED;
        }
        if (ieq(m, "Create")) {
            std::u16string cmd, dir;
            bool has_cmd = false, has_dir = false;
            if (in_params) {
                VARIANT v;
                HRESULT ghr;
                tt_VariantInit(&v);
                ghr = wmi_guest_get(in_params, u"CommandLine", &v);
                if (SUCCEEDED(ghr) && v.vt == VT_BSTR && v.bstrVal && v.bstrVal[0]) {
                    cmd.assign((const char16_t *)v.bstrVal);
                    has_cmd = true;
                }
                tt_VariantClear(&v);
                tt_VariantInit(&v);
                ghr = wmi_guest_get(in_params, u"CurrentDirectory", &v);
                if (SUCCEEDED(ghr) && v.vt == VT_BSTR && v.bstrVal && v.bstrVal[0]) {
                    dir.assign((const char16_t *)v.bstrVal);
                    has_dir = true;
                }
                tt_VariantClear(&v);
            }
            if (!has_cmd) {
                add_i(out, "ReturnValue", 21, CIM_UINT32);
                add_null(out, "ProcessId", CIM_UINT32);
                add_id_qual(out.props.back(), 3);
            } else {
                struct StartupInfoW_ {
                    DWORD cb; WCHAR *lpReserved; WCHAR *lpDesktop; WCHAR *lpTitle;
                    DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
                    WORD wShowWindow, cbReserved2; BYTE *lpReserved2;
                    HANDLE hStdInput, hStdOutput, hStdError;
                };
                struct ProcInfo_ { HANDLE hProcess, hThread; DWORD dwProcessId, dwThreadId; };
                using cp_t = BOOL (WINAPI *)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, StartupInfoW_ *, ProcInfo_ *);
                using close_t = BOOL (WINAPI *)(HANDLE);
                using gle_t = DWORD (WINAPI *)(void);
                auto cp = (cp_t)TT_BL_CACHED("kernel32", "CreateProcessW");
                auto close_h = (close_t)TT_BL_CACHED("kernel32", "CloseHandle");
                auto gle = (gle_t)TT_BL_CACHED("kernel32", "GetLastError");
                StartupInfoW_ si{};
                si.cb = sizeof(si);
                ProcInfo_ pi{};
                std::vector<WCHAR> cmd_buf(cmd.size() + 1);
                for (size_t i = 0; i < cmd.size(); i++) cmd_buf[i] = (WCHAR)cmd[i];
                cmd_buf[cmd.size()] = 0;
                tt_spawn_no_job = true;   /* WMI's provider host starts it on Windows */
                BOOL ok = cp ? cp(nullptr, cmd_buf.data(), nullptr, nullptr, FALSE, 0, nullptr,
                                  has_dir ? (const WCHAR *)dir.c_str() : nullptr, &si, &pi) : FALSE;
                tt_spawn_no_job = false;
                if (ok) {
                    if (close_h) {
                        if (pi.hThread) close_h(pi.hThread);
                        if (pi.hProcess) close_h(pi.hProcess);
                    }
                    add_i(out, "ReturnValue", 0, CIM_UINT32);
                    add_i(out, "ProcessId", pi.dwProcessId, CIM_UINT32);
                    add_id_qual(out.props.back(), 3);
                } else {
                    DWORD err = gle ? gle() : 2;
                    LONG rc = (err == 2 || err == 3) ? 9 : (err == 5 ? 2 : 8);
                    add_i(out, "ReturnValue", rc, CIM_UINT32);
                    add_null(out, "ProcessId", CIM_UINT32);
                    add_id_qual(out.props.back(), 3);
                }
            }
            target->Release();
            return make_out_co(out_co, std::move(out));
        }
        if (ieq(m, "GetOwner")) {
            if (genus != WBEM_GENUS_INSTANCE) {
                target->Release();
                return WBEM_E_INVALID_METHOD;
            }
            if (owner_denied(target)) {
                add_i(out, "ReturnValue", 2, CIM_UINT32);
                add_null(out, "User", CIM_STRING); add_id_qual(out.props.back(), 0);
                add_null(out, "Domain", CIM_STRING); add_id_qual(out.props.back(), 1);
                target->Release();
                return make_out_co(out_co, std::move(out));
            }
            using gun_t = BOOL (WINAPI *)(WCHAR *, DWORD *);
            auto gun = (gun_t)TT_BL_CACHED("advapi32", "GetUserNameW");
            std::string user;
            WCHAR ubuf[256] = {};
            DWORD ulen = 256;
            if (gun && gun(ubuf, &ulen) && ubuf[0]) user = u8(ubuf);
            else {
                const char *eu = getenv("USER");
                user = (eu && *eu) ? eu : tt_user_name();
            }
            std::string dom = hostname_upper();
            add_i(out, "ReturnValue", 0, CIM_UINT32);
            add_s(out, "User", user, CIM_STRING); add_id_qual(out.props.back(), 0);
            add_s(out, "Domain", dom, CIM_STRING); add_id_qual(out.props.back(), 1);
            target->Release();
            return make_out_co(out_co, std::move(out));
        }
        if (ieq(m, "GetOwnerSid")) {
            if (genus != WBEM_GENUS_INSTANCE) {
                target->Release();
                return WBEM_E_INVALID_METHOD;
            }
            if (owner_denied(target)) {
                add_i(out, "ReturnValue", 2, CIM_UINT32);
                add_null(out, "Sid", CIM_STRING); add_id_qual(out.props.back(), 0);
                target->Release();
                return make_out_co(out_co, std::move(out));
            }
            std::string sid_str = tt_fp::user_sid_string();
            add_i(out, "ReturnValue", 0, CIM_UINT32);
            add_s(out, "Sid", sid_str, CIM_STRING); add_id_qual(out.props.back(), 0);
            target->Release();
            return make_out_co(out_co, std::move(out));
        }
        if (ieq(m, "Terminate")) {
            if (genus != WBEM_GENUS_INSTANCE) {
                target->Release();
                return WBEM_E_INVALID_METHOD;
            }
            DWORD pid = process_id_of(target), reason = 0;
            VARIANT v;
            if (in_params) {
                tt_VariantInit(&v);
                HRESULT ghr = wmi_guest_get(in_params, u"Reason", &v);
                if (SUCCEEDED(ghr)) {
                    if (v.vt == VT_I4 || v.vt == VT_UI4) reason = (DWORD)v.ulVal;
                }
                tt_VariantClear(&v);
            }
            using op_t = HANDLE (WINAPI *)(DWORD, BOOL, DWORD);
            using tp_t = BOOL (WINAPI *)(HANDLE, UINT);
            using close_t = BOOL (WINAPI *)(HANDLE);
            auto op = (op_t)TT_BL_CACHED("kernel32", "OpenProcess");
            auto tp = (tp_t)TT_BL_CACHED("kernel32", "TerminateProcess");
            auto close_h = (close_t)TT_BL_CACHED("kernel32", "CloseHandle");
            LONG rc = 2;
            if (pid && op && tp) {
                HANDLE h = op(1 /* PROCESS_TERMINATE */, FALSE, pid);
                if (h) {
                    if (tp(h, reason)) rc = 0;
                    if (close_h) close_h(h);
                }
            }
            add_i(out, "ReturnValue", rc, CIM_UINT32);
            target->Release();
            return make_out_co(out_co, std::move(out));
        }
        target->Release();
        return WBEM_E_METHOD_NOT_IMPLEMENTED;
    }
    HRESULT WINAPI ExecMethod(BSTR path, BSTR method, LONG flags, IWbemContext *ctx, IWbemClassObject *in_params, IWbemClassObject **out, IWbemCallResult **res) override
    {
        if (out && !tt_mem_writable(out, sizeof(*out))) return WBEM_E_INVALID_PARAMETER;
        if (res && !tt_mem_writable(res, sizeof(*res))) return WBEM_E_INVALID_PARAMETER;
        if (out && !tt::com_clear(out)) return WBEM_E_INVALID_PARAMETER;
        if (res && !tt::com_clear(res)) return WBEM_E_INVALID_PARAMETER;
        size_t plen = 0, mlen = 0;
        if (!path || !method || !tt_peek_len(path, &plen) || !tt_peek_len(method, &mlen) || !plen || !mlen)
            return WBEM_E_INVALID_PARAMETER;
        tt::SelfPin<Services> self(this);
        ClassObject *co = nullptr;
        HRESULT hr = exec_method_impl(path, method, ctx, in_params, &co);
        bool semisync = (flags & WBEM_FLAG_RETURN_IMMEDIATELY) != 0 && res != nullptr;
        if (semisync) {
            CallResult *cr = new (std::nothrow) CallResult(hr, co, nullptr);
            if (co) co->Release();
            if (!cr) return WBEM_E_OUT_OF_MEMORY;
            if (!wmi_poke_ptr(res, static_cast<IWbemCallResult *>(cr))) { cr->Release(); return WBEM_E_INVALID_PARAMETER; }
            return S_OK;
        }
        if (SUCCEEDED(hr) && out) {
            if (!wmi_poke_ptr(out, static_cast<IWbemClassObject *>(co))) {
                if (co) co->Release();
                return WBEM_E_INVALID_PARAMETER;
            }
        } else if (co) {
            co->Release();
        }
        return hr;
    }
    HRESULT WINAPI ExecMethodAsync(BSTR path, BSTR method, LONG, IWbemContext *ctx, IWbemClassObject *in_params, IWbemObjectSink *sink) override
    {
        size_t plen = 0, mlen = 0;
        if (!sink || !tt_probe_com_iface(sink, 5, true) || !path || !method ||
            !tt_peek_len(path, &plen) || !tt_peek_len(method, &mlen) || !plen || !mlen)
            return WBEM_E_INVALID_PARAMETER;
        if (in_params && !tt_probe_com_iface(in_params, 5, true)) return WBEM_E_INVALID_PARAMETER;
        tt::SelfPin<Services> self(this);
        ClassObject *co = nullptr;
        HRESULT hr = exec_method_impl(path, method, ctx, in_params, &co);
        if (!sink_addref_guarded(sink)) { if (co) co->Release(); return S_OK; }
        bool ind_ok = true;
        if (SUCCEEDED(hr) && co) {
            IWbemClassObject *obj = co;
            ind_ok = sink_indicate_guarded(sink, 1, &obj);
        }
        if (co) co->Release();
        if (ind_ok) sink_set_status_guarded(sink, WBEM_STATUS_COMPLETE, hr);
        sink_release_guarded(sink);
        return S_OK;
    }
};

/* ------------------------------------------------------------------ Async WMI Worker Pool */

struct WmiAsyncJob {
    Services *svc;
    IWbemObjectSink *sink;
    std::shared_ptr<Services::async_op> op;
    WmiAsyncJobKind kind;
    LONG flags;
    bool query_valid;
    std::string text;
    WmiAsyncJob *next_q = nullptr;
    WmiAsyncJob *next_retired = nullptr;
    bool op_unlinked = false;
    bool sink_released = false;
};

struct WmiWorkerState;

struct WmiAsyncPool {
    static constexpr int64_t kIdleSec = 15;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    WmiAsyncJob *q_head = nullptr;
    WmiAsyncJob *q_tail = nullptr;
    size_t idle = 0;
    size_t claimed = 0;
    size_t total = 0;
    size_t spawning = 0;
    WmiAsyncJob *retired_jobs = nullptr;
    WmiWorkerState *retired_states = nullptr;
    bool need_respawn = false;

    bool q_empty() const noexcept { return !q_head; }
    void q_push(WmiAsyncJob *j) noexcept
    {
        j->next_q = nullptr;
        if (q_tail) q_tail->next_q = j;
        else q_head = j;
        q_tail = j;
    }
    WmiAsyncJob *q_pop() noexcept
    {
        WmiAsyncJob *j = q_head;
        if (!j) return nullptr;
        q_head = j->next_q;
        if (!q_head) q_tail = nullptr;
        j->next_q = nullptr;
        return j;
    }
    WmiAsyncJob *q_take_all() noexcept
    {
        WmiAsyncJob *h = q_head;
        q_head = q_tail = nullptr;
        return h;
    }
    bool q_erase(WmiAsyncJob *target) noexcept
    {
        WmiAsyncJob *prev = nullptr, *cur = q_head;
        while (cur) {
            if (cur == target) {
                if (prev) prev->next_q = cur->next_q;
                else q_head = cur->next_q;
                if (q_tail == cur) q_tail = prev;
                cur->next_q = nullptr;
                return true;
            }
            prev = cur;
            cur = cur->next_q;
        }
        return false;
    }
    bool q_contains(const WmiAsyncJob *target) const noexcept
    {
        for (const WmiAsyncJob *cur = q_head; cur; cur = cur->next_q)
            if (cur == target) return true;
        return false;
    }
};

struct WmiWorkerState {
    WmiAsyncPool *pool = nullptr;
    WmiAsyncJob *active_job = nullptr;
    WmiWorkerState *next_retired = nullptr;
    bool in_wait = false;
};

static WmiAsyncPool *g_wmi_async_pool = nullptr;
static pthread_once_t g_wmi_async_atfork_once = PTHREAD_ONCE_INIT;

static DWORD WINAPI wmi_async_worker_main(void *arg);
static void wmi_async_drain_retired(void);
TT_RETIRE_DRAIN_HOOK(g_wmi_async_drain_hook, wmi_async_drain_retired)

static void wmi_async_atfork_child(void)
{
    /* Child starts with no parent worker threads and no parent mutex state. */
    __atomic_store_n(&g_wmi_async_pool, (WmiAsyncPool *)nullptr, __ATOMIC_RELAXED);
}

static WmiAsyncPool *wmi_async_pool_get(void)
{
    pthread_once(&g_wmi_async_atfork_once, [] { pthread_atfork(nullptr, nullptr, wmi_async_atfork_child); });
    WmiAsyncPool *p = __atomic_load_n(&g_wmi_async_pool, __ATOMIC_ACQUIRE);
    if (p) return p;
    auto *fresh = new (std::nothrow) WmiAsyncPool();
    if (!fresh) return nullptr;
    WmiAsyncPool *expected = nullptr;
    if (__atomic_compare_exchange_n(&g_wmi_async_pool, &expected, fresh, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return fresh;
    delete fresh;
    return expected;
}

static HANDLE wmi_async_spawn_thread(WmiAsyncPool *p)
{
    /* Mask non-synchronous signals around worker creation while keeping faults and SIG_SUSPEND unmasked. */
    sigset_t all, prev;
    sigfillset(&all);
    sigdelset(&all, SIGSEGV);
    sigdelset(&all, SIGBUS);
    sigdelset(&all, SIGFPE);
    sigdelset(&all, SIGILL);
    sigdelset(&all, SIGABRT);
    sigdelset(&all, SIGTRAP);
    sigdelset(&all, SIGSYS);
    sigdelset(&all, SIG_SUSPEND);
    pthread_sigmask(SIG_SETMASK, &all, &prev);
    DWORD err = 0;
    HANDLE t = tt_thread_create_internal(0, wmi_async_worker_main, p, 0, nullptr, &err);
    pthread_sigmask(SIG_SETMASK, &prev, nullptr);
    return t;
}

static void wmi_drain_stranded_jobs(WmiAsyncJob *stranded)
{
    bool term = tt_process_is_terminating();
    while (stranded) {
        WmiAsyncJob *job = stranded;
        stranded = job->next_q;
        job->next_q = nullptr;
        Services *svc = job->svc;
        IWbemObjectSink *sink = job->sink;
        auto op = std::move(job->op);
        bool unlinked = __atomic_load_n(&job->op_unlinked, __ATOMIC_ACQUIRE);
        bool rel_sink = !job->sink_released;
        delete job;
        if (!unlinked && svc && op) svc->unlink_async_op(op);
        if (!term && sink) {
            sink_set_status_guarded(sink, WBEM_STATUS_COMPLETE, WBEM_E_OUT_OF_MEMORY);
            if (rel_sink) sink_release_guarded(sink);
        }
        if (svc) svc->Release();
    }
}

static void wmi_repush_retired_states(void *arg)
{
    auto *list = static_cast<WmiWorkerState *>(arg);
    if (!list) return;
    WmiAsyncPool *p = __atomic_load_n(&g_wmi_async_pool, __ATOMIC_ACQUIRE);
    if (!p) return;
    WmiWorkerState *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    {
        tt::PlainLock lk(p->mu);
        tail->next_retired = p->retired_states;
        __atomic_store_n(&p->retired_states, list, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_wmi_async_drain_hook);
}

static void wmi_repush_retired_jobs(void *arg)
{
    auto *list = static_cast<WmiAsyncJob *>(arg);
    if (!list) return;
    WmiAsyncPool *p = __atomic_load_n(&g_wmi_async_pool, __ATOMIC_ACQUIRE);
    if (!p) return;
    WmiAsyncJob *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    {
        tt::PlainLock lk(p->mu);
        tail->next_retired = p->retired_jobs;
        __atomic_store_n(&p->retired_jobs, list, __ATOMIC_RELEASE);
        if (p->total == p->spawning) {
            __atomic_store_n(&p->need_respawn, true, __ATOMIC_RELEASE);
        } else if (p->idle > 0) {
            p->idle--;
            p->claimed++;
            pthread_cond_signal(&p->cv);
        }
    }
}

static void wmi_rearm_respawn(void *arg)
{
    if (!arg) return;
    WmiAsyncPool *p = __atomic_load_n(&g_wmi_async_pool, __ATOMIC_ACQUIRE);
    if (!p) return;
    tt::PlainLock lk(p->mu);
    if (arg == (void *)2) {
        if (p->spawning > 0) p->spawning--;
        if (p->total > 0) p->total--;
    }
    __atomic_store_n(&p->need_respawn, true, __ATOMIC_RELEASE);
}

/* Strictly host-only retire drain hook: frees retired worker states only;
 * NEVER spawns Windows threads or invokes guest COM Release()/SetStatus(). */
static void wmi_async_drain_retired(void)
{
    WmiAsyncPool *p = __atomic_load_n(&g_wmi_async_pool, __ATOMIC_ACQUIRE);
    if (!p) return;
    if (__builtin_expect(!__atomic_load_n(&p->retired_states, __ATOMIC_ACQUIRE), 1))
        return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_wmi_async_drain_hook);
        return;
    }

    tt::UnwindUndo states_u(nullptr, wmi_repush_retired_states, /*at_end=*/true);
    WmiWorkerState *retired_st = nullptr;
    {
        tt::SysvScopedLock lk(p->mu);
        retired_st = p->retired_states;
        __atomic_store_n(&p->retired_states, (WmiWorkerState *)nullptr, __ATOMIC_RELAXED);
        states_u.held(retired_st);
    }

    while (retired_st) {
        WmiWorkerState *cur = retired_st;
        {
            tt::NoStop ns;
            retired_st = cur->next_retired;
            cur->next_retired = nullptr;
            states_u.held(retired_st);
        }
        delete cur;
    }
    states_u.end();
}

/* Drains retired guest COM sinks, respawns a worker if needed, and drains stranded jobs;
 * called ONLY on WMI worker / unlocked WMI COM entrypoints. */
static void wmi_async_drain_com(void)
{
    wmi_async_drain_retired();
    WmiAsyncPool *p = __atomic_load_n(&g_wmi_async_pool, __ATOMIC_ACQUIRE);
    if (!p) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0))
        return;

    if (__atomic_load_n(&p->need_respawn, __ATOMIC_ACQUIRE)) {
        tt::UnwindUndo respawn_u(nullptr, wmi_rearm_respawn, /*at_end=*/true);
        bool respawn = false;
        {
            tt::SysvScopedLock lk(p->mu);
            respawn = p->need_respawn;
            __atomic_store_n(&p->need_respawn, false, __ATOMIC_RELAXED);
            if (respawn) respawn_u.held((void *)1);
        }
        if (respawn) {
            if (tt_process_is_terminating()) {
                respawn_u.held(nullptr);
            } else {
                bool do_spawn = false;
                {
                    tt::SysvScopedLock lk(p->mu);
                    const bool has_work = !p->q_empty() || p->retired_jobs != nullptr;
                    if (p->total == 0 && has_work) {
                        p->total++;
                        p->spawning++;
                        respawn_u.held((void *)2);
                        do_spawn = true;
                    } else {
                        if (p->total > 0 && p->total == p->spawning && has_work)
                            __atomic_store_n(&p->need_respawn, true, __ATOMIC_RELEASE);
                        respawn_u.held(nullptr);
                    }
                }
                if (do_spawn) {
                    HANDLE t = nullptr;
                    tt::Ref ho;
                    {
                        tt::NoStop ns;
                        t = wmi_async_spawn_thread(p);
                        if (t) {
                            {
                                tt::SysvScopedLock lk(p->mu);
                                if (p->spawning > 0) p->spawning--;
                            }
                            respawn_u.held(nullptr);
                            ho = tt::handle(t, TT_OBJ_THREAD);
                            if (ho) tt_handle_close_if(t, ho.get());
                        }
                    }
                    if (!t) {
                        tt::SysvScopedLock lk(p->mu);
                        if (p->spawning > 0) p->spawning--;
                        if (p->total > 0) p->total--;
                        respawn_u.held(nullptr);
                    }
                }
            }
        }
        respawn_u.end();
    }

    tt::UnwindUndo jobs_u(nullptr, wmi_repush_retired_jobs, /*at_end=*/true);
    WmiAsyncJob *retired_jobs = nullptr;
    WmiAsyncJob *stranded = nullptr;
    {
        tt::SysvScopedLock lk(p->mu);
        retired_jobs = p->retired_jobs;
        __atomic_store_n(&p->retired_jobs, (WmiAsyncJob *)nullptr, __ATOMIC_RELAXED);
        jobs_u.held(retired_jobs);
        if (p->total == 0 && !p->q_empty()) stranded = p->q_take_all();
    }

    bool term = tt_process_is_terminating();
    while (retired_jobs) {
        WmiAsyncJob *cur = retired_jobs;
        {
            tt::NoStop ns;
            retired_jobs = cur->next_retired;
            cur->next_retired = nullptr;
            jobs_u.held(retired_jobs);
        }
        Services *svc = cur->svc;
        IWbemObjectSink *sink = cur->sink;
        auto op = std::move(cur->op);
        bool unlinked = __atomic_load_n(&cur->op_unlinked, __ATOMIC_ACQUIRE);
        bool rel_sink = !cur->sink_released;
        delete cur;
        if (!unlinked && svc && op) svc->unlink_async_op(op);
        if (!term && rel_sink && sink) sink_release_guarded(sink);
        if (svc) svc->Release();
    }
    jobs_u.end();
    if (stranded) wmi_drain_stranded_jobs(stranded);
}

static void wmi_worker_pool_undo(void *arg)
{
    auto *st = static_cast<WmiWorkerState *>(arg);
    if (!st) return;
    WmiAsyncJob *aj = st->active_job;
    st->active_job = nullptr;
    /* Host-only at_end cleanup: aj->op keeps refcount >= 2 so erase does no heap free. */
    if (aj && !__atomic_load_n(&aj->op_unlinked, __ATOMIC_ACQUIRE) && aj->svc && aj->op) {
        aj->svc->unlink_async_op_plain(aj->op);
        __atomic_store_n(&aj->op_unlinked, true, __ATOMIC_RELEASE);
    }
    if (WmiAsyncPool *p = st->pool) {
        tt::PlainLock lk(p->mu);
        if (st->in_wait) {
            if (p->claimed > 0) p->claimed--;
            else if (p->idle > 0) p->idle--;
        }
        if (p->total > 0) p->total--;
        if (aj) {
            aj->next_retired = p->retired_jobs;
            __atomic_store_n(&p->retired_jobs, aj, __ATOMIC_RELEASE);
        }
        if (p->total == p->spawning && (!p->q_empty() || p->retired_jobs != nullptr))
            __atomic_store_n(&p->need_respawn, true, __ATOMIC_RELEASE);
        st->next_retired = p->retired_states;
        __atomic_store_n(&p->retired_states, st, __ATOMIC_RELEASE);
        if (p->idle > 0) {
            p->idle--;
            p->claimed++;
            pthread_cond_signal(&p->cv);
        }
        tt_retire_drain_mark(&g_wmi_async_drain_hook);
    }
}

static void wmi_couninit_undo(void *arg)
{
    auto cu = reinterpret_cast<void (WINAPI *)(void)>(arg);
    if (cu && !tt_unwind_ending) cu();
}

static void wmi_run_async_job(WmiWorkerState *st, WmiAsyncJob *job)
{
    typedef HRESULT (WINAPI *coinit_fn)(void *, DWORD);
    typedef void (WINAPI *couninit_fn)(void);
    static void *coinit_slot_ = nullptr;
    static void *couninit_slot_ = nullptr;
    auto coinit = (coinit_fn)tt_cached_builtin(&coinit_slot_, "ole32", "CoInitializeEx");
    auto couninit = (couninit_fn)tt_cached_builtin(&couninit_slot_, "ole32", "CoUninitialize");

    /* Non-at_end undo balances CoInitializeEx on non-local longjmp without running under at_end/tt_nosuspend. */
    tt::UnwindUndo com_undo(nullptr, wmi_couninit_undo, /*at_end=*/false);
    /* Complete on an MTA worker as Windows WMI does, leaving the pooled thread apartment-free when idle. */
    HRESULT ci = coinit ? coinit(nullptr, 0 /* COINIT_MULTITHREADED */) : E_FAIL;
    bool com_inited = (ci >= 0);
    if (com_inited && couninit) com_undo.held(reinterpret_cast<void *>(couninit));

    job->svc->run_async_payload(job->kind, job->text, job->query_valid, job->flags,
                                job->sink, job->op, job->op_unlinked);

    IWbemObjectSink *sink = job->sink;
    Services *svc = job->svc;
    {
        tt::NoStop ns;
        st->active_job = nullptr;
        job->svc = nullptr;
        job->sink_released = true;
    }
    delete job;
    if (svc) svc->Release();
    if (!tt_process_is_terminating()) sink_release_guarded(sink);
    com_undo.end();
    if (com_inited && couninit) couninit();
}

static DWORD WINAPI wmi_async_worker_main(void *arg)
{
    auto *p = static_cast<WmiAsyncPool *>(arg);
    auto *st = new (std::nothrow) WmiWorkerState{ p, nullptr, nullptr, false };
    if (!st) {
        WmiAsyncJob *stranded = nullptr;
        {
            tt::SysvScopedLock lk(p->mu);
            if (p->total > 0) p->total--;
            if (p->total == 0) {
                stranded = p->q_take_all();
            } else if (p->total == p->spawning && (!p->q_empty() || p->retired_jobs != nullptr)) {
                __atomic_store_n(&p->need_respawn, true, __ATOMIC_RELEASE);
            }
        }
        if (stranded) wmi_drain_stranded_jobs(stranded);
        return 0;
    }
    tt::UnwindUndo pool_undo(st, wmi_worker_pool_undo, /*at_end=*/true);
    int64_t deadline_ns = -1;
    for (;;) {
        WmiAsyncJob *job = nullptr;
        bool do_drain = false;
        {
            tt::SysvScopedLock lk(p->mu);
            while (p->q_empty()) {
                if (tt_process_is_terminating() || tt_process_only_exiter()) {
                    if (p->total > 0) p->total--;
                    pool_undo.held(nullptr);
                    lk.unlock();
                    pool_undo.end();
                    delete st;
                    return 0;
                }
                if (p->retired_jobs || p->retired_states) {
                    do_drain = true;
                    break;
                }
                if (deadline_ns < 0) {
                    tt_host_time t = tt_host_clock(CLOCK_MONOTONIC);
                    deadline_ns = (t.sec + WmiAsyncPool::kIdleSec) * 1000000000LL + t.nsec;
                }
                p->idle++;
                st->in_wait = true;
                bool waited = tt_cond_wait_look(&p->cv, &p->mu, deadline_ns);
                st->in_wait = false;
                if (p->claimed > 0) p->claimed--; else if (p->idle > 0) p->idle--;
                if (!waited && p->q_empty() && !p->retired_jobs && !p->retired_states) {
                    if (p->total > 0) p->total--;
                    pool_undo.held(nullptr);
                    lk.unlock();
                    pool_undo.end();
                    delete st;
                    return 0;
                }
            }
            if (!do_drain) {
                job = p->q_pop();
                st->active_job = job;   /* bound under p->mu so TerminateThread cannot leak job */
            }
            deadline_ns = -1;
        }
        if (do_drain) {
            wmi_async_drain_com();
            continue;
        }
        if (tt_process_is_terminating() || tt_process_only_exiter()) {
            Services *svc = job->svc;
            auto op = std::move(job->op);
            {
                tt::NoStop ns;
                st->active_job = nullptr;
            }
            delete job;
            if (svc && op) svc->unlink_async_op(op);
            if (svc) svc->Release();
            continue;
        }
        wmi_run_async_job(st, job);
        wmi_async_drain_com();
    }
}

static bool wmi_async_enqueue(WmiAsyncJob *job)
{
    WmiAsyncPool *p = wmi_async_pool_get();
    if (!p) return false;
    wmi_async_drain_com();
    WmiAsyncJob *stranded = nullptr;
    bool ok = false;
    tt::Ref ho;
    {
        tt::NoStop ns;
        {
            tt::SysvScopedLock lk(p->mu);
            p->q_push(job);
            if (p->idle > 0) {
                p->idle--;
                p->claimed++;
                pthread_cond_signal(&p->cv);
                return true;
            }
            p->total++;
            p->spawning++;
        }

        HANDLE t = wmi_async_spawn_thread(p);
        if (t) {
            {
                tt::SysvScopedLock lk(p->mu);
                if (p->spawning > 0) p->spawning--;
            }
            ho = tt::handle(t, TT_OBJ_THREAD);
            if (ho) tt_handle_close_if(t, ho.get());
            return true;
        }

        tt::SysvScopedLock lk(p->mu);
        if (p->spawning > 0) p->spawning--;
        if (p->total > 0) p->total--;
        if (!p->q_contains(job)) {
            ok = true;   /* another live worker already claimed it */
        } else if (p->total > p->spawning) {
            /* At least one confirmed-live worker exists to drain p->q. */
            if (p->idle > 0) { p->idle--; p->claimed++; pthread_cond_signal(&p->cv); }
            ok = true;
        } else {
            p->q_erase(job);
            if (p->total == 0 && !p->q_empty()) stranded = p->q_take_all();
            ok = false;
        }
    }
    if (stranded) wmi_drain_stranded_jobs(stranded);
    return ok;
}

HRESULT Services::queue_async(WmiAsyncJobKind kind, std::string &&text, bool query_valid, LONG flags, IWbemObjectSink *sink)
{
    if (tt_process_is_terminating()) return (HRESULT)0x80041033L /* WBEM_E_SHUTTING_DOWN */;
    if (!sink_addref_guarded(sink)) return S_OK;
    auto op = tt::try_make_shared<async_op>(async_op{ sink, false });
    if (!op) { sink_release_guarded(sink); return WBEM_E_OUT_OF_MEMORY; }
    auto *job = new (std::nothrow) WmiAsyncJob{ this, sink, op, kind, flags, query_valid, std::move(text) };
    if (!job) { sink_release_guarded(sink); return WBEM_E_OUT_OF_MEMORY; }
    {
        tt::SysvScopedLock lk2(async_lock_);
        if (!tt::try_vec_grow(active_ops_, active_ops_.size() + 1)) {
            lk2.unlock();
            delete job;
            sink_release_guarded(sink);
            return WBEM_E_OUT_OF_MEMORY;
        }
        active_ops_.push_back(op);
    }
    AddRef();   /* job's strong ref to Services */
    if (!wmi_async_enqueue(job)) {
        unlink_async_op(op);
        delete job;
        sink_release_guarded(sink);
        Release();
        return WBEM_E_OUT_OF_MEMORY;
    }
    return S_OK;
}

/* ------------------------------------------------------------------ IUnsecuredApartment / IWbemUnsecuredApartment */

class SinkStub final : public tt::Com<SinkStub, IWbemObjectSink> {
    LONG own_refs_ = 1;
    IWbemObjectSink *inner_;
    explicit SinkStub(IWbemObjectSink *owned) : inner_(owned) {}
public:
    static SinkStub *create(IWbemObjectSink *s)
    {
        if (!s || !tt::com_addref_safe(s)) return nullptr;
        auto *ss = new (std::nothrow) SinkStub(s);
        if (!ss) tt::com_release_safe(s);
        return ss;
    }
    ~SinkStub() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<SinkStub *>(p);
        if (!self || tt_unwind_ending) return;
        IWbemObjectSink *in = self->inner_;
        self->inner_ = nullptr;
        delete self;
        if (in) tt::com_release_safe(in);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWbemObjectSink }); }
    HRESULT WINAPI Indicate(LONG count, IWbemClassObject **objs) override
    {
        tt::SelfPin<SinkStub> pin(this);
        if (!tt_probe_com_iface(inner_, 5, true)) return WBEM_E_FAILED;
        tt::AppCall app;
        return inner_->Indicate(count, objs);
    }
    HRESULT WINAPI SetStatus(LONG flags, HRESULT hr, BSTR param, IWbemClassObject *obj) override
    {
        tt::SelfPin<SinkStub> pin(this);
        if (!tt_probe_com_iface(inner_, 5, true)) return WBEM_E_FAILED;
        tt::AppCall app;
        return inner_->SetStatus(flags, hr, param, obj);
    }
};

class UnsecuredApartment final : public tt::Com<UnsecuredApartment, IWbemUnsecuredApartment> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IUnsecuredApartment, &IID_IWbemUnsecuredApartment });
    }
    HRESULT WINAPI CreateObjectStub(tt::IUnknown *object, tt::IUnknown **stub) override
    {
        if (!stub || !tt_mem_writable(stub, sizeof(*stub))) return WBEM_E_INVALID_PARAMETER;
        if (!tt::com_clear(stub)) return WBEM_E_INVALID_PARAMETER;
        if (!object || !tt_probe_com_iface(object, 3, true)) return WBEM_E_INVALID_PARAMETER;
        IWbemObjectSink *sink = nullptr;
        HRESULT qhr;
        GUID giid = IID_IWbemObjectSink;
        { tt::AppCall app; qhr = object->QueryInterface(giid, (void **)&sink); }
        if (SUCCEEDED(qhr) && sink) {
            tt::CallRefs refs;
            refs.hold(sink, [](void *p) { tt::com_release_safe(static_cast<IWbemObjectSink *>(p)); });
            if (!tt_probe_com_iface(sink, 5, true)) return WBEM_E_INVALID_PARAMETER;
            SinkStub *ss = SinkStub::create(sink);
            if (!ss) return WBEM_E_OUT_OF_MEMORY;
            refs.hold(ss);
            refs.undo(sink);
            if (!wmi_poke_ptr(stub, static_cast<tt::IUnknown *>(ss))) return WBEM_E_INVALID_PARAMETER;
            refs.give(ss);
            return S_OK;
        }
        if (!tt::com_addref_safe(object)) return WBEM_E_INVALID_PARAMETER;
        if (!wmi_poke_ptr(stub, object)) {
            tt::com_release_safe(object);
            return WBEM_E_INVALID_PARAMETER;
        }
        return S_OK;
    }
    HRESULT WINAPI CreateSinkStub(IWbemObjectSink *sink, DWORD flags, LPCWSTR reserved, IWbemObjectSink **stub) override
    {
        (void)flags;
        if (!stub || !tt_mem_writable(stub, sizeof(*stub))) return WBEM_E_INVALID_PARAMETER;
        if (!tt::com_clear(stub)) return WBEM_E_INVALID_PARAMETER;
        if (!sink || !tt_probe_com_iface(sink, 5, true) || reserved != nullptr) return WBEM_E_INVALID_PARAMETER;
        SinkStub *ss = SinkStub::create(sink);
        if (!ss) return WBEM_E_OUT_OF_MEMORY;
        if (!wmi_poke_ptr(stub, static_cast<IWbemObjectSink *>(ss))) {
            ss->Release();
            return WBEM_E_INVALID_PARAMETER;
        }
        return S_OK;
    }
};

/* ------------------------------------------------------------------ IWbemHiPerfEnum + IWbemRefresher / IWbemConfigureRefresher */

template <class T> struct WmiBox {
    T *p;
    LONG refs;
    static WmiBox *make(T *obj)
    {
        if (!obj || !tt::com_addref_safe(obj)) return nullptr;
        WmiBox *b = new (std::nothrow) WmiBox{ obj, 1 };
        if (!b) tt::com_release_safe(obj);
        return b;
    }
    void retain() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            T *old = p;
            delete this;
            if (!tt_unwind_ending) tt::com_release_safe(old);
        }
    }
    static void drop_fn(void *x) { if (x && !tt_unwind_ending) static_cast<WmiBox *>(x)->release(); }
};

class HiPerfEnum final : public WmiCom<HiPerfEnum, IWbemHiPerfEnum> {
    struct item { LONG id; WmiBox<IWbemObjectAccess> *obj; };
    struct BoxList {
        WmiBox<IWbemObjectAccess> **arr = nullptr;
        size_t n = 0;
        void drain()
        {
            while (n) {
                auto *b = arr[--n];
                arr[n] = nullptr;
                if (b) b->release();
            }
        }
        ~BoxList() { free(arr); }
        static void cleanup(void *p)
        {
            auto *bl = static_cast<BoxList *>(p);
            if (!bl || tt_unwind_ending) return;
            if (bl->n) {
                tt::UnwindUndo rearm(bl, cleanup);
                bl->drain();
                rearm.end();
            }
            delete bl;
        }
    };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    item *items_ = nullptr;
    size_t items_n_ = 0;
    size_t items_cap_ = 0;
    bool reserve_items_locked(size_t need)
    {
        if (need <= items_cap_) return true;
        size_t cap = items_cap_ ? items_cap_ : 8;
        while (cap < need) {
            if (cap > SIZE_MAX / 2) { cap = need; break; }
            cap *= 2;
        }
        size_t bytes = 0;
        if (!tt::checked_mul(cap, sizeof(item), &bytes)) {
            cap = need;
            if (!tt::checked_mul(cap, sizeof(item), &bytes)) return false;
        }
        item *np = static_cast<item *>(realloc(items_, bytes));
        if (!np && cap > need) {
            cap = need;
            if (!tt::checked_mul(cap, sizeof(item), &bytes)) return false;
            np = static_cast<item *>(realloc(items_, bytes));
        }
        if (!np) return false;
        items_ = np;
        items_cap_ = cap;
        return true;
    }
public:
    HiPerfEnum() = default;
    ~HiPerfEnum()
    {
        free(items_);
        pthread_mutex_destroy(&lock_);
    }
    static void destroy(void *p)
    {
        auto *self = static_cast<HiPerfEnum *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->items_n_) {
            tt::UnwindUndo rearm(self, destroy);
            while (self->items_n_) {
                auto *obj = self->items_[--self->items_n_].obj;
                self->items_[self->items_n_].obj = nullptr;
                if (obj) obj->release();
            }
            rearm.end();
        }
        delete self;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWbemHiPerfEnum }); }
    HRESULT WINAPI AddObjects(LONG flags, ULONG count, LONG *ids, IWbemObjectAccess **objs) override
    {
        if (flags != 0 || (count && (!ids || !objs))) return WBEM_E_INVALID_PARAMETER;
        if (count && (!tt_probe_read_array(ids, count, sizeof(LONG)) ||
                      !tt_probe_read_array(objs, count, sizeof(IWbemObjectAccess *))))
            return WBEM_E_INVALID_PARAMETER;
        tt::SelfPin<HiPerfEnum> self_pin(this);
        struct AddState {
            LONG *ids = nullptr;
            IWbemObjectAccess **objs = nullptr;
            WmiBox<IWbemObjectAccess> **boxes = nullptr;
            ULONG nboxes = 0;
            void drain_boxes()
            {
                while (nboxes) {
                    auto *b = boxes[--nboxes];
                    boxes[nboxes] = nullptr;
                    if (b) b->release();
                }
            }
            ~AddState() { free(ids); free(objs); free(boxes); }
            static void cleanup(void *p)
            {
                auto *st = static_cast<AddState *>(p);
                if (!st) return;
                if (!tt_unwind_ending) {
                    tt::UnwindUndo rearm(st, cleanup);
                    st->drain_boxes();
                    rearm.end();
                }
                delete st;
            }
        };
        auto *st = new (std::nothrow) AddState();
        if (!st) return E_OUTOFMEMORY;
        tt::UnwindUndo st_undo(st, AddState::cleanup);
        if (count) {
            size_t id_bytes = 0, obj_bytes = 0, box_bytes = 0;
            if (!tt::checked_mul((size_t)count, sizeof(LONG), &id_bytes) ||
                !tt::checked_mul((size_t)count, sizeof(IWbemObjectAccess *), &obj_bytes) ||
                !tt::checked_mul((size_t)count, sizeof(WmiBox<IWbemObjectAccess> *), &box_bytes)) {
                st_undo.back(); st_undo.end(); delete st;
                return E_OUTOFMEMORY;
            }
            st->ids = (LONG *)malloc(id_bytes);
            st->objs = (IWbemObjectAccess **)malloc(obj_bytes);
            st->boxes = (WmiBox<IWbemObjectAccess> **)calloc(count, sizeof(WmiBox<IWbemObjectAccess> *));
            if (!st->ids || !st->objs || !st->boxes) {
                st_undo.back(); st_undo.end(); delete st;
                return E_OUTOFMEMORY;
            }
            if (!tt_peek_copy(st->ids, ids, id_bytes) || !tt_peek_copy(st->objs, objs, obj_bytes)) {
                st_undo.back(); st_undo.end(); delete st;
                return WBEM_E_INVALID_PARAMETER;
            }
        }
        for (ULONG i = 0; i < count; i++) {
            if (!st->objs[i] || !tt_probe_com_iface(st->objs[i], 3, true)) {
                st_undo.back();
                st_undo.end();
                delete st;
                return WBEM_E_INVALID_PARAMETER;
            }
        }
        for (ULONG i = 0; i < count; i++) {
            WmiBox<IWbemObjectAccess> *b = WmiBox<IWbemObjectAccess>::make(st->objs[i]);
            if (!b) {
                st->drain_boxes();
                st_undo.back();
                st_undo.end();
                delete st;
                return E_OUTOFMEMORY;
            }
            st->boxes[st->nboxes++] = b;
        }
        HRESULT hr = S_OK;
        tt::SysvScopedLock lk2(lock_);
        size_t need = 0;
        if (count && (!tt::checked_add(items_n_, (size_t)count, &need) || !reserve_items_locked(need))) {
            hr = E_OUTOFMEMORY;
        } else {
            for (ULONG i = 0; i < count; i++) {
                bool dup = false;
                for (size_t j = 0; j < items_n_; j++) if (items_[j].id == st->ids[i]) { dup = true; break; }
                if (dup) { hr = WBEM_E_FAILED; break; }
                items_[items_n_++] = { st->ids[i], st->boxes[i] };
                st->boxes[i] = nullptr;
            }
        }
        lk2.unlock();
        st->drain_boxes();
        st_undo.back();
        st_undo.end();
        delete st;
        return hr;
    }
    HRESULT WINAPI RemoveObjects(LONG flags, ULONG count, LONG *ids) override
    {
        if (flags != 0 || (count && (!ids || !tt_probe_read_array(ids, count, sizeof(LONG)))))
            return WBEM_E_INVALID_PARAMETER;
        if (!count) return S_OK;
        tt::SelfPin<HiPerfEnum> self_pin(this);
        auto *doomed = new (std::nothrow) BoxList();
        if (!doomed) return E_OUTOFMEMORY;
        tt::UnwindUndo doomed_undo(doomed, BoxList::cleanup);
        HRESULT hr = S_OK;
        {
            tt::TryBuf local_buf;
            if (!local_buf.append(ids, (size_t)count * sizeof(LONG))) {
                doomed_undo.back();
                doomed_undo.end();
                delete doomed;
                return E_OUTOFMEMORY;
            }
            const LONG *local_ids = reinterpret_cast<const LONG *>(local_buf.data());
            tt::SysvScopedLock lk2(lock_);
            size_t max_rm = std::min<size_t>((size_t)count, items_n_);
            if (max_rm) {
                size_t bytes = 0;
                if (!tt::checked_mul(max_rm, sizeof(WmiBox<IWbemObjectAccess> *), &bytes) ||
                    !(doomed->arr = static_cast<WmiBox<IWbemObjectAccess> **>(malloc(bytes)))) {
                    hr = E_OUTOFMEMORY;
                } else {
                    for (ULONG i = 0; i < count; i++) {
                        for (size_t j = 0; j < items_n_; j++) {
                            if (items_[j].id == local_ids[i]) {
                                doomed->arr[doomed->n++] = items_[j].obj;
                                if (j + 1 < items_n_) memmove(&items_[j], &items_[j + 1], (items_n_ - j - 1) * sizeof(item));
                                items_n_--;
                                break;
                            }
                        }
                    }
                }
            }
            lk2.unlock();
        }
        doomed->drain();
        doomed_undo.back();
        doomed_undo.end();
        delete doomed;
        return hr;
    }
    HRESULT WINAPI GetObjects(LONG flags, ULONG count, IWbemObjectAccess **objs, ULONG *returned) override
    {
        if (flags != 0 || !returned || !tt_mem_writable(returned, sizeof(*returned)) || (count && !objs))
            return WBEM_E_INVALID_PARAMETER;
        tt::SelfPin<HiPerfEnum> self_pin(this);
        struct GetObjState {
            WmiBox<IWbemObjectAccess> **boxes = nullptr;
            size_t nboxes = 0;
            IWbemObjectAccess **raw = nullptr;
            uint8_t *added = nullptr;
            size_t nraw = 0;
            void drain()
            {
                while (nraw) {
                    size_t idx = --nraw;
                    IWbemObjectAccess *p = raw[idx];
                    uint8_t did = added[idx];
                    raw[idx] = nullptr;
                    added[idx] = 0;
                    if (did && p) tt::com_release_safe(p);
                }
                while (nboxes) {
                    auto *b = boxes[--nboxes];
                    boxes[nboxes] = nullptr;
                    if (b) b->release();
                }
            }
            ~GetObjState() { free(added); free(raw); free(boxes); }
            static void cleanup(void *p)
            {
                auto *s = static_cast<GetObjState *>(p);
                if (!s) return;
                if (!tt_unwind_ending) {
                    tt::UnwindUndo rearm(s, cleanup);
                    s->drain();
                    rearm.end();
                }
                delete s;
            }
        };
        auto *st = new (std::nothrow) GetObjState();
        if (!st) return E_OUTOFMEMORY;
        tt::UnwindUndo st_undo(st, GetObjState::cleanup);
        ULONG n = 0;
        bool oom = false;
        tt::SysvScopedLock lk2(lock_);
        n = (ULONG)items_n_;
        if (count >= n && n) {
            size_t bbytes = 0, rbytes = 0;
            if (!tt::checked_mul((size_t)n, sizeof(WmiBox<IWbemObjectAccess> *), &bbytes) ||
                !tt::checked_mul((size_t)n, sizeof(IWbemObjectAccess *), &rbytes) ||
                !(st->boxes = static_cast<WmiBox<IWbemObjectAccess> **>(malloc(bbytes))) ||
                !(st->raw = static_cast<IWbemObjectAccess **>(malloc(rbytes))) ||
                !(st->added = static_cast<uint8_t *>(malloc((size_t)n)))) {
                oom = true;
            } else {
                for (ULONG i = 0; i < n; i++) { items_[i].obj->retain(); st->boxes[st->nboxes++] = items_[i].obj; }
            }
        }
        lk2.unlock();
        if (oom) { st_undo.back(); st_undo.end(); delete st; return E_OUTOFMEMORY; }
        if (count < n) {
            bool ok = wmi_poke_u32(returned, n);
            st_undo.back(); st_undo.end(); delete st;
            return ok ? WBEM_E_BUFFER_TOO_SMALL : WBEM_E_INVALID_PARAMETER;
        }
        if (n == 0) {
            bool ok = wmi_poke_u32(returned, 0);
            st_undo.back(); st_undo.end(); delete st;
            return ok ? S_OK : WBEM_E_INVALID_PARAMETER;
        }
        size_t arr_bytes = (size_t)n * sizeof(IWbemObjectAccess *);
        if (!tt_mem_writable(objs, arr_bytes) || !tt_mem_writable(returned, sizeof(*returned))) {
            st->drain();
            st_undo.back(); st_undo.end(); delete st;
            return WBEM_E_INVALID_PARAMETER;
        }
        for (ULONG i = 0; i < n; i++) {
            IWbemObjectAccess *raw = st->boxes[i]->p;
            bool did = tt::com_addref_safe(raw);
            st->raw[i] = raw;
            st->added[i] = did ? 1u : 0u;
            st->nraw = (size_t)(i + 1);
        }
        bool wrote = tt_mem_writable(objs, arr_bytes) && tt_mem_writable(returned, sizeof(*returned)) &&
                     tt_poke_copy(objs, st->raw, arr_bytes);
        if (wrote && !wmi_poke_u32(returned, n)) {
            tt_poke_zero(objs, arr_bytes);
            wrote = false;
        }
        HRESULT hr = S_OK;
        if (wrote) {
            st->nraw = 0; /* ownership transferred to caller */
        } else {
            (void)wmi_poke_u32(returned, 0);
            hr = WBEM_E_INVALID_PARAMETER;
        }
        st->drain();
        st_undo.back();
        st_undo.end();
        delete st;
        return hr;
    }
    HRESULT WINAPI RemoveAll(LONG flags) override
    {
        if (flags != 0) return WBEM_E_INVALID_PARAMETER;
        tt::SelfPin<HiPerfEnum> self_pin(this);
        struct AllState {
            item *arr = nullptr;
            size_t n = 0;
            void drain()
            {
                while (n) {
                    auto *b = arr[--n].obj;
                    arr[n].obj = nullptr;
                    if (b) b->release();
                }
            }
            ~AllState() { free(arr); }
            static void cleanup(void *p)
            {
                auto *s = static_cast<AllState *>(p);
                if (!s) return;
                if (!tt_unwind_ending) {
                    tt::UnwindUndo rearm(s, cleanup);
                    s->drain();
                    rearm.end();
                }
                delete s;
            }
        };
        auto *doomed = new (std::nothrow) AllState();
        if (!doomed) return E_OUTOFMEMORY;
        tt::UnwindUndo doomed_undo(doomed, AllState::cleanup);
        tt::SysvScopedLock lk2(lock_);
        doomed->arr = items_;
        doomed->n = items_n_;
        items_ = nullptr;
        items_n_ = 0;
        items_cap_ = 0;
        lk2.unlock();
        doomed->drain();
        doomed_undo.back();
        doomed_undo.end();
        delete doomed;
        return S_OK;
    }
};

class Refresher final : public WmiCom<Refresher, IWbemRefresher> {
    struct obj_entry { LONG id; WmiBox<IWbemServices> *ns; std::u16string path; WmiBox<IWbemClassObject> *obj; };
    struct enum_entry { LONG id; WmiBox<IWbemServices> *ns; std::u16string cls; WmiBox<HiPerfEnum> *en; };
    struct child_entry { LONG id; WmiBox<IWbemRefresher> *child; };

    /* Tear-off member for IWbemConfigureRefresher (no multiple inheritance across the COM ABI) */
    class ConfigureTearOff final : public IWbemConfigureRefresher {
        Refresher *o_;
    public:
        explicit ConfigureTearOff(Refresher *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI AddObjectByPath(IWbemServices *ns, LPCWSTR path, LONG flags, IWbemContext *ctx, IWbemClassObject **out, LONG *id) override
        { return o_->add_object_by_path(ns, path, flags, ctx, out, id); }
        HRESULT WINAPI AddObjectByTemplate(IWbemServices *ns, IWbemClassObject *tmpl, LONG flags, IWbemContext *ctx, IWbemClassObject **out, LONG *id) override
        { return o_->add_object_by_template(ns, tmpl, flags, ctx, out, id); }
        HRESULT WINAPI AddRefresher(IWbemRefresher *refresher, LONG flags, LONG *id) override
        { return o_->add_refresher(refresher, flags, id); }
        HRESULT WINAPI Remove(LONG id, LONG flags) override
        { return o_->remove_item(id, flags); }
        HRESULT WINAPI AddEnum(IWbemServices *ns, LPCWSTR cls, LONG flags, IWbemContext *ctx, IWbemHiPerfEnum **out, LONG *id) override
        { return o_->add_enum(ns, cls, flags, ctx, out, id); }
    };

    ConfigureTearOff cfg_{ this };
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    LONG next_id_ = 1;
    std::vector<obj_entry> objs_;
    std::vector<enum_entry> enums_;
    std::vector<child_entry> children_;

    static HRESULT populate_hiperf(IWbemServices *ns, const std::u16string &cls, HiPerfEnum *he)
    {
        if (!ns || !tt_probe_com_iface(ns, 19, true)) return WBEM_E_INVALID_PARAMETER;
        tt::CallRefs refs;
        IEnumWbemClassObject *e = nullptr;
        BSTR bcls = bstr(cls);
        if (bcls) refs.hold(bcls, [](void *p) { tt_SysFreeString(static_cast<BSTR>(p)); });
        HRESULT hr;
        { tt::AppCall app; hr = ns->CreateInstanceEnum(bcls, 0, nullptr, &e); }
        if (bcls) refs.undo(bcls);
        if (FAILED(hr) || !e) return FAILED(hr) ? hr : WBEM_E_FAILED;
        refs.hold(e, [](void *p) { tt::com_release_safe(static_cast<IEnumWbemClassObject *>(p)); });
        if (!tt_probe_com_iface(e, 5, true)) return WBEM_E_FAILED;
        he->RemoveAll(0);
        LONG idx = 1;
        for (;;) {
            IWbemClassObject *co = nullptr; ULONG got = 0;
            HRESULT nhr;
            { tt::AppCall app; nhr = e->Next(0, 1, &co, &got); }
            if (FAILED(nhr) || got == 0 || !co) break;
            refs.hold(co, [](void *p) { tt::com_release_safe(static_cast<IWbemClassObject *>(p)); });
            if (!tt_probe_com_iface(co, 3, true)) break;
            IWbemObjectAccess *acc = nullptr;
            HRESULT qhr;
            GUID iid = IID_IWbemObjectAccess;
            { tt::AppCall app; qhr = co->QueryInterface(iid, (void **)&acc); }
            if (SUCCEEDED(qhr) && acc) {
                refs.hold(acc, [](void *p) { tt::com_release_safe(static_cast<IWbemObjectAccess *>(p)); });
                if (tt_probe_com_iface(acc, 3, true)) {
                    LONG id = idx++;
                    he->AddObjects(0, 1, &id, &acc);
                }
                refs.undo(acc);
            }
            refs.undo(co);
            if (nhr == WBEM_S_FALSE) break;
        }
        refs.undo(e);
        return S_OK;
    }

public:
    Refresher() = default;
    ~Refresher()
    {
        pthread_mutex_destroy(&lock_);
    }
    static void destroy(void *p)
    {
        auto *self = static_cast<Refresher *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::UnwindUndo rearm(self, destroy);
            while (!self->objs_.empty()) {
                auto &e = self->objs_.back();
                if (auto *ns = e.ns) { e.ns = nullptr; ns->release(); continue; }
                if (auto *obj = e.obj) { e.obj = nullptr; obj->release(); continue; }
                self->objs_.pop_back();
            }
            while (!self->enums_.empty()) {
                auto &e = self->enums_.back();
                if (auto *ns = e.ns) { e.ns = nullptr; ns->release(); continue; }
                if (auto *en = e.en) { e.en = nullptr; en->release(); continue; }
                self->enums_.pop_back();
            }
            while (!self->children_.empty()) {
                auto *c = self->children_.back().child;
                self->children_.pop_back();
                if (c) c->release();
            }
            rearm.end();
        }
        delete self;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IWbemConfigureRefresher) {
            AddRef();
            IWbemConfigureRefresher *p = &cfg_;
            return tt_com_qi_publish_ref(out, p, p);
        }
        return qi(g, out, { &IID_IWbemRefresher });
    }

    HRESULT add_object_by_path(IWbemServices *ns, LPCWSTR path, LONG flags, IWbemContext *ctx, IWbemClassObject **out, LONG *id)
    {
        (void)flags;
        if (!out || !tt_mem_writable(out, sizeof(*out))) return WBEM_E_INVALID_PARAMETER;
        if (id && !tt_mem_writable(id, sizeof(*id))) return WBEM_E_INVALID_PARAMETER;
        if (!tt::com_clear(out)) return WBEM_E_INVALID_PARAMETER;
        tt::SelfPin<Refresher> self_pin(this);
        tt::CallRefs refs;
        auto *spath = new (std::nothrow) std::u16string();
        if (!spath) return E_OUTOFMEMORY;
        refs.hold(spath, [](void *p) { delete static_cast<std::u16string *>(p); });
        if (!ns || !tt_probe_com_iface(ns, 7, true) || !path || !tt_read_guest_wstr(path, *spath) || spath->empty())
            return WBEM_E_INVALID_PARAMETER;
        if (ctx && !tt_probe_com_iface(ctx, 3, true)) return WBEM_E_INVALID_PARAMETER;
        BSTR bp = bstr(*spath);
        if (bp) refs.hold(bp, [](void *p) { tt_SysFreeString(static_cast<BSTR>(p)); });
        IWbemClassObject *co = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = ns->GetObject(bp, 0, ctx, &co, nullptr); }
        if (SUCCEEDED(hr) && co) refs.hold(co, [](void *p) { tt::com_release_safe(static_cast<IWbemClassObject *>(p)); });
        if (bp) refs.undo(bp);
        if (FAILED(hr) || !co) return FAILED(hr) ? hr : WBEM_E_NOT_FOUND;
        if (!tt_probe_com_iface(co, 6, true)) return WBEM_E_FAILED;
        auto *ns_box = WmiBox<IWbemServices>::make(ns);
        if (!ns_box) return E_OUTOFMEMORY;
        refs.hold(ns_box, WmiBox<IWbemServices>::drop_fn);
        auto *co_box = WmiBox<IWbemClassObject>::make(co);
        if (!co_box) return E_OUTOFMEMORY;
        refs.hold(co_box, WmiBox<IWbemClassObject>::drop_fn);
        if (!tt_mem_writable(out, sizeof(*out)) || (id && !tt_mem_writable(id, sizeof(*id))))
            return WBEM_E_INVALID_PARAMETER;
        HRESULT commit_hr = WBEM_E_INVALID_PARAMETER;
        {
            tt::SysvScopedLock l(lock_);
            LONG new_id = next_id_;
            if (!tt::try_vec_grow(objs_, objs_.size() + 1)) {
                commit_hr = WBEM_E_OUT_OF_MEMORY;
            } else if (wmi_poke_ptr(out, co)) {
                if (!id || wmi_poke_u32(id, (uint32_t)new_id)) {
                    next_id_ = new_id + 1;
                    objs_.push_back({ new_id, ns_box, std::move(*spath), co_box });
                    refs.give(co_box);
                    refs.give(ns_box);
                    refs.give(co);
                    commit_hr = S_OK;
                } else {
                    (void)tt::com_clear(out);
                }
            }
        }
        return commit_hr;
    }

    HRESULT add_object_by_template(IWbemServices *ns, IWbemClassObject *tmpl, LONG flags, IWbemContext *ctx, IWbemClassObject **out, LONG *id)
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return WBEM_E_INVALID_PARAMETER;
        if (id && !tt_mem_writable(id, sizeof(*id))) return WBEM_E_INVALID_PARAMETER;
        if (!tt::com_clear(out)) return WBEM_E_INVALID_PARAMETER;
        if (!ns || !tt_probe_com_iface(ns, 7, true) || !tmpl || !tt_probe_com_iface(tmpl, 13, true))
            return WBEM_E_INVALID_PARAMETER;
        if (ctx && !tt_probe_com_iface(ctx, 3, true)) return WBEM_E_INVALID_PARAMETER;
        tt::SelfPin<Refresher> self_pin(this);
        tt::CallRefs refs;
        auto *rp = static_cast<VARIANT *>(tt_heap_alloc(sizeof(VARIANT), true));
        if (!rp) return E_OUTOFMEMORY;
        tt_VariantInit(rp);
        refs.hold(rp, [](void *p) { auto *v = static_cast<VARIANT *>(p); VARIANT tmp = *v; tt_heap_free(v); tt_VariantClear(&tmp); });
        HRESULT hr = wmi_guest_get(tmpl, u"__RELPATH", rp);
        WCHAR ch0 = 0;
        if (SUCCEEDED(hr) && rp->vt == VT_BSTR && rp->bstrVal) {
            if (!tt_peek_copy(&ch0, rp->bstrVal, sizeof(ch0))) {
                rp->vt = VT_EMPTY;
                rp->bstrVal = nullptr;
            } else if (ch0) {
                hr = add_object_by_path(ns, rp->bstrVal, flags, ctx, out, id);
                return hr;
            }
        }
        refs.undo(rp);
        /* fallback: clone template directly */
        IWbemClassObject *clone = nullptr;
        { tt::AppCall app; hr = tmpl->Clone(&clone); }
        if (FAILED(hr) || !clone) return FAILED(hr) ? hr : WBEM_E_FAILED;
        refs.hold(clone, [](void *p) { tt::com_release_safe(static_cast<IWbemClassObject *>(p)); });
        if (!tt_probe_com_iface(clone, 6, true)) return WBEM_E_FAILED;
        auto *ns_box = WmiBox<IWbemServices>::make(ns);
        if (!ns_box) return E_OUTOFMEMORY;
        refs.hold(ns_box, WmiBox<IWbemServices>::drop_fn);
        auto *cl_box = WmiBox<IWbemClassObject>::make(clone);
        if (!cl_box) return E_OUTOFMEMORY;
        refs.hold(cl_box, WmiBox<IWbemClassObject>::drop_fn);
        if (!tt_mem_writable(out, sizeof(*out)) || (id && !tt_mem_writable(id, sizeof(*id))))
            return WBEM_E_INVALID_PARAMETER;
        HRESULT commit_hr = WBEM_E_INVALID_PARAMETER;
        {
            tt::SysvScopedLock l(lock_);
            LONG new_id = next_id_;
            if (!tt::try_vec_grow(objs_, objs_.size() + 1)) {
                commit_hr = WBEM_E_OUT_OF_MEMORY;
            } else if (wmi_poke_ptr(out, clone)) {
                if (!id || wmi_poke_u32(id, (uint32_t)new_id)) {
                    next_id_ = new_id + 1;
                    objs_.push_back({ new_id, ns_box, u"", cl_box });
                    refs.give(cl_box);
                    refs.give(ns_box);
                    refs.give(clone);
                    commit_hr = S_OK;
                } else {
                    (void)tt::com_clear(out);
                }
            }
        }
        return commit_hr;
    }

    HRESULT add_refresher(IWbemRefresher *child, LONG flags, LONG *id)
    {
        (void)flags;
        if (id && !tt_mem_writable(id, sizeof(*id))) return WBEM_E_INVALID_PARAMETER;
        if (!child || child == static_cast<IWbemRefresher *>(this) || !tt_probe_com_iface(child, 4, true))
            return WBEM_E_INVALID_PARAMETER;
        tt::SelfPin<Refresher> self_pin(this);
        tt::CallRefs refs;
        auto *ch_box = WmiBox<IWbemRefresher>::make(child);
        if (!ch_box) return E_OUTOFMEMORY;
        refs.hold(ch_box, WmiBox<IWbemRefresher>::drop_fn);
        HRESULT commit_hr = WBEM_E_INVALID_PARAMETER;
        {
            tt::SysvScopedLock l(lock_);
            LONG new_id = next_id_;
            if (!tt::try_vec_grow(children_, children_.size() + 1)) {
                commit_hr = WBEM_E_OUT_OF_MEMORY;
            } else if (!id || wmi_poke_u32(id, (uint32_t)new_id)) {
                next_id_ = new_id + 1;
                children_.push_back({ new_id, ch_box });
                refs.give(ch_box);
                commit_hr = S_OK;
            }
        }
        return commit_hr;
    }

    HRESULT add_enum(IWbemServices *ns, LPCWSTR cls, LONG flags, IWbemContext *ctx, IWbemHiPerfEnum **out, LONG *id)
    {
        (void)flags;
        if (!out || !tt_mem_writable(out, sizeof(*out))) return WBEM_E_INVALID_PARAMETER;
        if (id && !tt_mem_writable(id, sizeof(*id))) return WBEM_E_INVALID_PARAMETER;
        if (!tt::com_clear(out)) return WBEM_E_INVALID_PARAMETER;
        tt::SelfPin<Refresher> self_pin(this);
        tt::CallRefs refs;
        auto *scls = new (std::nothrow) std::u16string();
        if (!scls) return E_OUTOFMEMORY;
        refs.hold(scls, [](void *p) { delete static_cast<std::u16string *>(p); });
        if (!ns || !tt_probe_com_iface(ns, 19, true) || !cls || !tt_read_guest_wstr(cls, *scls) || scls->empty())
            return WBEM_E_INVALID_PARAMETER;
        if (ctx && !tt_probe_com_iface(ctx, 3, true)) return WBEM_E_INVALID_PARAMETER;
        HiPerfEnum *he = new (std::nothrow) HiPerfEnum();
        if (!he) return E_OUTOFMEMORY;
        refs.hold(he);
        HRESULT hr = populate_hiperf(ns, *scls, he);
        if (FAILED(hr)) return hr;
        auto *ns_box = WmiBox<IWbemServices>::make(ns);
        if (!ns_box) return E_OUTOFMEMORY;
        refs.hold(ns_box, WmiBox<IWbemServices>::drop_fn);
        auto *en_box = WmiBox<HiPerfEnum>::make(he);
        if (!en_box) return E_OUTOFMEMORY;
        refs.hold(en_box, WmiBox<HiPerfEnum>::drop_fn);
        if (!tt_mem_writable(out, sizeof(*out)) || (id && !tt_mem_writable(id, sizeof(*id))))
            return WBEM_E_INVALID_PARAMETER;
        HRESULT commit_hr = WBEM_E_INVALID_PARAMETER;
        {
            tt::SysvScopedLock l(lock_);
            LONG new_id = next_id_;
            if (!tt::try_vec_grow(enums_, enums_.size() + 1)) {
                commit_hr = WBEM_E_OUT_OF_MEMORY;
            } else if (wmi_poke_ptr(out, static_cast<IWbemHiPerfEnum *>(he))) {
                if (!id || wmi_poke_u32(id, (uint32_t)new_id)) {
                    next_id_ = new_id + 1;
                    enums_.push_back({ new_id, ns_box, std::move(*scls), en_box });
                    refs.give(en_box);
                    refs.give(ns_box);
                    refs.give(he);
                    commit_hr = S_OK;
                } else {
                    (void)tt::com_clear(out);
                }
            }
        }
        return commit_hr;
    }

    HRESULT remove_item(LONG id, LONG flags)
    {
        (void)flags;
        WmiBox<IWbemServices> *rel_ns = nullptr;
        WmiBox<IWbemClassObject> *rel_obj = nullptr;
        WmiBox<HiPerfEnum> *rel_en = nullptr;
        WmiBox<IWbemRefresher> *rel_child = nullptr;
        bool found = false;
        tt::SysvScopedLock lk2(lock_);
        for (auto it = objs_.begin(); it != objs_.end(); ++it) {
            if (it->id == id) { rel_ns = it->ns; rel_obj = it->obj; objs_.erase(it); found = true; break; }
        }
        if (!found) {
            for (auto it = enums_.begin(); it != enums_.end(); ++it) {
                if (it->id == id) { rel_ns = it->ns; rel_en = it->en; enums_.erase(it); found = true; break; }
            }
        }
        if (!found) {
            for (auto it = children_.begin(); it != children_.end(); ++it) {
                if (it->id == id) { rel_child = it->child; children_.erase(it); found = true; break; }
            }
        }
        lk2.unlock();
        if (rel_ns) rel_ns->release();
        if (rel_obj) rel_obj->release();
        if (rel_en) rel_en->release();
        if (rel_child) rel_child->release();
        return found ? S_OK : WBEM_S_FALSE;
    }

    [[gnu::noinline, gnu::noipa]] HRESULT WINAPI Refresh(LONG flags) override
    {
        if (flags != WBEM_FLAG_REFRESH_AUTO_RECONNECT && flags != WBEM_FLAG_REFRESH_NO_AUTO_RECONNECT)
            return WBEM_E_INVALID_PARAMETER;
        tt_undo_left();
        static tt::FiberObj<std::vector<Refresher *>> active_refreshers_tls;
        if (auto *ar = active_refreshers_tls.peek()) {
            for (Refresher *r : *ar) if (r == this) return S_OK;
        }

        struct RefreshScratch {
            IWbemClassObject *fresh;
            BSTR pn;
            VARIANT v;
            LONG cim;
        };
        struct RefreshState {
            bool in_active = false;
            Refresher *self = nullptr;
            std::vector<obj_entry> snap_objs;
            std::vector<enum_entry> snap_enums;
            std::vector<child_entry> snap_children;
            BSTR bp = nullptr;
            IWbemClassObject *fresh = nullptr;
            RefreshScratch *gs = nullptr;
            void unlink_active()
            {
                if (in_active) {
                    in_active = false;
                    if (auto *av = active_refreshers_tls.peek()) {
                        for (size_t i = av->size(); i-- > 0;) {
                            if ((*av)[i] == self) {
                                av->erase(av->begin() + (ptrdiff_t)i);
                                break;
                            }
                        }
                    }
                }
            }
            void drain_guest()
            {
                if (RefreshScratch *g = gs) {
                    if (g->v.vt != VT_EMPTY) {
                        VARIANT v = g->v;
                        tt_VariantInit(&g->v);
                        tt_VariantClear(&v);
                    }
                    if (BSTR pn = g->pn) {
                        g->pn = nullptr;
                        tt_SysFreeString(pn);
                    }
                    if (IWbemClassObject *gf = g->fresh) {
                        g->fresh = nullptr;
                        if (gf != fresh) tt::com_release_safe(gf);
                    }
                    gs = nullptr;
                    tt_heap_free(g);
                }
                if (BSTR x = bp) {
                    bp = nullptr;
                    tt_SysFreeString(x);
                }
                if (IWbemClassObject *f = fresh) {
                    fresh = nullptr;
                    tt::com_release_safe(f);
                }
                while (!snap_objs.empty()) {
                    auto &e = snap_objs.back();
                    if (auto *ns = e.ns) { e.ns = nullptr; ns->release(); }
                    if (auto *ob = e.obj) { e.obj = nullptr; ob->release(); }
                    snap_objs.pop_back();
                }
                while (!snap_enums.empty()) {
                    auto &e = snap_enums.back();
                    if (auto *ns = e.ns) { e.ns = nullptr; ns->release(); }
                    if (auto *en = e.en) { e.en = nullptr; en->release(); }
                    snap_enums.pop_back();
                }
                while (!snap_children.empty()) {
                    auto *ch = snap_children.back().child;
                    snap_children.pop_back();
                    if (ch) ch->release();
                }
            }
            static void cleanup(void *p) {
                auto *st = (RefreshState *)p;
                if (!st) return;
                st->unlink_active();
                if (!tt_unwind_ending) {
                    tt::UnwindUndo rearm(st, cleanup);
                    st->drain_guest();
                    rearm.end();
                } else if (RefreshScratch *g = st->gs) {
                    st->gs = nullptr;
                    tt_heap_free(g);
                }
                Refresher *s = st->self; st->self = nullptr;
                delete st;
                if (s && !tt_unwind_ending) s->Release();
            }
        };

        auto *st = new (std::nothrow) RefreshState();
        if (!st) return WBEM_E_OUT_OF_MEMORY;
        auto *gs = static_cast<RefreshScratch *>(tt_heap_alloc(sizeof(RefreshScratch), true));
        if (!gs) { delete st; return WBEM_E_OUT_OF_MEMORY; }
        tt_VariantInit(&gs->v);
        st->gs = gs;
        this->AddRef();
        st->self = this;
        tt::UnwindUndo undo(st, RefreshState::cleanup, false);
        auto finish_state = [&]() {
            st->unlink_active();
            if (!tt_unwind_ending) st->drain_guest();
            else if (RefreshScratch *g = st->gs) { st->gs = nullptr; tt_heap_free(g); }
            undo.end();
            Refresher *s = st->self; st->self = nullptr;
            delete st;
            if (s && !tt_unwind_ending) s->Release();
        };
        auto *ar = active_refreshers_tls.get();
        if (!ar || !tt::try_vec_grow(*ar, ar->size() + 1)) {
            finish_state();
            return WBEM_E_OUT_OF_MEMORY;
        }
        ar->push_back(this);
        st->in_active = true;

        bool snap_oom = false;
        tt::SysvScopedLock lk2(lock_);
        if (!tt::try_vec_grow(st->snap_objs, objs_.size()) ||
            !tt::try_vec_grow(st->snap_enums, enums_.size()) ||
            !tt::try_vec_grow(st->snap_children, children_.size())) {
            snap_oom = true;
        } else {
            for (const auto &e : objs_) {
                std::u16string pcopy;
                if (!tt::try_str_reserve(pcopy, e.path.size())) { snap_oom = true; break; }
                pcopy.assign(e.path);
                e.ns->retain(); e.obj->retain();
                st->snap_objs.push_back({ e.id, e.ns, std::move(pcopy), e.obj });
            }
            if (!snap_oom) {
                for (const auto &e : enums_) {
                    std::u16string ccopy;
                    if (!tt::try_str_reserve(ccopy, e.cls.size())) { snap_oom = true; break; }
                    ccopy.assign(e.cls);
                    e.ns->retain(); e.en->retain();
                    st->snap_enums.push_back({ e.id, e.ns, std::move(ccopy), e.en });
                }
            }
            if (!snap_oom) {
                for (const auto &e : children_) { e.child->retain(); st->snap_children.push_back(e); }
            }
        }
        lk2.unlock();
        if (snap_oom) {
            finish_state();
            return WBEM_E_OUT_OF_MEMORY;
        }

        for (auto &e : st->snap_objs) {
            if (!e.path.empty() && tt_probe_com_iface(e.ns->p, 7, true)) {
                st->bp = bstr(e.path);
                st->gs->fresh = nullptr;
                HRESULT hr;
                { tt::AppCall app; hr = e.ns->p->GetObject(st->bp, 0, nullptr, &st->gs->fresh, nullptr); }
                if (st->bp) { BSTR x = st->bp; st->bp = nullptr; tt_SysFreeString(x); }
                st->fresh = SUCCEEDED(hr) ? st->gs->fresh : nullptr;
                st->gs->fresh = nullptr;
                if (st->fresh) {
                    /* update every property on e.obj in-place so caller's existing pointer + handles stay valid */
                    if (tt_probe_com_iface(st->fresh, 11, true)) {
                        HRESULT bhr;
                        { tt::AppCall app; bhr = st->fresh->BeginEnumeration(0); }
                        if (SUCCEEDED(bhr)) {
                            for (;;) {
                                st->gs->pn = nullptr;
                                tt_VariantInit(&st->gs->v);
                                st->gs->cim = 0;
                                HRESULT nhr;
                                { tt::AppCall app; nhr = st->fresh->Next(0, &st->gs->pn, &st->gs->v, &st->gs->cim, nullptr); }
                                if (nhr != S_OK) {
                                    if (st->gs->pn) { BSTR x = st->gs->pn; st->gs->pn = nullptr; tt_SysFreeString(x); }
                                    VARIANT tv = st->gs->v; tt_VariantInit(&st->gs->v);
                                    tt_VariantClear(&tv);
                                    break;
                                }
                                if (st->gs->pn) {
                                    if (tt_probe_com_iface(e.obj->p, 6, true)) {
                                        tt::AppCall app;
                                        e.obj->p->Put(st->gs->pn, 0, &st->gs->v, st->gs->cim);
                                    }
                                    BSTR x = st->gs->pn; st->gs->pn = nullptr; tt_SysFreeString(x);
                                }
                                VARIANT tv = st->gs->v; tt_VariantInit(&st->gs->v);
                                tt_VariantClear(&tv);
                            }
                            { tt::AppCall app; st->fresh->EndEnumeration(); }
                        }
                    }
                    IWbemClassObject *f = st->fresh; st->fresh = nullptr;
                    if (tt_probe_com_iface(f, 3, true)) { tt::AppCall app; f->Release(); }
                }
            }
            auto *ns = e.ns; e.ns = nullptr; if (ns) ns->release();
            auto *ob = e.obj; e.obj = nullptr; if (ob) ob->release();
        }
        for (auto &e : st->snap_enums) {
            populate_hiperf(e.ns->p, e.cls, e.en->p);
            auto *ns = e.ns; e.ns = nullptr; if (ns) ns->release();
            auto *en = e.en; e.en = nullptr; if (en) en->release();
        }
        for (auto &e : st->snap_children) {
            if (tt_probe_com_iface(e.child->p, 4, true)) { tt::AppCall app; e.child->p->Refresh(flags); }
            auto *ch = e.child; e.child = nullptr; if (ch) ch->release();
        }
        finish_state();
        return S_OK;
    }
};

/* ------------------------------------------------------------------ IWbemLocator */

class Locator final : public tt::Com<Locator, IWbemLocator> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IWbemLocator }); }
    HRESULT WINAPI ConnectServer(BSTR res, BSTR user, BSTR pw, BSTR locale, LONG flags, BSTR auth, IWbemContext *ctx, IWbemServices **out) override
    {
        (void)user; (void)pw; (void)locale; (void)flags; (void)auth;
        if (!out || !tt_mem_writable(out, sizeof(*out)) || !res) return WBEM_E_INVALID_PARAMETER;
        if (ctx && !tt_probe_com_iface(ctx, 3, true)) return WBEM_E_INVALID_PARAMETER;
        std::string ns;
        if (!ClassObject::probe_wstr(res, ns)) return WBEM_E_INVALID_PARAMETER;
        tt_set_last_error(0);
        if (!tt::com_clear(out)) return WBEM_E_INVALID_PARAMETER;
        for (char &c : ns) if (c == '/') c = '\\';
        if (ns.empty()) return WBEM_E_INVALID_NAMESPACE;
        if (ns.size() >= 3 && ns[0] == '\\' && ns[1] == '\\' && ns[2] == '\\')
            return WBEM_E_INVALID_PARAMETER;
        /* "ROOT\CIMV2", "\\.\root\cimv2", "\\localhost\root\cimv2" */
        if (ns.size() >= 2 && ns[0] == '\\' && ns[1] == '\\') {
            size_t s = ns.find('\\', 2);
            std::string host = (s == std::string::npos) ? ns.substr(2) : ns.substr(2, s - 2);
            if (host.empty()) return WBEM_E_INVALID_NAMESPACE;
            if (host != "." && !ieq(host, "localhost") &&
                !ieq(host, tt_fp::computer_name()) && !ieq(host, tt_fp::dns_host_name())) {
                return (HRESULT)0x800706BAu /* HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE) */;
            }
            if (s == std::string::npos) return WBEM_E_INVALID_NAMESPACE;
            ns = ns.substr(s + 1);
        }
        if (ns.empty() || ns.front() == '\\' || ns.back() == '\\' || ns.find("\\\\") != std::string::npos)
            return WBEM_E_INVALID_NAMESPACE;
        TT_TRACE("wmi: connect %s\n", ns.c_str());
        bool cimv2 = ieq(ns, "root\\cimv2");
        if (!valid_namespace(ns))
            return WBEM_E_INVALID_NAMESPACE;
        IWbemServices *svc = new (std::nothrow) Services(cimv2, cimv2 ? "ROOT\\CIMV2" : ns);
        if (!svc) return WBEM_E_OUT_OF_MEMORY;
        if (!wmi_poke_ptr(out, svc)) { svc->Release(); return WBEM_E_INVALID_PARAMETER; }
        return S_OK;
    }
};

template <class T>
HRESULT create_com(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    T *obj = new (std::nothrow) T();
    if (!obj) { (void)tt::com_clear(out); return E_OUTOFMEMORY; }
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}
HRESULT create_empty_class_object(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    object o; o.genus = WBEM_GENUS_CLASS;
    ClassObject *obj = new (std::nothrow) ClassObject(std::move(o));
    if (!obj) { (void)tt::com_clear(out); return E_OUTOFMEMORY; }
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}
} // anonymous namespace

TT_COM_CLASS(WbemLocator, CLSID_WbemLocator, create_com<Locator>)
TT_COM_CLASS(WbemAdministrativeLocator, CLSID_WbemAdministrativeLocator, create_com<Locator>)
TT_COM_CLASS(WbemContext, CLSID_WbemContext, create_com<Context>)
TT_COM_CLASS(WbemRefresher, CLSID_WbemRefresher, create_com<Refresher>)
TT_COM_CLASS(UnsecuredApartment, CLSID_UnsecuredApartment, create_com<UnsecuredApartment>)
TT_COM_CLASS(WbemClassObject, CLSID_WbemClassObject, create_empty_class_object)

WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
static WINAPI HRESULT tt_wbemprox_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID c{}, i{};
    if (!clsid || !iid || !tt_peek_copy(&c, clsid, sizeof(GUID)) || !tt_peek_copy(&i, iid, sizeof(GUID)))
        return E_INVALIDARG;
    if (!(c == CLSID_WbemLocator) && !(c == CLSID_WbemAdministrativeLocator) &&
        !(c == CLSID_WbemContext) && !(c == CLSID_WbemRefresher) &&
        !(c == CLSID_UnsecuredApartment) && !(c == CLSID_WbemClassObject))
        return (HRESULT)0x80040111;   /* CLASS_E_CLASSNOTAVAILABLE */
    void *obj = nullptr;
    HRESULT hr = tt_com_builtin_class_object(c, i, &obj);
    if (SUCCEEDED(hr)) return tt::com_publish_guest_owned(out, static_cast<tt::IUnknown *>(obj));
    return hr;
}
static WINAPI HRESULT tt_wbemprox_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_wbemprox_DllRegisterServer(void) { return S_OK; }

static WINAPI HRESULT tt_wbemsvc_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID c{}, i{};
    if (!clsid || !iid || !tt_peek_copy(&c, clsid, sizeof(GUID)) || !tt_peek_copy(&i, iid, sizeof(GUID)))
        return E_INVALIDARG;
    return (HRESULT)0x80040111;   /* CLASS_E_CLASSNOTAVAILABLE (Win11 wbemsvc.dll) */
}

static WINAPI HRESULT tt_fastprox_DllGetClassObject(const GUID *clsid, const GUID *iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID c{}, i{};
    if (!clsid || !iid || !tt_peek_copy(&c, clsid, sizeof(GUID)) || !tt_peek_copy(&i, iid, sizeof(GUID)))
        return E_INVALIDARG;
    if (!(c == CLSID_WbemContext) && !(c == CLSID_WbemRefresher) &&
        !(c == CLSID_UnsecuredApartment) && !(c == CLSID_WbemClassObject))
        return (HRESULT)0x80040111;   /* CLASS_E_CLASSNOTAVAILABLE */
    void *obj = nullptr;
    HRESULT hr = tt_com_builtin_class_object(c, i, &obj);
    if (SUCCEEDED(hr)) return tt::com_publish_guest_owned(out, static_cast<tt::IUnknown *>(obj));
    return hr;
}

TT_EXPORTS("wbemprox", wbemprox,
    { "DllGetClassObject", (void *)tt_wbemprox_DllGetClassObject },
    { "DllCanUnloadNow", (void *)tt_wbemprox_DllCanUnloadNow },
    { "DllRegisterServer", (void *)tt_wbemprox_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_wbemprox_DllRegisterServer })

TT_EXPORTS("wbemsvc", wbemsvc,
    { "DllGetClassObject", (void *)tt_wbemsvc_DllGetClassObject },
    { "DllCanUnloadNow", (void *)tt_wbemprox_DllCanUnloadNow },
    { "DllRegisterServer", (void *)tt_wbemprox_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_wbemprox_DllRegisterServer })

TT_EXPORTS("fastprox", fastprox,
    { "DllGetClassObject", (void *)tt_fastprox_DllGetClassObject },
    { "DllCanUnloadNow", (void *)tt_wbemprox_DllCanUnloadNow },
    { "DllRegisterServer", (void *)tt_wbemprox_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_wbemprox_DllRegisterServer })

/* ------------------------------------------------------------------ SMBIOS (GetSystemFirmwareTable 'RSMB') */

/* The raw table is readable only by root (/sys/firmware/dmi/tables/DMI), so the structures are built
 * from /sys/class/dmi/id like the WMI classes above (same serials and UUID): BIOS (0), system (1),
 * baseboard (2), chassis (3), processor (4), memory array (16) and its modules (17, Win32_PhysicalMemory's),
 * end (127), SMBIOS 3.0, behind the RawSMBIOSData header.
 * Bug: GetSystemFirmwareTable was a stub returning 0, so programs that build a hardware id from
 * SMBIOS (4Classic's TClient sends the system UUID at login) got an empty value. */
namespace {
struct smbios_builder {
    std::vector<unsigned char> d;
    WORD handle = 0;
    /* a structure: its formatted part (type, length, handle are filled in) and its strings */
    WORD add(std::vector<unsigned char> f, const std::vector<std::string> &strs)
    {
        WORD h = handle++;
        f[1] = (unsigned char)f.size(); f[2] = (unsigned char)h; f[3] = (unsigned char)(h >> 8);
        d.insert(d.end(), f.begin(), f.end());
        bool any = false;
        for (const std::string &s : strs) if (!s.empty()) { d.insert(d.end(), s.begin(), s.end()); d.push_back(0); any = true; }
        if (!any) d.push_back(0);
        d.push_back(0);
        return h;
    }
};
/* string number of `s` in `strs` (1-based; 0 when empty), appending it */
unsigned char str_ref(std::vector<std::string> &strs, const std::string &s)
{
    if (s.empty()) return 0;
    strs.push_back(s);
    unsigned char n = 0;
    for (const std::string &x : strs) if (!x.empty()) n++;
    return n;
}
void put16(std::vector<unsigned char> &f, size_t o, unsigned v) { f[o] = (unsigned char)v; f[o + 1] = (unsigned char)(v >> 8); }
void put32(std::vector<unsigned char> &f, size_t o, uint32_t v) { put16(f, o, v & 0xFFFF); put16(f, o + 2, v >> 16); }
std::vector<unsigned char> smbios_table()
{
    smbios_builder b;
    {   /* type 0: BIOS */
        std::vector<unsigned char> f(0x18, 0); std::vector<std::string> s;
        f[0] = 0;
        f[4] = str_ref(s, dmi("bios_vendor"));
        f[5] = str_ref(s, dmi("bios_version"));
        put16(f, 6, 0xE800);
        f[8] = str_ref(s, dmi("bios_date"));
        f[9] = 0xFF;   /* 16 MiB or more */
        f[0x0A] = 0x80; f[0x0B] = 0x98; f[0x0C] = 0x0B;   /* characteristics: PCI, BIOS upgradeable, shadowing, boot from CD, EDD */
        f[0x12] = 0x03; f[0x13] = 0x0D;                     /* ext: ACPI, USB legacy; BIOS boot spec, UEFI */
        std::string rel = dmi("bios_release");
        unsigned maj = 0xFF, min = 0xFF;
        if (sscanf(rel.c_str(), "%u.%u", &maj, &min) != 2) maj = min = 0xFF;
        f[0x14] = (unsigned char)maj; f[0x15] = (unsigned char)min;
        f[0x16] = 0xFF; f[0x17] = 0xFF;                     /* no embedded controller firmware */
        b.add(f, s);
    }
    {   /* type 1: system; the UUID's first three fields little-endian (SMBIOS 2.6+) */
        std::vector<unsigned char> f(0x1B, 0); std::vector<std::string> s;
        f[0] = 1;
        f[4] = str_ref(s, dmi("sys_vendor"));
        f[5] = str_ref(s, dmi("product_name"));
        f[6] = str_ref(s, dmi("product_version"));
        f[7] = str_ref(s, serial_or("product_serial", "product"));
        std::string u = machine_uuid();
        unsigned char raw[16] = {};
        for (int i = 0, k = 0; i < (int)u.size() && k < 16; i++) {
            if (u[i] == '-') continue;
            unsigned v = 0;
            if (i + 1 >= (int)u.size() || sscanf(u.c_str() + i, "%2x", &v) != 1) break;
            raw[k++] = (unsigned char)v;
            i++;
        }
        unsigned char le[16] = { raw[3], raw[2], raw[1], raw[0], raw[5], raw[4], raw[7], raw[6] };
        memcpy(le + 8, raw + 8, 8);
        memcpy(&f[8], le, 16);
        f[0x18] = 6;   /* wake-up: power switch */
        f[0x19] = str_ref(s, dmi("product_sku"));
        f[0x1A] = str_ref(s, dmi("product_family"));
        b.add(f, s);
    }
    WORD chassis;
    {   /* type 3: chassis (added before the board, which refers to it) */
        std::vector<unsigned char> f(0x15, 0); std::vector<std::string> s;
        f[0] = 3;
        f[4] = str_ref(s, dmi("chassis_vendor"));
        int t = atoi(dmi("chassis_type").c_str());
        f[5] = (unsigned char)(t > 0 && t < 0x80 ? t : 3);
        f[6] = str_ref(s, dmi("chassis_version"));
        f[7] = str_ref(s, serial_or("chassis_serial", "chassis"));
        f[8] = str_ref(s, dmi("chassis_asset_tag"));
        f[9] = f[0x0A] = f[0x0B] = 3;   /* boot-up, power supply, thermal state: safe */
        f[0x0C] = 3;                     /* security: none */
        f[0x14] = 3;                     /* contained element record length */
        chassis = b.add(f, s);
    }
    {   /* type 2: baseboard */
        std::vector<unsigned char> f(0x0F, 0); std::vector<std::string> s;
        f[0] = 2;
        f[4] = str_ref(s, dmi("board_vendor"));
        f[5] = str_ref(s, dmi("board_name"));
        f[6] = str_ref(s, dmi("board_version"));
        f[7] = str_ref(s, serial_or("board_serial", "board"));
        f[8] = str_ref(s, dmi("board_asset_tag"));
        f[9] = 0x09;   /* hosting board, replaceable */
        put16(f, 0x0B, chassis);
        f[0x0D] = 0x0A;   /* motherboard */
        b.add(f, s);
    }
    {   /* type 4: processor */
        std::vector<unsigned char> f(0x30, 0); std::vector<std::string> s;
        unsigned a = 0, bx = 0, c = 0, dx = 0;
        __get_cpuid(1, &a, &bx, &c, &dx);
        f[0] = 4;
        f[4] = str_ref(s, "CPU0");
        f[5] = 3;   /* central processor */
        f[6] = 0xFE; put16(f, 0x28, cpu_vendor() == "AuthenticAMD" ? 0x6B : 0xC6);   /* family via family2: Zen / Core */
        f[7] = str_ref(s, cpu_vendor() == "AuthenticAMD" ? "Advanced Micro Devices, Inc." : cpu_vendor() == "GenuineIntel" ? "Intel(R) Corporation" : cpu_vendor());
        memcpy(&f[8], &a, 4); memcpy(&f[0x0C], &dx, 4);   /* processor id: CPUID 1 EAX, EDX */
        f[0x10] = str_ref(s, cpu_brand());
        unsigned speed = tt_fp::cpu_mhz();
        put16(f, 0x14, speed); put16(f, 0x16, speed); put16(f, 0x12, 100);
        f[0x18] = 0x41;   /* socket populated, enabled */
        f[0x19] = 2;      /* upgrade: unknown */
        put16(f, 0x1A, 0xFFFF); put16(f, 0x1C, 0xFFFF); put16(f, 0x1E, 0xFFFF);
        unsigned nc = tt_topo_cores(), nt = (unsigned)tt_ncpus();
        f[0x23] = (unsigned char)(nc > 255 ? 255 : nc); f[0x24] = f[0x23]; f[0x25] = (unsigned char)(nt > 255 ? 255 : nt);
        unsigned ch = 0x4 | (nc > 1 ? 0x8 : 0) | (nt > nc ? 0x10 : 0);
        put16(f, 0x26, ch);
        put16(f, 0x2A, nc); put16(f, 0x2C, nc); put16(f, 0x2E, nt);
        b.add(f, s);
    }
    {   /* type 16: the memory array, and type 17 for each module in it (bug: neither, while Win32_PhysicalMemory had modules) */
        tt_mem mem; tt_mem_snapshot(&mem);
        std::vector<dimm> ds = memory_modules(mem.total);
        uint64_t sum = 0;
        for (const dimm &d : ds) sum += d.size;
        std::vector<unsigned char> f(0x17, 0);
        f[0] = 16;
        f[4] = 3; f[5] = 3; f[6] = 3;   /* system board, system memory, no error correction */
        uint64_t kb = sum >> 10;
        put32(f, 7, kb < 0x80000000ull ? (uint32_t)kb : 0x80000000u);   /* else in the extended maximum capacity */
        put16(f, 0x0B, 0xFFFE);          /* no error information */
        put16(f, 0x0D, (unsigned)std::min<size_t>(ds.size(), 0xFFFF));
        if (kb >= 0x80000000ull) for (int i = 0; i < 8; i++) f[0x0F + i] = (unsigned char)(sum >> (8 * i));
        WORD array = b.add(f, {});
        for (const dimm &d : ds) {
            std::vector<unsigned char> m(0x28, 0); std::vector<std::string> s;
            m[0] = 17;
            put16(m, 4, array);
            put16(m, 6, 0xFFFE);
            put16(m, 8, 64); put16(m, 0x0A, 64);   /* total and data width */
            uint64_t mb = d.size >> 20;
            put16(m, 0x0C, mb < 0x7FFF ? (unsigned)mb : 0x7FFF);   /* else in the extended size */
            if (mb >= 0x7FFF) put32(m, 0x1C, (uint32_t)std::min<uint64_t>(mb, 0x7FFFFFFF));
            m[0x0E] = d.form == "SODIMM" ? 0x0D : 0x09;
            m[0x10] = str_ref(s, d.locator);
            m[0x11] = str_ref(s, d.bank);
            m[0x12] = (unsigned char)smbios_memory_type(d.type);
            put16(m, 0x13, 0x0080);   /* synchronous */
            put16(m, 0x15, std::min(d.speed, 0xFFFEu));
            m[0x17] = str_ref(s, d.mfg);
            m[0x18] = str_ref(s, d.serial);
            m[0x1A] = str_ref(s, d.part);
            put16(m, 0x20, std::min(d.conf_speed, 0xFFFEu));
            b.add(m, s);
        }
    }
    {   /* type 127: end of table */
        std::vector<unsigned char> f(4, 0); f[0] = 127;
        b.add(f, {});
    }
    std::vector<unsigned char> out(8, 0);
    out[1] = 3; out[2] = 0;   /* SMBIOS 3.0 */
    uint32_t len = (uint32_t)b.d.size(); memcpy(&out[4], &len, 4);
    out.insert(out.end(), b.d.begin(), b.d.end());
    return out;
}
}
#define FW_RSMB 0x52534D42u   /* 'RSMB' */
#define FW_ACPI 0x41435049u   /* 'ACPI' */
/* ACPI: the host's tables, an id being the table's 4-byte signature as a DWORD (sysfs numbers several of a kind "SSDT1".."SSDTn") */
static void acpi_copy_id(unsigned char *dst, size_t n, const std::string &src, const char *fallback)
{
    size_t k = 0;
    for (unsigned char c : src) {
        if (k >= n) break;
        if (c >= 'a' && c <= 'z') c = (unsigned char)(c - ('a' - 'A'));
        if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == ' ')
            dst[k++] = c;
    }
    if (k == 0) {
        memcpy(dst, fallback, n);
        return;
    }
    while (k < n) dst[k++] = ' ';
}
static void acpi_synth_xsdt(std::vector<unsigned char> &t)
{
    t.assign(36, 0);
    memcpy(t.data(), "XSDT", 4);
    uint32_t len = 36;
    memcpy(t.data() + 4, &len, 4);
    t[8] = 1;
    std::string oem = dmi("board_vendor");
    if (oem.empty()) oem = dmi("sys_vendor");
    if (oem.empty()) oem = dmi("bios_vendor");
    std::string tid = dmi("board_name");
    if (tid.empty()) tid = dmi("product_name");
    acpi_copy_id(t.data() + 10, 6, oem, "ALASKA");
    acpi_copy_id(t.data() + 16, 8, tid, "A M I   ");
    unsigned char sum = 0;
    for (unsigned char b : t) sum = (unsigned char)(sum + b);
    t[9] = (unsigned char)(0 - sum);
}
static std::vector<DWORD> acpi_ids(void)
{
    std::vector<DWORD> ids;
    std::string dir = tt_fp::host_path("/sys/firmware/acpi/tables");
    if (DIR *d = opendir(dir.c_str())) {
        while (dirent *e = readdir(d)) {
            if (strlen(e->d_name) < 4) continue;
            std::string p = dir + "/" + e->d_name;
            if (e->d_type != DT_REG) {
                if (e->d_type != DT_UNKNOWN) continue;
                struct stat st{};
                if (stat(p.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) continue;
            }
            if (access(p.c_str(), R_OK) != 0) continue;
            DWORD id; memcpy(&id, e->d_name, 4); ids.push_back(id);
        }
        closedir(d);
    }
    if (ids.empty()) ids.push_back(0x54445358u /* XSDT */);
    return ids;
}
/* the table of that signature (the first of its kind), or false with the last error set */
static bool acpi_table(DWORD id, std::vector<unsigned char> &t, bool allow_synth = true)
{
    if (id == 0) {
        /* Windows accepts FirmwareTableID == 0 for 'ACPI' (returns XSDT/FACP); fall back to minimal valid SDT header if sysfs is unreadable */
        DWORD saved_err = tt_get_last_error();
        for (DWORD cand : { 0x54445358u /* XSDT */, 0x50434146u /* FACP */, 0x54445352u /* RSDT */ }) {
            t.clear();
            if (acpi_table(cand, t, false)) { tt_set_last_error(saved_err); return true; }
        }
        acpi_synth_xsdt(t);
        tt_set_last_error(saved_err);
        return true;
    }
    char name[5];
    memcpy(name, &id, 4); name[4] = 0;
    for (int i = 0; i < 4; i++)
        if (char c = name[i]; !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == ' ')) { tt_set_last_error(1168 /* ERROR_NOT_FOUND */); return false; }
    std::string path = std::string("/sys/firmware/acpi/tables/") + name;
    std::string p0 = tt_fp::host_path(path.c_str());
    int fd;
    do { fd = open(p0.c_str(), O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0 && errno == ENOENT) {
        std::string p1 = tt_fp::host_path((path + "1").c_str());
        do { fd = open(p1.c_str(), O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);   /* several of a kind: SSDT1..SSDTn, no bare SSDT */
    }
    if (fd < 0) {
        if (allow_synth && id == 0x54445358u /* XSDT */ && (errno == EACCES || errno == EPERM || errno == ENOENT)) {
            acpi_synth_xsdt(t);
            return true;
        }
        tt_set_last_error((errno == ENOENT || errno == EACCES || errno == EPERM) ? 1168 : tt_errno_to_win(errno));
        return false;
    }
    unsigned char chunk[2048];
    for (ssize_t n; (n = read(fd, chunk, sizeof chunk)) != 0; ) {
        if (n < 0) { if (errno == EINTR) continue; int e = errno; close(fd); tt_set_last_error(tt_errno_to_win(e)); return false; }
        t.insert(t.end(), chunk, chunk + n);
    }
    close(fd);
    return true;
}
static WINAPI UINT tt_GetSystemFirmwareTable(DWORD provider, DWORD id, void *buf, DWORD size)
{
    tt::KeepErrno ke;
    std::vector<unsigned char> t;
    if (provider == FW_ACPI) { if (!acpi_table(id, t)) return 0; }
    else if (provider == FW_RSMB) t = smbios_table();   /* one table: the id does not matter */
    else { tt_set_last_error(1 /* ERROR_INVALID_FUNCTION */); return 0; }
    if (!buf || size < t.size()) { tt_set_last_error(122 /* ERROR_INSUFFICIENT_BUFFER */); return (UINT)t.size(); }
    if (!tt_mem_writable(buf, t.size()) || !tt_poke_copy(buf, t.data(), t.size())) { tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
    return (UINT)t.size();
}
static WINAPI UINT tt_EnumSystemFirmwareTables(DWORD provider, void *buf, DWORD size)
{
    tt::KeepErrno ke;
    std::vector<DWORD> ids(1, 0);   /* RSMB: one table, id 0 */
    if (provider == FW_ACPI) ids = acpi_ids();
    else if (provider != FW_RSMB) { tt_set_last_error(1); return 0; }
    UINT need = (UINT)(ids.size() * 4);
    if (buf && size >= need) {
        if (need) {
            if (!tt_mem_writable(buf, need) || !tt_poke_copy(buf, ids.data(), need)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
        }
    } else tt_set_last_error(122);
    return need;
}
TT_EXPORTS("kernel32", smbios, TT_X(GetSystemFirmwareTable), TT_X(EnumSystemFirmwareTables))
