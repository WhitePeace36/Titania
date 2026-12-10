/*
 * Topic 550: kernelbase.dll Wave KB-5 — FINAL 78 kernelbase exports
 * (plan-kernel-waves.md lines 185-190).
 *
 * Groups:
 *   1. Documented & Ds NGC (4, all kernelbase-only):
 *      DsBindWithSpnExW, DsFreeNgcKey, DsReadNgcKeyW, DsWriteNgcKeyW
 *   2. Pcw* Perf Counter Windows (17, all kernelbase-only):
 *      PcwAddQueryItem, PcwClearCounterSetSecurity, PcwCollectData,
 *      PcwCompleteNotification, PcwCreateNotifier, PcwCreateQuery,
 *      PcwDisconnectCounterSet, PcwEnumerateInstances, PcwIsNotifierAlive,
 *      PcwQueryCounterSetSecurity, PcwReadNotificationData,
 *      PcwRegisterCounterSet, PcwRemoveQueryItem, PcwSendNotification,
 *      PcwSendStatelessNotification, PcwSetCounterSetSecurity,
 *      PcwSetQueryItemUserData
 *   3. RegKrn* & Registry Internal (20, all kernelbase-only):
 *      CLOSE_LOCAL_HANDLE_INTERNAL, GetHivePath, GetRegistryExtensionFlags,
 *      MapPredefinedHandleInternal, OpenRegKey, PoolPerAppKeyStateInternal,
 *      RegCreateKeyExInternalA, RegCreateKeyExInternalW,
 *      RegDeleteKeyExInternalA, RegDeleteKeyExInternalW,
 *      RegKrnGetAppKeyEventAddressInternal, RegKrnGetAppKeyLoaded,
 *      RegKrnGetClassesEnumTableAddressInternal,
 *      RegKrnGetHKEY_ClassesRootAddress,
 *      RegKrnGetTermsrvRegistryExtensionFlags, RegKrnResetAppKeyLoaded,
 *      RegKrnSetDllHasThreadStateGlobal,
 *      RegKrnSetTermsrvRegistryExtensionFlags,
 *      RegOpenKeyExInternalA, RegOpenKeyExInternalW
 *   4. Base* / AppCompat / File / Pipe / WER / CRT-3 (37 — 13 shared with
 *      kernel32, 24 kernelbase-only):
 *      BaseCheckAppcompatCache*, BaseCheckAppcompatCacheEx*,
 *      BaseCleanupAppcompatCacheSupport*, BaseDllFreeResourceId,
 *      BaseDllMapResourceIdW, BaseDumpAppcompatCache*,
 *      BaseFormatObjectAttributes*, BaseFreeAppCompatDataForProcess,
 *      BaseGetProcessDllPath, BaseGetProcessExePath,
 *      BaseInitAppcompatCacheSupport*, BaseInvalidateDllSearchPathCache,
 *      BaseInvalidateProcessSearchPathCache,
 *      BaseIsAppcompatInfrastructureDisabled*, BaseMarkFileForDelete,
 *      BaseReadAppCompatDataForProcess, BaseReleaseProcessDllPath,
 *      BaseReleaseProcessExePath, BaseUpdateAppcompatCache*,
 *      BasepAdjustObjectAttributesForPrivateNamespace, BasepCopyFileCallback,
 *      BasepCopyFileExW, BasepNotifyTrackingService,
 *      GetAdjustObjectAttributesForPrivateNamespaceRoutine,
 *      GetNamedPipeAttribute*, GetSerializedAtomBytes,
 *      MoveFileWithProgressTransactedW, NamedPipeEventEnum,
 *      NamedPipeEventSelect, NotifyMountMgr*, PrivCopyFileExW*,
 *      ReplaceFileExInternal, WerpNotifyLoadStringResource*,
 *      WerpNotifyUseStringResource*, __dllonexit3, hgets, hwprintf
 *
 * Registered via TT_EXPORTS("kernelbase", ...): the 65 symbols in
 * src/kernelbase_only.inc stay strictly kernelbase-only, while the 13 shared
 * symbols automatically resolve on both kernelbase.dll and kernel32.dll.
 */
#include "titania.h"
#include "nt_internal.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <deque>
#include <errno.h>
#include <mutex>
#include <string>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>
#include <new>

extern int tt_ktm_tx_state(HANDLE h);
extern bool tt_pipe_set_attr(tt_object *o, DWORD attr_type, const std::string &name,
                             const uint8_t *val, size_t val_len);
extern bool tt_pipe_get_attr(tt_object *o, DWORD attr_type, const std::string &name,
                             std::vector<uint8_t> &out);
extern "C" WINAPI FARPROC tt_GetProcAddress(HMODULE h, LPCSTR name);

namespace {

typedef HANDLE HKEY;
typedef LONG   HRESULT;

/* Win32 error codes */
constexpr DWORD ERR_SUCCESS_               = 0u;
constexpr DWORD ERR_FILE_NOT_FOUND_        = 2u;
constexpr DWORD ERR_ACCESS_DENIED_         = 5u;
constexpr DWORD ERR_INVALID_HANDLE_        = 6u;
constexpr DWORD ERR_NOT_ENOUGH_MEMORY_     = 8u;
constexpr DWORD ERR_OUTOFMEMORY_           = 14u;
constexpr DWORD ERR_NOT_SUPPORTED_         = 50u;
constexpr DWORD ERR_INVALID_PARAMETER_     = 87u;
constexpr DWORD ERR_INSUFFICIENT_BUFFER_   = 122u;
constexpr DWORD ERR_MORE_DATA_             = 234u;
constexpr DWORD ERR_NOACCESS_              = 998u;
constexpr DWORD ERR_NOT_FOUND_             = 1168u;
constexpr DWORD ERR_NO_SUCH_DOMAIN_        = 1355u;
constexpr DWORD ERR_INVALID_TRANSACTION_   = 6700u;
constexpr DWORD ERR_TRANSACTION_NOT_ACTIVE_= 6701u;

/* NTSTATUS codes */
constexpr NTSTATUS ST_SUCCESS_                = (NTSTATUS)0x00000000;
constexpr NTSTATUS ST_NO_MORE_ENTRIES_        = (NTSTATUS)0x8000001A;
constexpr NTSTATUS ST_ACCESS_VIOLATION_       = (NTSTATUS)0xC0000005;
constexpr NTSTATUS ST_INVALID_HANDLE_         = (NTSTATUS)0xC0000008;
constexpr NTSTATUS ST_INVALID_PARAMETER_      = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_BUFFER_TOO_SMALL_       = (NTSTATUS)0xC0000023;
constexpr NTSTATUS ST_OBJECT_NAME_NOT_FOUND_  = (NTSTATUS)0xC0000034;
constexpr NTSTATUS ST_OBJECT_NAME_COLLISION_  = (NTSTATUS)0xC0000035;
constexpr NTSTATUS ST_INSUFFICIENT_RESOURCES_ = (NTSTATUS)0xC000009A;
constexpr NTSTATUS ST_NOT_FOUND_              = (NTSTATUS)0xC0000225;

/* HRESULT codes */
#ifndef S_OK
#define S_OK ((HRESULT)0)
#endif
constexpr HRESULT hr_from_win32(DWORD err)
{
    return err == 0u ? S_OK : (HRESULT)((err & 0xFFFFu) | 0x80070000u);
}

/* Custom handle kind tags (unique per subsystem; paired with destroy fn check) */
constexpr int KIND_PCW_REG_      = 0x50435752; /* 'PCWR' */
constexpr int KIND_PCW_QUERY_    = 0x50435751; /* 'PCWQ' */
constexpr int KIND_PCW_NOTIFIER_ = 0x5043574E; /* 'PCWN' */

/* Bounds on internal tables / caches */
constexpr size_t MAX_PCW_REGISTRATIONS_   = 512u;
constexpr size_t MAX_PCW_QUERIES_         = 512u;
constexpr size_t MAX_PCW_QUERY_ITEMS_     = 256u;
constexpr size_t MAX_PCW_NOTIFIERS_       = 512u;
constexpr size_t MAX_PCW_NOTIF_QUEUE_     = 256u;
constexpr size_t MAX_PCW_PAYLOAD_BYTES_   = 65536u;
constexpr size_t MAX_APPCOMPAT_CACHE_     = 512u;
constexpr size_t MAX_TRACKED_ALLOCS_      = 4096u;
constexpr size_t MAX_DLLONEXIT_SLOTS_     = 65536u;
constexpr DWORD  PIPE_ATTR_INTERNAL_EV_   = 0x50455654u; /* 'PEVT': invisible to Win32 attr_type 0..2 */

struct SECURITY_ATTRIBUTES_KB5 {
    DWORD nLength;
    void *lpSecurityDescriptor;
    BOOL  bInheritHandle;
};

struct SaveLastError {
    DWORD saved;
    SaveLastError() : saved(tt_get_last_error()) {}
    ~SaveLastError() { tt_set_last_error(saved); }
    SaveLastError(const SaveLastError &) = delete;
    SaveLastError &operator=(const SaveLastError &) = delete;
};

template <class Fn>
static Fn cached_fn(void **slot, const char *dll, const char *name)
{
    return (Fn)tt_cached_builtin(slot, dll, name);
}

static bool probe_read(const void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    NTSTATUS st = 0;
    return tt_probe_read_range(p, n, &st);
}

static bool probe_write(void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    NTSTATUS st = 0;
    return tt_probe_write_range(p, n, &st);
}

static bool probe_copy_wstr(const WCHAR *src, std::u16string &out, size_t max_chars = 32768)
{
    out.clear();
    if (!src) return false;
    size_t len = 0;
    if (!tt_safe_cwcsnlen(src, max_chars, &len)) return false;
    out.resize(len);
    if (len) memcpy(&out[0], src, len * sizeof(WCHAR));
    return true;
}

static bool probe_copy_astr(const char *src, std::string &out, size_t max_chars = 32768)
{
    out.clear();
    if (!src) return false;
    size_t len = 0;
    if (!tt_safe_cstrnlen(src, max_chars, &len)) return false;
    out.resize(len);
    if (len) memcpy(&out[0], src, len);
    return true;
}

static bool probe_unicode_str(const UNICODE_STRING *us, std::u16string &out, NTSTATUS *st_out)
{
    out.clear();
    if (!us) {
        *st_out = ST_INVALID_PARAMETER_;
        return false;
    }
    UNICODE_STRING raw{};
    if (!tt_probe_read_val(us, &raw, st_out)) return false;
    if ((raw.Length & 1u) != 0u) {
        *st_out = ST_INVALID_PARAMETER_;
        return false;
    }
    if (raw.MaximumLength != 0u && raw.Length > raw.MaximumLength) {
        *st_out = ST_INVALID_PARAMETER_;
        return false;
    }
    if (raw.Length == 0u) return true;
    if (!raw.Buffer) {
        *st_out = ST_INVALID_PARAMETER_;
        return false;
    }
    if (!tt_probe_read_range(raw.Buffer, raw.Length, st_out)) return false;
    size_t n = raw.Length / 2u;
    out.resize(n);
    memcpy(&out[0], raw.Buffer, n * 2u);
    return true;
}

static bool is_pseudo_handle(HANDLE h)
{
    LONG_PTR v = (LONG_PTR)h;
    return v == -1 || v == -2 || v == -4 || v == -5 || v == -6;
}

static uint32_t norm_predef_hkey(HKEY h)
{
    uint64_t v = (uint64_t)(uintptr_t)h;
    uint32_t hi = (uint32_t)(v >> 32);
    uint32_t lo = (uint32_t)v;
    if ((hi == 0u || hi == 0xFFFFFFFFu) &&
        ((lo >= 0x80000000u && lo <= 0x80000007u) || lo == 0x80000050u || lo == 0x80000060u)) {
        return lo;
    }
    return 0u;
}

static bool is_predefined_hkey(HKEY h)
{
    return norm_predef_hkey(h) != 0u;
}

static std::u16string to_upper_u16(const std::u16string &s)
{
    std::u16string r = s;
    for (char16_t &c : r) {
        if (c >= u'a' && c <= u'z') c = (char16_t)(c - (u'a' - u'A'));
    }
    return r;
}

static std::string u16_to_utf8(const std::u16string &s)
{
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
        uint32_t cp = s[i];
        if (cp >= 0xD800u && cp <= 0xDBFFu && i + 1 < s.size()) {
            uint32_t lo = s[i + 1];
            if (lo >= 0xDC00u && lo <= 0xDFFFu) {
                cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                i++;
            }
        }
        if (cp < 0x80u) {
            out.push_back((char)cp);
        } else if (cp < 0x800u) {
            out.push_back((char)(0xC0u | (cp >> 6)));
            out.push_back((char)(0x80u | (cp & 0x3Fu)));
        } else if (cp < 0x10000u) {
            out.push_back((char)(0xE0u | (cp >> 12)));
            out.push_back((char)(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back((char)(0x80u | (cp & 0x3Fu)));
        } else {
            out.push_back((char)(0xF0u | (cp >> 18)));
            out.push_back((char)(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back((char)(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back((char)(0x80u | (cp & 0x3Fu)));
        }
    }
    return out;
}

/* ============================================================================
 * 1. Documented & Ds NGC (4 exports — kernelbase-only)
 * ============================================================================ */

static std::mutex g_ngc_mu;
static std::unordered_set<void *> g_ngc_allocs;

static WINAPI DWORD tt_DsBindWithSpnExW(LPCWSTR domain_controller, LPCWSTR dns_domain,
                                        void *auth_identity, LPCWSTR spn,
                                        DWORD bind_flags, HANDLE *ph_ds)
{
    SaveLastError save_le;
    (void)auth_identity;
    (void)bind_flags;
    if (!ph_ds) return ERR_INVALID_PARAMETER_;
    if (!probe_write(ph_ds, sizeof(*ph_ds))) return ERR_NOACCESS_;
    *ph_ds = nullptr;

    std::u16string tmp;
    if (domain_controller && !probe_copy_wstr(domain_controller, tmp, 1024)) return ERR_NOACCESS_;
    if (dns_domain && !probe_copy_wstr(dns_domain, tmp, 1024)) return ERR_NOACCESS_;
    if (spn && !probe_copy_wstr(spn, tmp, 1024)) return ERR_NOACCESS_;

    /* Standalone workstation: no Active Directory Domain Controller */
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI void tt_DsFreeNgcKey(void *p_ngc_key)
{
    SaveLastError save_le;
    if (!p_ngc_key) return;
    bool owned = false;
    {
        std::lock_guard<std::mutex> lk(g_ngc_mu);
        owned = (g_ngc_allocs.erase(p_ngc_key) != 0u);
    }
    if (owned) tt_heap_free(p_ngc_key);
}

static WINAPI DWORD tt_DsReadNgcKeyW(LPCWSTR domain_controller, LPCWSTR account,
                                     DWORD *pcb_key, BYTE **ppb_key)
{
    SaveLastError save_le;
    if (!account || !ppb_key) return ERR_INVALID_PARAMETER_;
    if (!probe_write(ppb_key, sizeof(*ppb_key))) return ERR_NOACCESS_;
    *ppb_key = nullptr;
    if (pcb_key) {
        if (!probe_write(pcb_key, sizeof(*pcb_key))) return ERR_NOACCESS_;
        *pcb_key = 0u;
    }
    std::u16string tmp;
    if (domain_controller && !probe_copy_wstr(domain_controller, tmp, 1024)) return ERR_NOACCESS_;
    if (!probe_copy_wstr(account, tmp, 1024)) return ERR_NOACCESS_;
    if (tmp.empty()) return ERR_INVALID_PARAMETER_;
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsWriteNgcKeyW(LPCWSTR domain_controller, LPCWSTR account,
                                      DWORD cb_key, const BYTE *pb_key)
{
    SaveLastError save_le;
    if (!account) return ERR_INVALID_PARAMETER_;
    std::u16string tmp;
    if (domain_controller && !probe_copy_wstr(domain_controller, tmp, 1024)) return ERR_NOACCESS_;
    if (!probe_copy_wstr(account, tmp, 1024)) return ERR_NOACCESS_;
    if (tmp.empty()) return ERR_INVALID_PARAMETER_;
    if (cb_key > 0u) {
        if (!pb_key) return ERR_INVALID_PARAMETER_;
        if (cb_key > MAX_PCW_PAYLOAD_BYTES_) return ERR_INVALID_PARAMETER_;
        if (!probe_read(pb_key, cb_key)) return ERR_NOACCESS_;
    }
    return ERR_NO_SUCH_DOMAIN_;
}

/* ============================================================================
 * 2. Pcw* Perf Counter Windows (17 exports — kernelbase-only)
 *    All handles are real TT_OBJ_CUSTOM kernel handles (zero host heap ptrs
 *    exposed; CloseHandle / NtClose cleanly tears down registrations, queries,
 *    and notifiers). All functions return NTSTATUS and preserve LastError.
 * ============================================================================ */

struct PcwCounterSetReg {
    std::u16string upper_name;
    std::u16string orig_name;
    ULONG flags = 0u;
    bool connected = true;
    bool has_sd = false;
    ULONG sd_info = 0u;
    std::vector<uint8_t> sd;
};

struct PcwQueryItem {
    ULONG id = 0u;
    std::u16string machine;
    std::u16string counterset;
    std::u16string instance_mask;
    ULONG flags = 0u;
    ULONG_PTR user_data = 0u;
};

struct PcwQueryObj {
    std::vector<PcwQueryItem> items;
};

struct PcwNotifPacket {
    ULONG id = 0u;
    std::vector<uint8_t> payload;
};

struct PcwNotifierObj {
    std::u16string name;
    ULONG flags = 0u;
    bool alive = true;
    std::deque<PcwNotifPacket> pending;
    std::unordered_set<ULONG> in_flight;
};

static std::mutex g_pcw_mu;
static std::unordered_map<std::u16string, PcwCounterSetReg *> g_pcw_regs_by_name;
static size_t g_pcw_reg_count = 0u;
static size_t g_pcw_query_count = 0u;
static size_t g_pcw_notifier_count = 0u;

static void pcw_reg_destroy(void *data)
{
    auto *reg = (PcwCounterSetReg *)data;
    if (!reg) return;
    {
        std::lock_guard<std::mutex> lk(g_pcw_mu);
        auto it = g_pcw_regs_by_name.find(reg->upper_name);
        if (it != g_pcw_regs_by_name.end() && it->second == reg) {
            g_pcw_regs_by_name.erase(it);
        }
        if (g_pcw_reg_count > 0u) g_pcw_reg_count--;
    }
    delete reg;
}

static void pcw_query_destroy(void *data)
{
    auto *q = (PcwQueryObj *)data;
    if (!q) return;
    {
        std::lock_guard<std::mutex> lk(g_pcw_mu);
        if (g_pcw_query_count > 0u) g_pcw_query_count--;
    }
    delete q;
}

static void pcw_notifier_destroy(void *data)
{
    auto *n = (PcwNotifierObj *)data;
    if (!n) return;
    {
        std::lock_guard<std::mutex> lk(g_pcw_mu);
        if (g_pcw_notifier_count > 0u) g_pcw_notifier_count--;
    }
    delete n;
}

static PcwCounterSetReg *get_pcw_reg(HANDLE h, tt::Ref &hold)
{
    if (!h || h == INVALID_HANDLE_VALUE || is_pseudo_handle(h)) return nullptr;
    hold = tt::handle(h, TT_OBJ_CUSTOM);
    if (!hold || hold->u.custom.kind != KIND_PCW_REG_ ||
        hold->u.custom.destroy != pcw_reg_destroy || !hold->u.custom.data) {
        return nullptr;
    }
    return (PcwCounterSetReg *)hold->u.custom.data;
}

static PcwQueryObj *get_pcw_query(HANDLE h, tt::Ref &hold)
{
    if (!h || h == INVALID_HANDLE_VALUE || is_pseudo_handle(h)) return nullptr;
    hold = tt::handle(h, TT_OBJ_CUSTOM);
    if (!hold || hold->u.custom.kind != KIND_PCW_QUERY_ ||
        hold->u.custom.destroy != pcw_query_destroy || !hold->u.custom.data) {
        return nullptr;
    }
    return (PcwQueryObj *)hold->u.custom.data;
}

static PcwNotifierObj *get_pcw_notifier(HANDLE h, tt::Ref &hold)
{
    if (!h || h == INVALID_HANDLE_VALUE || is_pseudo_handle(h)) return nullptr;
    hold = tt::handle(h, TT_OBJ_CUSTOM);
    if (!hold || hold->u.custom.kind != KIND_PCW_NOTIFIER_ ||
        hold->u.custom.destroy != pcw_notifier_destroy || !hold->u.custom.data) {
        return nullptr;
    }
    return (PcwNotifierObj *)hold->u.custom.data;
}

static bool probe_copy_security_descriptor(const void *sd, std::vector<uint8_t> &out, NTSTATUS *st_out)
{
    out.clear();
    if (!sd) {
        *st_out = ST_INVALID_PARAMETER_;
        return false;
    }
    struct SD_REL_HDR {
        BYTE  Revision;
        BYTE  Sbz1;
        WORD  Control;
        DWORD Owner;
        DWORD Group;
        DWORD Sacl;
        DWORD Dacl;
    };
    static_assert(sizeof(SD_REL_HDR) == 20u, "SD_REL_HDR size");

    if (!tt_probe_read_range(sd, sizeof(SD_REL_HDR), st_out)) return false;
    SD_REL_HDR rel{};
    memcpy(&rel, sd, sizeof(rel));
    if (rel.Revision != 1u) {
        *st_out = ST_INVALID_PARAMETER_;
        return false;
    }

    constexpr WORD SE_DACL_PRESENT_  = 0x0004u;
    constexpr WORD SE_SACL_PRESENT_  = 0x0010u;
    constexpr WORD SE_SELF_RELATIVE_ = 0x8000u;
    if (rel.Control & SE_SELF_RELATIVE_) {
        size_t total = sizeof(SD_REL_HDR);
        auto check_sid_off = [&](DWORD off) -> bool {
            if (!off) return true;
            if (off < sizeof(SD_REL_HDR) || off > MAX_PCW_PAYLOAD_BYTES_ - 8u) {
                *st_out = ST_INVALID_PARAMETER_;
                return false;
            }
            uint8_t sh[8];
            if (!tt_probe_read_range((const uint8_t *)sd + off, sizeof(sh), st_out)) return false;
            memcpy(sh, (const uint8_t *)sd + off, sizeof(sh));
            if (sh[0] != 1u || sh[1] > 15u) {
                *st_out = ST_INVALID_PARAMETER_;
                return false;
            }
            size_t slen = 8u + (size_t)sh[1] * 4u;
            if ((size_t)off + slen > MAX_PCW_PAYLOAD_BYTES_) {
                *st_out = ST_INVALID_PARAMETER_;
                return false;
            }
            if ((size_t)off + slen > total) total = (size_t)off + slen;
            return true;
        };
        auto check_acl_off = [&](DWORD off) -> bool {
            if (!off) return true;
            if (off < sizeof(SD_REL_HDR) || off > MAX_PCW_PAYLOAD_BYTES_ - 8u) {
                *st_out = ST_INVALID_PARAMETER_;
                return false;
            }
            uint8_t ah[8];
            if (!tt_probe_read_range((const uint8_t *)sd + off, sizeof(ah), st_out)) return false;
            memcpy(ah, (const uint8_t *)sd + off, sizeof(ah));
            WORD acl_sz = 0u;
            memcpy(&acl_sz, ah + 2, sizeof(acl_sz));
            if (acl_sz < 8u || (size_t)off + (size_t)acl_sz > MAX_PCW_PAYLOAD_BYTES_) {
                *st_out = ST_INVALID_PARAMETER_;
                return false;
            }
            if ((size_t)off + (size_t)acl_sz > total) total = (size_t)off + (size_t)acl_sz;
            return true;
        };
        DWORD sacl_off = (rel.Control & SE_SACL_PRESENT_) ? rel.Sacl : 0u;
        DWORD dacl_off = (rel.Control & SE_DACL_PRESENT_) ? rel.Dacl : 0u;
        if (!check_sid_off(rel.Owner) || !check_sid_off(rel.Group) ||
            !check_acl_off(sacl_off) || !check_acl_off(dacl_off)) {
            return false;
        }
        if (!tt_probe_read_range(sd, total, st_out)) return false;
        out.resize(total);
        memcpy(out.data(), sd, total);
        if (!(rel.Control & SE_SACL_PRESENT_)) {
            DWORD z = 0u;
            memcpy(out.data() + offsetof(SD_REL_HDR, Sacl), &z, sizeof(z));
        }
        if (!(rel.Control & SE_DACL_PRESENT_)) {
            DWORD z = 0u;
            memcpy(out.data() + offsetof(SD_REL_HDR, Dacl), &z, sizeof(z));
        }
        return true;
    }

    /* Absolute SECURITY_DESCRIPTOR: probe header + referenced SIDs/ACLs and pack self-relative */
    struct SD_ABS_HDR {
        BYTE  Revision;
        BYTE  Sbz1;
        WORD  Control;
        void *Owner;
        void *Group;
        void *Sacl;
        void *Dacl;
    };
    SD_ABS_HDR abs{};
    if (!tt_probe_read_range(sd, sizeof(abs), st_out)) return false;
    memcpy(&abs, sd, sizeof(abs));
    if (abs.Revision != 1u) {
        *st_out = ST_INVALID_PARAMETER_;
        return false;
    }

    std::vector<uint8_t> owner_b, group_b, sacl_b, dacl_b;
    auto read_sid_ptr = [&](void *p, std::vector<uint8_t> &dst) -> bool {
        if (!p) return true;
        uint8_t sh[8];
        if (!tt_probe_read_range(p, sizeof(sh), st_out)) return false;
        memcpy(sh, p, sizeof(sh));
        if (sh[0] != 1u || sh[1] > 15u) { *st_out = ST_INVALID_PARAMETER_; return false; }
        size_t slen = 8u + (size_t)sh[1] * 4u;
        if (!tt_probe_read_range(p, slen, st_out)) return false;
        dst.resize(slen);
        memcpy(dst.data(), p, slen);
        return true;
    };
    auto read_acl_ptr = [&](void *p, std::vector<uint8_t> &dst) -> bool {
        if (!p) return true;
        uint8_t ah[8];
        if (!tt_probe_read_range(p, sizeof(ah), st_out)) return false;
        memcpy(ah, p, sizeof(ah));
        WORD acl_sz = 0u;
        memcpy(&acl_sz, ah + 2, sizeof(acl_sz));
        if (acl_sz < 8u || acl_sz > MAX_PCW_PAYLOAD_BYTES_) { *st_out = ST_INVALID_PARAMETER_; return false; }
        if (!tt_probe_read_range(p, acl_sz, st_out)) return false;
        dst.resize(acl_sz);
        memcpy(dst.data(), p, acl_sz);
        return true;
    };
    void *abs_sacl = (abs.Control & SE_SACL_PRESENT_) ? abs.Sacl : nullptr;
    void *abs_dacl = (abs.Control & SE_DACL_PRESENT_) ? abs.Dacl : nullptr;
    if (!read_sid_ptr(abs.Owner, owner_b) || !read_sid_ptr(abs.Group, group_b) ||
        !read_acl_ptr(abs_sacl, sacl_b) || !read_acl_ptr(abs_dacl, dacl_b)) {
        return false;
    }

    size_t total = sizeof(SD_REL_HDR) + owner_b.size() + group_b.size() + sacl_b.size() + dacl_b.size();
    if (total > MAX_PCW_PAYLOAD_BYTES_) {
        *st_out = ST_INVALID_PARAMETER_;
        return false;
    }
    SD_REL_HDR packed{};
    packed.Revision = 1u;
    packed.Sbz1 = abs.Sbz1;
    packed.Control = (WORD)(abs.Control | SE_SELF_RELATIVE_);
    size_t off = sizeof(SD_REL_HDR);
    out.resize(total);
    if (!owner_b.empty()) { packed.Owner = (DWORD)off; memcpy(out.data() + off, owner_b.data(), owner_b.size()); off += owner_b.size(); }
    if (!group_b.empty()) { packed.Group = (DWORD)off; memcpy(out.data() + off, group_b.data(), group_b.size()); off += group_b.size(); }
    if (!sacl_b.empty())  { packed.Sacl  = (DWORD)off; memcpy(out.data() + off, sacl_b.data(),  sacl_b.size());  off += sacl_b.size();  }
    if (!dacl_b.empty())  { packed.Dacl  = (DWORD)off; memcpy(out.data() + off, dacl_b.data(),  dacl_b.size());  off += dacl_b.size();  }
    memcpy(out.data(), &packed, sizeof(packed));
    return true;
}

static WINAPI NTSTATUS tt_PcwRegisterCounterSet(HANDLE *ph_reg, const UNICODE_STRING *name,
                                               const void *security_descriptor)
{
    SaveLastError save_le;
    if (!ph_reg) return ST_INVALID_PARAMETER_;
    NTSTATUS st = ST_SUCCESS_;
    if (!tt_probe_write_range(ph_reg, sizeof(*ph_reg), &st)) return st;
    *ph_reg = nullptr;

    std::u16string cs_name;
    if (!probe_unicode_str(name, cs_name, &st)) return st;
    if (cs_name.empty()) return ST_INVALID_PARAMETER_;

    std::vector<uint8_t> sd_bytes;
    bool has_sd = false;
    if (security_descriptor) {
        if (!probe_copy_security_descriptor(security_descriptor, sd_bytes, &st)) return st;
        has_sd = true;
    }

    std::u16string key = to_upper_u16(cs_name);
    auto *reg = new (std::nothrow) PcwCounterSetReg();
    if (!reg) return ST_INSUFFICIENT_RESOURCES_;
    reg->upper_name = key;
    reg->orig_name = std::move(cs_name);
    reg->flags = 0u;
    reg->connected = true;
    reg->has_sd = has_sd;
    reg->sd = std::move(sd_bytes);

    {
        std::lock_guard<std::mutex> lk(g_pcw_mu);
        if (g_pcw_reg_count >= MAX_PCW_REGISTRATIONS_) {
            delete reg;
            return ST_INSUFFICIENT_RESOURCES_;
        }
        if (g_pcw_regs_by_name.count(key)) {
            delete reg;
            return ST_OBJECT_NAME_COLLISION_;
        }
        g_pcw_regs_by_name[key] = reg;
        g_pcw_reg_count++;
    }

    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) {
        pcw_reg_destroy(reg);
        return ST_INSUFFICIENT_RESOURCES_;
    }
    o->u.custom.kind = KIND_PCW_REG_;
    o->u.custom.data = reg;
    o->u.custom.destroy = pcw_reg_destroy;
    HANDLE h = tt_handle_alloc(o);
    if (!h) {
        tt_object_release(o);
        return ST_INSUFFICIENT_RESOURCES_;
    }
    *ph_reg = h;
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_PcwDisconnectCounterSet(HANDLE h_reg, ULONG flags)
{
    SaveLastError save_le;
    (void)flags;
    tt::Ref hold;
    PcwCounterSetReg *reg = get_pcw_reg(h_reg, hold);
    if (!reg) return ST_INVALID_HANDLE_;
    std::lock_guard<std::mutex> lk(g_pcw_mu);
    reg->connected = false;
    auto it = g_pcw_regs_by_name.find(reg->upper_name);
    if (it != g_pcw_regs_by_name.end() && it->second == reg) {
        g_pcw_regs_by_name.erase(it);
    }
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_PcwCreateQuery(HANDLE *ph_query, const void *reserved)
{
    SaveLastError save_le;
    (void)reserved;
    if (!ph_query) return ST_INVALID_PARAMETER_;
    NTSTATUS st = ST_SUCCESS_;
    if (!tt_probe_write_range(ph_query, sizeof(*ph_query), &st)) return st;
    *ph_query = nullptr;

    {
        std::lock_guard<std::mutex> lk(g_pcw_mu);
        if (g_pcw_query_count >= MAX_PCW_QUERIES_) return ST_INSUFFICIENT_RESOURCES_;
        g_pcw_query_count++;
    }
    auto *q = new (std::nothrow) PcwQueryObj();
    if (!q) {
        std::lock_guard<std::mutex> lk(g_pcw_mu);
        if (g_pcw_query_count > 0u) g_pcw_query_count--;
        return ST_INSUFFICIENT_RESOURCES_;
    }
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) {
        pcw_query_destroy(q);
        return ST_INSUFFICIENT_RESOURCES_;
    }
    o->u.custom.kind = KIND_PCW_QUERY_;
    o->u.custom.data = q;
    o->u.custom.destroy = pcw_query_destroy;
    HANDLE h = tt_handle_alloc(o);
    if (!h) {
        tt_object_release(o);
        return ST_INSUFFICIENT_RESOURCES_;
    }
    *ph_query = h;
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_PcwAddQueryItem(HANDLE h_query, ULONG id,
                                         const UNICODE_STRING *machine_name,
                                         const UNICODE_STRING *counterset_name,
                                         const UNICODE_STRING *instance_mask,
                                         ULONG flags, const void *user_data,
                                         ULONG reserved1, ULONG reserved2)
{
    SaveLastError save_le;
    (void)reserved1;
    (void)reserved2;
    tt::Ref hold;
    PcwQueryObj *q = get_pcw_query(h_query, hold);
    if (!q) return ST_INVALID_HANDLE_;

    NTSTATUS st = ST_SUCCESS_;
    std::u16string mach, cs, inst;
    if (machine_name && !probe_unicode_str(machine_name, mach, &st)) return st;
    if (!probe_unicode_str(counterset_name, cs, &st)) return st;
    if (cs.empty()) return ST_INVALID_PARAMETER_;
    if (instance_mask && !probe_unicode_str(instance_mask, inst, &st)) return st;

    std::lock_guard<std::mutex> lk(g_pcw_mu);
    for (const auto &it : q->items) {
        if (it.id == id) return ST_OBJECT_NAME_COLLISION_;
    }
    if (q->items.size() >= MAX_PCW_QUERY_ITEMS_) return ST_INSUFFICIENT_RESOURCES_;
    PcwQueryItem item;
    item.id = id;
    item.machine = std::move(mach);
    item.counterset = std::move(cs);
    item.instance_mask = std::move(inst);
    item.flags = flags;
    item.user_data = (ULONG_PTR)user_data;
    q->items.push_back(std::move(item));
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_PcwRemoveQueryItem(HANDLE h_query, ULONG id)
{
    SaveLastError save_le;
    tt::Ref hold;
    PcwQueryObj *q = get_pcw_query(h_query, hold);
    if (!q) return ST_INVALID_HANDLE_;

    std::lock_guard<std::mutex> lk(g_pcw_mu);
    for (auto it = q->items.begin(); it != q->items.end(); ++it) {
        if (it->id == id) {
            q->items.erase(it);
            return ST_SUCCESS_;
        }
    }
    return ST_NOT_FOUND_;
}

static WINAPI NTSTATUS tt_PcwSetQueryItemUserData(HANDLE h_query, ULONG id, ULONG_PTR user_data)
{
    SaveLastError save_le;
    tt::Ref hold;
    PcwQueryObj *q = get_pcw_query(h_query, hold);
    if (!q) return ST_INVALID_HANDLE_;

    std::lock_guard<std::mutex> lk(g_pcw_mu);
    for (auto &it : q->items) {
        if (it.id == id) {
            it.user_data = user_data;
            return ST_SUCCESS_;
        }
    }
    return ST_NOT_FOUND_;
}

static WINAPI NTSTATUS tt_PcwCollectData(HANDLE h_query, void *buffer, ULONG buffer_size,
                                        ULONG *bytes_returned)
{
    SaveLastError save_le;
    tt::Ref hold;
    PcwQueryObj *q = get_pcw_query(h_query, hold);
    if (!q) return ST_INVALID_HANDLE_;

    NTSTATUS st = ST_SUCCESS_;
    if (bytes_returned && !tt_probe_write_range(bytes_returned, sizeof(*bytes_returned), &st))
        return st;
    if (buffer_size > 0u) {
        if (!buffer) return ST_INVALID_PARAMETER_;
        if (!tt_probe_write_range(buffer, buffer_size, &st)) return st;
    }

    std::vector<uint8_t> out;
    {
        std::lock_guard<std::mutex> lk(g_pcw_mu);
        ULONG count = (ULONG)q->items.size();
        size_t need = sizeof(ULONG) + (size_t)count * (2u * sizeof(ULONG));
        out.resize(need);
        memcpy(out.data(), &count, sizeof(ULONG));
        size_t off = sizeof(ULONG);
        for (const auto &it : q->items) {
            ULONG pair[2] = { it.id, it.flags };
            memcpy(out.data() + off, pair, sizeof(pair));
            off += sizeof(pair);
        }
    }

    if (bytes_returned) *bytes_returned = (ULONG)out.size();
    if (buffer_size < out.size() || !buffer) return ST_BUFFER_TOO_SMALL_;
    memcpy(buffer, out.data(), out.size());
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_PcwEnumerateInstances(const UNICODE_STRING *machine_name,
                                               const UNICODE_STRING *counterset_name,
                                               const UNICODE_STRING *instance_mask,
                                               void *buffer, ULONG buffer_size,
                                               ULONG *bytes_returned)
{
    SaveLastError save_le;
    NTSTATUS st = ST_SUCCESS_;
    std::u16string mach, cs, inst;
    if (machine_name && !probe_unicode_str(machine_name, mach, &st)) return st;
    if (!probe_unicode_str(counterset_name, cs, &st)) return st;
    if (cs.empty()) return ST_INVALID_PARAMETER_;
    if (instance_mask && !probe_unicode_str(instance_mask, inst, &st)) return st;
    if (bytes_returned && !tt_probe_write_range(bytes_returned, sizeof(*bytes_returned), &st))
        return st;
    if (buffer_size > 0u) {
        if (!buffer) return ST_INVALID_PARAMETER_;
        if (!tt_probe_write_range(buffer, buffer_size, &st)) return st;
    }

    std::u16string key = to_upper_u16(cs);
    bool found = false;
    {
        std::lock_guard<std::mutex> lk(g_pcw_mu);
        auto it = g_pcw_regs_by_name.find(key);
        found = (it != g_pcw_regs_by_name.end() && it->second && it->second->connected);
    }
    if (!found) {
        if (bytes_returned) *bytes_returned = 0u;
        return ST_OBJECT_NAME_NOT_FOUND_;
    }

    constexpr ULONG need = (ULONG)sizeof(ULONG);
    if (bytes_returned) *bytes_returned = need;
    if (buffer_size < need || !buffer) return ST_BUFFER_TOO_SMALL_;
    ULONG zero = 0u;
    memcpy(buffer, &zero, sizeof(zero));
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_PcwCreateNotifier(HANDLE *ph_notifier, const UNICODE_STRING *name)
{
    SaveLastError save_le;
    if (!ph_notifier) return ST_INVALID_PARAMETER_;
    NTSTATUS st = ST_SUCCESS_;
    if (!tt_probe_write_range(ph_notifier, sizeof(*ph_notifier), &st)) return st;
    *ph_notifier = nullptr;

    std::u16string n_name;
    if (name && !probe_unicode_str(name, n_name, &st)) return st;

    {
        std::lock_guard<std::mutex> lk(g_pcw_mu);
        if (g_pcw_notifier_count >= MAX_PCW_NOTIFIERS_) return ST_INSUFFICIENT_RESOURCES_;
        g_pcw_notifier_count++;
    }
    auto *n = new (std::nothrow) PcwNotifierObj();
    if (!n) {
        std::lock_guard<std::mutex> lk(g_pcw_mu);
        if (g_pcw_notifier_count > 0u) g_pcw_notifier_count--;
        return ST_INSUFFICIENT_RESOURCES_;
    }
    n->name = std::move(n_name);
    n->flags = 0u;
    n->alive = true;

    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) {
        pcw_notifier_destroy(n);
        return ST_INSUFFICIENT_RESOURCES_;
    }
    o->u.custom.kind = KIND_PCW_NOTIFIER_;
    o->u.custom.data = n;
    o->u.custom.destroy = pcw_notifier_destroy;
    HANDLE h = tt_handle_alloc(o);
    if (!h) {
        tt_object_release(o);
        return ST_INSUFFICIENT_RESOURCES_;
    }
    *ph_notifier = h;
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_PcwIsNotifierAlive(HANDLE h_notifier, BOOLEAN *p_is_alive, ULONG flags)
{
    SaveLastError save_le;
    (void)flags;
    tt::Ref hold;
    PcwNotifierObj *n = get_pcw_notifier(h_notifier, hold);
    if (!n) return ST_INVALID_HANDLE_;
    if (!p_is_alive) return ST_INVALID_PARAMETER_;
    NTSTATUS st = ST_SUCCESS_;
    if (!tt_probe_write_range(p_is_alive, sizeof(*p_is_alive), &st)) return st;

    std::lock_guard<std::mutex> lk(g_pcw_mu);
    *p_is_alive = n->alive ? 1 : 0;
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_PcwSendNotification(HANDLE h_notifier, ULONG notif_id,
                                             const void *in_buf, ULONG in_size,
                                             void *out_buf, ULONG out_size,
                                             ULONG *bytes_returned, void *overlapped)
{
    SaveLastError save_le;
    (void)overlapped;
    tt::Ref hold;
    PcwNotifierObj *n = get_pcw_notifier(h_notifier, hold);
    if (!n) return ST_INVALID_HANDLE_;

    NTSTATUS st = ST_SUCCESS_;
    if (bytes_returned && !tt_probe_write_range(bytes_returned, sizeof(*bytes_returned), &st))
        return st;
    if (in_size > MAX_PCW_PAYLOAD_BYTES_) return ST_INVALID_PARAMETER_;
    if (in_size > 0u) {
        if (!in_buf) return ST_INVALID_PARAMETER_;
        if (!tt_probe_read_range(in_buf, in_size, &st)) return st;
    }
    if (out_size > 0u) {
        if (!out_buf) return ST_INVALID_PARAMETER_;
        if (!tt_probe_write_range(out_buf, out_size, &st)) return st;
    }

    PcwNotifPacket pkt;
    pkt.id = notif_id;
    if (in_size > 0u) {
        pkt.payload.resize(in_size);
        memcpy(pkt.payload.data(), in_buf, in_size);
    }

    {
        std::lock_guard<std::mutex> lk(g_pcw_mu);
        if (n->pending.size() >= MAX_PCW_NOTIF_QUEUE_) return ST_INSUFFICIENT_RESOURCES_;
        n->pending.push_back(std::move(pkt));
    }
    if (bytes_returned) *bytes_returned = 0u;
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_PcwSendStatelessNotification(const UNICODE_STRING *counterset_name,
                                                      ULONG notif_id,
                                                      const void *in_buf, ULONG in_size,
                                                      void *out_buf, ULONG out_size,
                                                      ULONG *bytes_returned, void *overlapped)
{
    SaveLastError save_le;
    (void)notif_id;
    (void)overlapped;
    NTSTATUS st = ST_SUCCESS_;
    std::u16string cs;
    if (!probe_unicode_str(counterset_name, cs, &st)) return st;
    if (cs.empty()) return ST_INVALID_PARAMETER_;
    if (bytes_returned && !tt_probe_write_range(bytes_returned, sizeof(*bytes_returned), &st))
        return st;
    if (in_size > MAX_PCW_PAYLOAD_BYTES_) return ST_INVALID_PARAMETER_;
    if (in_size > 0u) {
        if (!in_buf) return ST_INVALID_PARAMETER_;
        if (!tt_probe_read_range(in_buf, in_size, &st)) return st;
    }
    if (out_size > 0u) {
        if (!out_buf) return ST_INVALID_PARAMETER_;
        if (!tt_probe_write_range(out_buf, out_size, &st)) return st;
    }

    std::u16string key = to_upper_u16(cs);
    bool found = false;
    {
        std::lock_guard<std::mutex> lk(g_pcw_mu);
        auto it = g_pcw_regs_by_name.find(key);
        found = (it != g_pcw_regs_by_name.end() && it->second && it->second->connected);
    }
    if (bytes_returned) *bytes_returned = 0u;
    return found ? ST_SUCCESS_ : ST_OBJECT_NAME_NOT_FOUND_;
}

static WINAPI NTSTATUS tt_PcwReadNotificationData(HANDLE h_notifier, void *buffer,
                                                 ULONG buffer_size, ULONG *bytes_returned)
{
    SaveLastError save_le;
    tt::Ref hold;
    PcwNotifierObj *n = get_pcw_notifier(h_notifier, hold);
    if (!n) return ST_INVALID_HANDLE_;

    NTSTATUS st = ST_SUCCESS_;
    if (bytes_returned && !tt_probe_write_range(bytes_returned, sizeof(*bytes_returned), &st))
        return st;
    if (buffer_size > 0u) {
        if (!buffer) return ST_INVALID_PARAMETER_;
        if (!tt_probe_write_range(buffer, buffer_size, &st)) return st;
    }

    PcwNotifPacket pkt;
    size_t need = 0u;
    {
        std::lock_guard<std::mutex> lk(g_pcw_mu);
        if (n->pending.empty()) {
            if (bytes_returned) *bytes_returned = 0u;
            return ST_NO_MORE_ENTRIES_;
        }
        const PcwNotifPacket &front = n->pending.front();
        need = sizeof(ULONG) + front.payload.size();
        if (buffer_size < need || !buffer) {
            if (bytes_returned) *bytes_returned = (ULONG)need;
            return ST_BUFFER_TOO_SMALL_;
        }
        pkt = std::move(n->pending.front());
        n->pending.pop_front();
        if (n->in_flight.size() < MAX_PCW_NOTIF_QUEUE_) n->in_flight.insert(pkt.id);
    }

    memcpy(buffer, &pkt.id, sizeof(ULONG));
    if (!pkt.payload.empty()) {
        memcpy((uint8_t *)buffer + sizeof(ULONG), pkt.payload.data(), pkt.payload.size());
    }
    if (bytes_returned) *bytes_returned = (ULONG)need;
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_PcwCompleteNotification(HANDLE h_notifier, ULONG notif_id,
                                                 NTSTATUS status, const void *out_buf,
                                                 ULONG out_size)
{
    SaveLastError save_le;
    (void)status;
    tt::Ref hold;
    PcwNotifierObj *n = get_pcw_notifier(h_notifier, hold);
    if (!n) return ST_INVALID_HANDLE_;

    NTSTATUS st = ST_SUCCESS_;
    if (out_size > MAX_PCW_PAYLOAD_BYTES_) return ST_INVALID_PARAMETER_;
    if (out_size > 0u) {
        if (!out_buf) return ST_INVALID_PARAMETER_;
        if (!tt_probe_read_range(out_buf, out_size, &st)) return st;
    }

    std::lock_guard<std::mutex> lk(g_pcw_mu);
    n->in_flight.erase(notif_id);
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_PcwSetCounterSetSecurity(const UNICODE_STRING *counterset_name,
                                                  ULONG security_info,
                                                  const void *security_descriptor)
{
    SaveLastError save_le;
    NTSTATUS st = ST_SUCCESS_;
    std::u16string cs;
    if (!probe_unicode_str(counterset_name, cs, &st)) return st;
    if (cs.empty()) return ST_INVALID_PARAMETER_;

    std::vector<uint8_t> sd_copy;
    if (!probe_copy_security_descriptor(security_descriptor, sd_copy, &st)) return st;

    std::u16string key = to_upper_u16(cs);
    std::lock_guard<std::mutex> lk(g_pcw_mu);
    auto it = g_pcw_regs_by_name.find(key);
    if (it == g_pcw_regs_by_name.end() || !it->second || !it->second->connected)
        return ST_OBJECT_NAME_NOT_FOUND_;
    it->second->has_sd = true;
    it->second->sd_info = security_info;
    it->second->sd = std::move(sd_copy);
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_PcwQueryCounterSetSecurity(const UNICODE_STRING *counterset_name,
                                                    ULONG security_info,
                                                    void *security_descriptor,
                                                    ULONG buffer_size,
                                                    ULONG *bytes_needed)
{
    SaveLastError save_le;
    (void)security_info;
    NTSTATUS st = ST_SUCCESS_;
    std::u16string cs;
    if (!probe_unicode_str(counterset_name, cs, &st)) return st;
    if (cs.empty()) return ST_INVALID_PARAMETER_;
    if (bytes_needed && !tt_probe_write_range(bytes_needed, sizeof(*bytes_needed), &st))
        return st;
    if (buffer_size > 0u) {
        if (!security_descriptor) return ST_INVALID_PARAMETER_;
        if (!tt_probe_write_range(security_descriptor, buffer_size, &st)) return st;
    }

    std::u16string key = to_upper_u16(cs);
    std::vector<uint8_t> sd_copy;
    bool found = false;
    bool has_sd = false;
    {
        std::lock_guard<std::mutex> lk(g_pcw_mu);
        auto it = g_pcw_regs_by_name.find(key);
        if (it != g_pcw_regs_by_name.end() && it->second && it->second->connected) {
            found = true;
            has_sd = it->second->has_sd;
            if (has_sd) sd_copy = it->second->sd;
        }
    }
    if (!found) {
        if (bytes_needed) *bytes_needed = 0u;
        return ST_OBJECT_NAME_NOT_FOUND_;
    }
    if (!has_sd) {
        if (bytes_needed) *bytes_needed = 0u;
        return ST_NOT_FOUND_;
    }
    if (bytes_needed) *bytes_needed = (ULONG)sd_copy.size();
    if (buffer_size < sd_copy.size() || (sd_copy.size() > 0u && !security_descriptor))
        return ST_BUFFER_TOO_SMALL_;
    if (!sd_copy.empty()) memcpy(security_descriptor, sd_copy.data(), sd_copy.size());
    return ST_SUCCESS_;
}

static WINAPI NTSTATUS tt_PcwClearCounterSetSecurity(const UNICODE_STRING *counterset_name)
{
    SaveLastError save_le;
    NTSTATUS st = ST_SUCCESS_;
    std::u16string cs;
    if (!probe_unicode_str(counterset_name, cs, &st)) return st;
    if (cs.empty()) return ST_INVALID_PARAMETER_;

    std::u16string key = to_upper_u16(cs);
    std::lock_guard<std::mutex> lk(g_pcw_mu);
    auto it = g_pcw_regs_by_name.find(key);
    if (it == g_pcw_regs_by_name.end() || !it->second || !it->second->connected)
        return ST_OBJECT_NAME_NOT_FOUND_;
    it->second->has_sd = false;
    it->second->sd_info = 0u;
    it->second->sd.clear();
    return ST_SUCCESS_;
}

/* ============================================================================
 * 3. RegKrn* & Registry Internal (20 exports — kernelbase-only)
 *    All Reg*KeyExInternalA/W probe guest pointers upfront and pass original
 *    guest pointers directly to advapi32!Reg*KeyEx* (zero host pointers passed
 *    to probing functions). All RegKrnGet*Address* return guest-heap slots
 *    (zero raw host .bss pointers exposed). All preserve LastError.
 * ============================================================================ */

static std::atomic<DWORD> g_reg_ext_flags{0u};
static std::atomic<DWORD> g_app_key_loaded{0u};
static std::atomic<DWORD> g_dll_has_thread_state{0u};

static std::mutex g_regkrn_slots_mu;
static void *g_guest_app_key_event_slot = nullptr;
static void *g_guest_classes_enum_table_slot = nullptr;
static HKEY *g_guest_hkcr_slot = nullptr;

static void *get_or_alloc_guest_slot(void **slot_ptr, size_t bytes, bool init_hkcr)
{
    void *p = __atomic_load_n(slot_ptr, __ATOMIC_ACQUIRE);
    if (p) return p;
    std::lock_guard<std::mutex> lk(g_regkrn_slots_mu);
    p = *slot_ptr;
    if (p) return p;
    p = tt_heap_alloc(bytes, true);
    if (!p) return nullptr;
    if (init_hkcr) {
        HKEY hkcr = (HKEY)(LONG_PTR)(int32_t)0x80000000; /* HKEY_CLASSES_ROOT (sign-extended on x64) */
        memcpy(p, &hkcr, sizeof(hkcr));
    }
    __atomic_store_n(slot_ptr, p, __ATOMIC_RELEASE);
    return p;
}

static WINAPI LONG tt_CLOSE_LOCAL_HANDLE_INTERNAL(HKEY h_key)
{
    SaveLastError save_le;
    if (is_predefined_hkey(h_key)) return (LONG)ERR_SUCCESS_;
    if (!h_key || h_key == INVALID_HANDLE_VALUE || is_pseudo_handle(h_key))
        return (LONG)ERR_INVALID_HANDLE_;
    tt::Ref o = tt::handle(h_key, TT_OBJ_KEY);
    if (!o) return (LONG)ERR_INVALID_HANDLE_;
    return tt_handle_close_if(h_key, o.get()) ? (LONG)ERR_SUCCESS_ : (LONG)ERR_INVALID_HANDLE_;
}

static WINAPI LONG tt_GetHivePath(HKEY h_key, WCHAR *psz_path, DWORD *pcch_path)
{
    SaveLastError save_le;
    if (!pcch_path) return (LONG)ERR_INVALID_PARAMETER_;
    if (!probe_write(pcch_path, sizeof(*pcch_path))) return (LONG)ERR_NOACCESS_;
    DWORD cap = *pcch_path;
    if (cap > 0u) {
        if (!psz_path) return (LONG)ERR_INVALID_PARAMETER_;
        if ((size_t)cap > (SIZE_MAX / sizeof(WCHAR))) return (LONG)ERR_INVALID_PARAMETER_;
        if (!probe_write(psz_path, (size_t)cap * sizeof(WCHAR))) return (LONG)ERR_NOACCESS_;
    }

    const char16_t *hive = nullptr;
    uint32_t pre = norm_predef_hkey(h_key);
    if (pre == 0x80000000u)      hive = u"C:\\Windows\\System32\\config\\SOFTWARE";
    else if (pre == 0x80000001u) hive = u"C:\\Users\\Public\\NTUSER.DAT";
    else if (pre == 0x80000002u) hive = u"C:\\Windows\\System32\\config\\SYSTEM";
    else if (pre == 0x80000003u) hive = u"C:\\Windows\\System32\\config\\DEFAULT";
    else if (pre == 0x80000005u) hive = u"C:\\Windows\\System32\\config\\SYSTEM";
    else if (pre != 0u)          hive = u"C:\\Windows\\System32\\config\\SYSTEM";
    else {
        if (!h_key || h_key == INVALID_HANDLE_VALUE || is_pseudo_handle(h_key))
            return (LONG)ERR_INVALID_HANDLE_;
        tt::Ref o = tt::handle(h_key, TT_OBJ_KEY);
        if (!o) return (LONG)ERR_INVALID_HANDLE_;
        hive = u"C:\\Windows\\System32\\config\\SYSTEM";
    }

    size_t len = 0u;
    while (hive[len]) len++;
    DWORD need = (DWORD)(len + 1u);
    if (cap < need || !psz_path) {
        *pcch_path = need;
        return (LONG)ERR_INSUFFICIENT_BUFFER_;
    }
    memcpy(psz_path, hive, (size_t)need * sizeof(WCHAR));
    *pcch_path = need;
    return (LONG)ERR_SUCCESS_;
}

static WINAPI DWORD tt_GetRegistryExtensionFlags(void)
{
    SaveLastError save_le;
    return g_reg_ext_flags.load(std::memory_order_acquire);
}

static WINAPI LONG tt_MapPredefinedHandleInternal(HKEY h_key, HKEY *phk_result,
                                                  HKEY *phk_close, void *reserved)
{
    SaveLastError save_le;
    (void)reserved;
    if (!phk_result) return (LONG)ERR_INVALID_PARAMETER_;
    if (!probe_write(phk_result, sizeof(*phk_result))) return (LONG)ERR_NOACCESS_;
    *phk_result = nullptr;
    if (phk_close) {
        if (!probe_write(phk_close, sizeof(*phk_close))) return (LONG)ERR_NOACCESS_;
        *phk_close = nullptr;
    }

    if (is_predefined_hkey(h_key)) {
        *phk_result = h_key;
        return (LONG)ERR_SUCCESS_;
    }
    if (!h_key || h_key == INVALID_HANDLE_VALUE || is_pseudo_handle(h_key))
        return (LONG)ERR_INVALID_HANDLE_;
    tt::Ref o = tt::handle(h_key, TT_OBJ_KEY);
    if (!o) return (LONG)ERR_INVALID_HANDLE_;
    *phk_result = h_key;
    return (LONG)ERR_SUCCESS_;
}

static WINAPI NTSTATUS tt_OpenRegKey(HKEY *ph_key, const WCHAR *wsz_path,
                                    DWORD sam_desired, DWORD ul_options)
{
    SaveLastError save_le;
    if (!ph_key || !wsz_path) return ST_INVALID_PARAMETER_;
    NTSTATUS st = ST_SUCCESS_;
    if (!tt_probe_write_range(ph_key, sizeof(*ph_key), &st)) return st;
    *ph_key = nullptr;

    std::u16string path;
    if (!probe_copy_wstr(wsz_path, path, 32768)) return ST_ACCESS_VIOLATION_;
    if (path.empty()) return ST_INVALID_PARAMETER_;

    std::u16string nt_path;
    if (path[0] == u'\\') {
        nt_path = path;
    } else {
        nt_path = u"\\Registry\\Machine\\";
        nt_path += path;
    }
    if (nt_path.size() * 2u > 0xFFFEu) return ST_INVALID_PARAMETER_;

    UNICODE_STRING us{};
    us.Length = (USHORT)(nt_path.size() * 2u);
    us.MaximumLength = (USHORT)((nt_path.size() + 1u) * 2u);
    us.Buffer = (WCHAR *)nt_path.c_str();

    tt_oa_raw oa{};
    oa.Length = sizeof(oa);
    oa.RootDirectory = nullptr;
    oa.ObjectName = &us;
    oa.Attributes = 0x40u; /* OBJ_CASE_INSENSITIVE */

    HANDLE out_h = nullptr;
    st = tt_nt_open_key_ex_internal(&out_h, sam_desired ? sam_desired : 0x20019u /* KEY_READ */,
                                    &oa, ul_options, /*probe_oa=*/false);
    if (st >= 0) *ph_key = out_h;
    return st;
}

static WINAPI LONG tt_PoolPerAppKeyStateInternal(void *state)
{
    SaveLastError save_le;
    (void)state;
    return (LONG)ERR_SUCCESS_;
}

static WINAPI LONG tt_RegCreateKeyExInternalW(HKEY h_key, LPCWSTR lp_subkey, DWORD reserved,
                                              LPWSTR lp_class, DWORD dw_options,
                                              DWORD sam_desired, void *lp_sa,
                                              HKEY *phk_result, DWORD *lpdw_disp,
                                              void *p_ext_param)
{
    SaveLastError save_le;
    (void)p_ext_param;
    if (reserved != 0u || !phk_result) return (LONG)ERR_INVALID_PARAMETER_;
    if (!probe_write(phk_result, sizeof(*phk_result))) return (LONG)ERR_NOACCESS_;
    if (lpdw_disp && !probe_write(lpdw_disp, sizeof(*lpdw_disp))) return (LONG)ERR_NOACCESS_;
    size_t len = 0u;
    if (lp_subkey && !tt_safe_cwcsnlen(lp_subkey, 32768u, &len)) return (LONG)ERR_NOACCESS_;
    if (lp_class && !tt_safe_cwcsnlen(lp_class, 32768u, &len)) return (LONG)ERR_NOACCESS_;
    if (lp_sa && !probe_read(lp_sa, sizeof(SECURITY_ATTRIBUTES_KB5)))
        return (LONG)ERR_NOACCESS_;

    static void *s_fn = nullptr;
    auto fn = cached_fn<LONG (WINAPI *)(HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, DWORD, void *,
                                        HKEY *, DWORD *)>(&s_fn, "advapi32", "RegCreateKeyExW");
    return fn ? fn(h_key, lp_subkey, 0u, lp_class, dw_options, sam_desired, lp_sa,
                   phk_result, lpdw_disp)
              : (LONG)ERR_NOT_SUPPORTED_;
}

static WINAPI LONG tt_RegCreateKeyExInternalA(HKEY h_key, LPCSTR lp_subkey, DWORD reserved,
                                              LPSTR lp_class, DWORD dw_options,
                                              DWORD sam_desired, void *lp_sa,
                                              HKEY *phk_result, DWORD *lpdw_disp,
                                              void *p_ext_param)
{
    SaveLastError save_le;
    (void)p_ext_param;
    if (reserved != 0u || !phk_result) return (LONG)ERR_INVALID_PARAMETER_;
    if (!probe_write(phk_result, sizeof(*phk_result))) return (LONG)ERR_NOACCESS_;
    if (lpdw_disp && !probe_write(lpdw_disp, sizeof(*lpdw_disp))) return (LONG)ERR_NOACCESS_;
    size_t len = 0u;
    if (lp_subkey && !tt_safe_cstrnlen(lp_subkey, 32768u, &len)) return (LONG)ERR_NOACCESS_;
    if (lp_class && !tt_safe_cstrnlen(lp_class, 32768u, &len)) return (LONG)ERR_NOACCESS_;
    if (lp_sa && !probe_read(lp_sa, sizeof(SECURITY_ATTRIBUTES_KB5)))
        return (LONG)ERR_NOACCESS_;

    static void *s_fn = nullptr;
    auto fn = cached_fn<LONG (WINAPI *)(HKEY, LPCSTR, DWORD, LPSTR, DWORD, DWORD, void *,
                                        HKEY *, DWORD *)>(&s_fn, "advapi32", "RegCreateKeyExA");
    return fn ? fn(h_key, lp_subkey, 0u, lp_class, dw_options, sam_desired, lp_sa,
                   phk_result, lpdw_disp)
              : (LONG)ERR_NOT_SUPPORTED_;
}

static WINAPI LONG tt_RegOpenKeyExInternalW(HKEY h_key, LPCWSTR lp_subkey, DWORD ul_options,
                                            DWORD sam_desired, HKEY *phk_result,
                                            void *p_ext_param)
{
    SaveLastError save_le;
    (void)p_ext_param;
    if (!phk_result) return (LONG)ERR_INVALID_PARAMETER_;
    if (!probe_write(phk_result, sizeof(*phk_result))) return (LONG)ERR_NOACCESS_;
    size_t len = 0u;
    if (lp_subkey && !tt_safe_cwcsnlen(lp_subkey, 32768u, &len)) return (LONG)ERR_NOACCESS_;

    static void *s_fn = nullptr;
    auto fn = cached_fn<LONG (WINAPI *)(HKEY, LPCWSTR, DWORD, DWORD, HKEY *)>(
        &s_fn, "advapi32", "RegOpenKeyExW");
    return fn ? fn(h_key, lp_subkey, ul_options, sam_desired, phk_result)
              : (LONG)ERR_NOT_SUPPORTED_;
}

static WINAPI LONG tt_RegOpenKeyExInternalA(HKEY h_key, LPCSTR lp_subkey, DWORD ul_options,
                                            DWORD sam_desired, HKEY *phk_result,
                                            void *p_ext_param)
{
    SaveLastError save_le;
    (void)p_ext_param;
    if (!phk_result) return (LONG)ERR_INVALID_PARAMETER_;
    if (!probe_write(phk_result, sizeof(*phk_result))) return (LONG)ERR_NOACCESS_;
    size_t len = 0u;
    if (lp_subkey && !tt_safe_cstrnlen(lp_subkey, 32768u, &len)) return (LONG)ERR_NOACCESS_;

    static void *s_fn = nullptr;
    auto fn = cached_fn<LONG (WINAPI *)(HKEY, LPCSTR, DWORD, DWORD, HKEY *)>(
        &s_fn, "advapi32", "RegOpenKeyExA");
    return fn ? fn(h_key, lp_subkey, ul_options, sam_desired, phk_result)
              : (LONG)ERR_NOT_SUPPORTED_;
}

static WINAPI LONG tt_RegDeleteKeyExInternalW(HKEY h_key, LPCWSTR lp_subkey, DWORD sam_desired,
                                              DWORD reserved, void *p_ext_param)
{
    SaveLastError save_le;
    (void)p_ext_param;
    if (reserved != 0u || !lp_subkey) return (LONG)ERR_INVALID_PARAMETER_;
    size_t len = 0u;
    if (!tt_safe_cwcsnlen(lp_subkey, 32768u, &len)) return (LONG)ERR_NOACCESS_;

    static void *s_fn = nullptr;
    auto fn = cached_fn<LONG (WINAPI *)(HKEY, LPCWSTR, DWORD, DWORD)>(
        &s_fn, "advapi32", "RegDeleteKeyExW");
    return fn ? fn(h_key, lp_subkey, sam_desired, 0u) : (LONG)ERR_NOT_SUPPORTED_;
}

static WINAPI LONG tt_RegDeleteKeyExInternalA(HKEY h_key, LPCSTR lp_subkey, DWORD sam_desired,
                                              DWORD reserved, void *p_ext_param)
{
    SaveLastError save_le;
    (void)p_ext_param;
    if (reserved != 0u || !lp_subkey) return (LONG)ERR_INVALID_PARAMETER_;
    size_t len = 0u;
    if (!tt_safe_cstrnlen(lp_subkey, 32768u, &len)) return (LONG)ERR_NOACCESS_;

    static void *s_fn = nullptr;
    auto fn = cached_fn<LONG (WINAPI *)(HKEY, LPCSTR, DWORD, DWORD)>(
        &s_fn, "advapi32", "RegDeleteKeyExA");
    return fn ? fn(h_key, lp_subkey, sam_desired, 0u) : (LONG)ERR_NOT_SUPPORTED_;
}

static WINAPI void *tt_RegKrnGetAppKeyEventAddressInternal(void)
{
    SaveLastError save_le;
    return get_or_alloc_guest_slot(&g_guest_app_key_event_slot, sizeof(HANDLE), false);
}

static WINAPI DWORD tt_RegKrnGetAppKeyLoaded(void)
{
    SaveLastError save_le;
    return g_app_key_loaded.load(std::memory_order_acquire);
}

static WINAPI void *tt_RegKrnGetClassesEnumTableAddressInternal(void)
{
    SaveLastError save_le;
    return get_or_alloc_guest_slot(&g_guest_classes_enum_table_slot, 64u, false);
}

static WINAPI HKEY *tt_RegKrnGetHKEY_ClassesRootAddress(void)
{
    SaveLastError save_le;
    return (HKEY *)get_or_alloc_guest_slot((void **)&g_guest_hkcr_slot, sizeof(HKEY), true);
}

static WINAPI DWORD tt_RegKrnGetTermsrvRegistryExtensionFlags(void)
{
    SaveLastError save_le;
    return g_reg_ext_flags.load(std::memory_order_acquire);
}

static WINAPI void tt_RegKrnResetAppKeyLoaded(void)
{
    SaveLastError save_le;
    g_app_key_loaded.store(0u, std::memory_order_release);
}

static WINAPI void tt_RegKrnSetDllHasThreadStateGlobal(DWORD val)
{
    SaveLastError save_le;
    g_dll_has_thread_state.store(val ? 1u : 0u, std::memory_order_release);
}

static WINAPI void tt_RegKrnSetTermsrvRegistryExtensionFlags(DWORD flags)
{
    SaveLastError save_le;
    g_reg_ext_flags.store(flags, std::memory_order_release);
}

/* ============================================================================
 * 4. Base* / AppCompat / File / Pipe / WER / CRT-3 (37 exports:
 *    13 shared with kernel32, 24 kernelbase-only)
 * ============================================================================ */

/* ---- 4A. AppCompat Cache & Data (9 exports) ---- */

static std::mutex g_ac_mu;
static std::atomic<bool> g_ac_inited{false};
static std::unordered_map<std::u16string, ULONG> g_ac_cache;
static std::deque<std::u16string> g_ac_order;
static std::unordered_set<void *> g_ac_data_allocs;

static WINAPI BOOL tt_BaseInitAppcompatCacheSupport(void)
{
    g_ac_inited.store(true, std::memory_order_release);
    return TRUE;
}

static WINAPI BOOL tt_BaseCleanupAppcompatCacheSupport(void *param)
{
    (void)param;
    {
        std::lock_guard<std::mutex> lk(g_ac_mu);
        g_ac_cache.clear();
        g_ac_order.clear();
    }
    g_ac_inited.store(false, std::memory_order_release);
    return TRUE;
}

static WINAPI BOOL tt_BaseIsAppcompatInfrastructureDisabled(void)
{
    return FALSE;
}

static BOOL check_appcompat_cache_impl(LPCWSTR app_name, HANDLE file_handle,
                                       LPCWSTR env, ULONG *pdw_reason)
{
    (void)file_handle;
    (void)env;
    if (pdw_reason && !probe_write(pdw_reason, sizeof(*pdw_reason))) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    std::u16string name;
    if (app_name) {
        if (!probe_copy_wstr(app_name, name, 32768)) {
            tt_set_last_error(ERR_NOACCESS_);
            return FALSE;
        }
    }
    if (name.empty()) {
        if (pdw_reason) *pdw_reason = 0u;
        return FALSE;
    }
    std::u16string key = to_upper_u16(name);
    std::lock_guard<std::mutex> lk(g_ac_mu);
    auto it = g_ac_cache.find(key);
    if (it != g_ac_cache.end()) {
        if (pdw_reason) *pdw_reason = it->second;
        return TRUE;
    }
    if (pdw_reason) *pdw_reason = 0u;
    return FALSE;
}

static WINAPI BOOL tt_BaseCheckAppcompatCache(LPCWSTR app_name, HANDLE file_handle,
                                              LPCWSTR env, ULONG *pdw_reason)
{
    return check_appcompat_cache_impl(app_name, file_handle, env, pdw_reason);
}

static WINAPI BOOL tt_BaseCheckAppcompatCacheEx(LPCWSTR app_name, HANDLE file_handle,
                                                LPCWSTR env, USHORT exe_type,
                                                ULONG *pdw_reason, ULONG flags)
{
    (void)exe_type;
    (void)flags;
    return check_appcompat_cache_impl(app_name, file_handle, env, pdw_reason);
}

static WINAPI BOOL tt_BaseUpdateAppcompatCache(LPCWSTR app_name, HANDLE file_handle,
                                               BOOL remove_from_cache)
{
    (void)file_handle;
    if (!app_name) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    std::u16string name;
    if (!probe_copy_wstr(app_name, name, 32768)) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    if (name.empty()) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    std::u16string key = to_upper_u16(name);
    std::lock_guard<std::mutex> lk(g_ac_mu);
    if (remove_from_cache) {
        g_ac_cache.erase(key);
        g_ac_order.erase(std::remove(g_ac_order.begin(), g_ac_order.end(), key), g_ac_order.end());
        return TRUE;
    }
    if (!g_ac_cache.count(key)) {
        while (g_ac_cache.size() >= MAX_APPCOMPAT_CACHE_ && !g_ac_order.empty()) {
            std::u16string oldest = std::move(g_ac_order.front());
            g_ac_order.pop_front();
            g_ac_cache.erase(oldest);
        }
        g_ac_order.push_back(key);
    }
    g_ac_cache[key] = 1u;
    return TRUE;
}

static WINAPI BOOL tt_BaseDumpAppcompatCache(void)
{
    return TRUE;
}

static WINAPI NTSTATUS tt_BaseReadAppCompatDataForProcess(HANDLE proc_handle,
                                                          void **pp_data, DWORD *p_size)
{
    SaveLastError save_le;
    if (proc_handle != (HANDLE)(LONG_PTR)-1) {
        if (!proc_handle || proc_handle == INVALID_HANDLE_VALUE || is_pseudo_handle(proc_handle))
            return ST_INVALID_HANDLE_;
        tt::Ref o = tt::handle(proc_handle, TT_OBJ_PROCESS);
        if (!o) return ST_INVALID_HANDLE_;
    }
    if (!pp_data) return ST_INVALID_PARAMETER_;
    NTSTATUS st = ST_SUCCESS_;
    if (!tt_probe_write_range(pp_data, sizeof(*pp_data), &st)) return st;
    if (p_size && !tt_probe_write_range(p_size, sizeof(*p_size), &st)) return st;

    *pp_data = nullptr;
    if (p_size) *p_size = 0u;
    return ST_SUCCESS_;
}

static WINAPI void tt_BaseFreeAppCompatDataForProcess(void *p_data)
{
    SaveLastError save_le;
    if (!p_data) return;
    bool owned = false;
    {
        std::lock_guard<std::mutex> lk(g_ac_mu);
        owned = (g_ac_data_allocs.erase(p_data) != 0u);
    }
    if (owned) tt_heap_free(p_data);
}

/* ---- 4B. Resource ID Mapping & Search Path Caches (8 exports) ---- */

static std::mutex g_res_path_mu;
static std::unordered_set<void *> g_res_id_allocs;
static std::unordered_set<void *> g_path_allocs;
static std::atomic<uint64_t> g_dll_path_cache_gen{1u};
static std::atomic<uint64_t> g_proc_path_cache_gen{1u};

static WINAPI ULONG_PTR tt_BaseDllMapResourceIdW(LPCWSTR lp_id)
{
    if ((uintptr_t)lp_id < 0x10000u) return (ULONG_PTR)lp_id;
    std::u16string s;
    if (!probe_copy_wstr(lp_id, s, 4096)) {
        tt_set_last_error(ERR_NOACCESS_);
        return (ULONG_PTR)-1;
    }
    if (s.size() >= 2u && s[0] == u'#') {
        uint64_t val = 0u;
        bool ok = true;
        for (size_t i = 1u; i < s.size(); i++) {
            if (s[i] < u'0' || s[i] > u'9') { ok = false; break; }
            val = val * 10u + (uint64_t)(s[i] - u'0');
            if (val > 0xFFFFu) { ok = false; break; }
        }
        if (ok) return (ULONG_PTR)val;
    }

    std::u16string up = to_upper_u16(s);
    size_t bytes = (up.size() + 1u) * sizeof(WCHAR);
    {
        std::lock_guard<std::mutex> lk(g_res_path_mu);
        if (g_res_id_allocs.size() >= MAX_TRACKED_ALLOCS_) {
            tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
            return (ULONG_PTR)-1;
        }
    }
    WCHAR *buf = (WCHAR *)tt_heap_alloc(bytes, false);
    if (!buf) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
        return (ULONG_PTR)-1;
    }
    if (!up.empty()) memcpy(buf, up.data(), up.size() * sizeof(WCHAR));
    buf[up.size()] = 0;
    {
        std::lock_guard<std::mutex> lk(g_res_path_mu);
        if (g_res_id_allocs.size() >= MAX_TRACKED_ALLOCS_) {
            tt_heap_free(buf);
            tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
            return (ULONG_PTR)-1;
        }
        g_res_id_allocs.insert(buf);
    }
    return (ULONG_PTR)buf;
}

static WINAPI void tt_BaseDllFreeResourceId(ULONG_PTR id)
{
    SaveLastError save_le;
    if (id < 0x10000u || id == (ULONG_PTR)-1) return;
    void *p = (void *)id;
    bool owned = false;
    {
        std::lock_guard<std::mutex> lk(g_res_path_mu);
        owned = (g_res_id_allocs.erase(p) != 0u);
    }
    if (owned) tt_heap_free(p);
}

static WCHAR *alloc_tracked_guest_wstr(const std::u16string &s)
{
    {
        std::lock_guard<std::mutex> lk(g_res_path_mu);
        if (g_path_allocs.size() >= MAX_TRACKED_ALLOCS_) {
            tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
            return nullptr;
        }
    }
    WCHAR *buf = (WCHAR *)tt_heap_alloc((s.size() + 1u) * sizeof(WCHAR), false);
    if (!buf) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
        return nullptr;
    }
    if (!s.empty()) memcpy(buf, s.data(), s.size() * sizeof(WCHAR));
    buf[s.size()] = 0;
    {
        std::lock_guard<std::mutex> lk(g_res_path_mu);
        if (g_path_allocs.size() >= MAX_TRACKED_ALLOCS_) {
            tt_heap_free(buf);
            tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
            return nullptr;
        }
        g_path_allocs.insert(buf);
    }
    return buf;
}

static void free_tracked_guest_wstr(WCHAR *p)
{
    if (!p) return;
    bool owned = false;
    {
        std::lock_guard<std::mutex> lk(g_res_path_mu);
        owned = (g_path_allocs.erase(p) != 0u);
    }
    if (owned) tt_heap_free(p);
}

static std::u16string query_current_exe_dir()
{
    static void *s_gmfn = nullptr;
    auto fn = cached_fn<DWORD (WINAPI *)(HMODULE, LPWSTR, DWORD)>(
        &s_gmfn, "kernel32", "GetModuleFileNameW");
    if (!fn) return u"C:\\Windows\\System32";
    constexpr DWORD cap = 1024u;
    WCHAR *scratch = (WCHAR *)tt_heap_alloc(cap * sizeof(WCHAR), true);
    if (!scratch) return u"C:\\Windows\\System32";
    DWORD n = 0u;
    {
        SaveLastError save_le;
        n = fn(nullptr, scratch, cap);
    }
    std::u16string full;
    if (n > 0u && n < cap) {
        full.assign((const char16_t *)scratch, n);
    }
    tt_heap_free(scratch);
    if (full.empty()) return u"C:\\Windows\\System32";
    size_t slash = full.find_last_of(u"\\/");
    return slash != std::u16string::npos ? full.substr(0u, slash) : full;
}

static WINAPI WCHAR *tt_BaseGetProcessDllPath(LPCWSTR lp_path, const void *reserved)
{
    (void)reserved;
    std::u16string extra;
    if (lp_path) {
        if (!probe_copy_wstr(lp_path, extra, 4096)) {
            tt_set_last_error(ERR_NOACCESS_);
            return nullptr;
        }
    }
    std::u16string dir = query_current_exe_dir();
    std::u16string res = dir;
    if (!extra.empty()) {
        res.push_back(u';');
        res += extra;
    }
    res += u";C:\\Windows\\System32;C:\\Windows;.";
    return alloc_tracked_guest_wstr(res);
}

static WINAPI void tt_BaseReleaseProcessDllPath(WCHAR *p_path)
{
    SaveLastError save_le;
    free_tracked_guest_wstr(p_path);
}

static WINAPI WCHAR *tt_BaseGetProcessExePath(LPCWSTR lp_name)
{
    if (lp_name) {
        std::u16string tmp;
        if (!probe_copy_wstr(lp_name, tmp, 4096)) {
            tt_set_last_error(ERR_NOACCESS_);
            return nullptr;
        }
    }
    std::u16string dir = query_current_exe_dir();
    return alloc_tracked_guest_wstr(dir);
}

static WINAPI void tt_BaseReleaseProcessExePath(WCHAR *p_path)
{
    SaveLastError save_le;
    free_tracked_guest_wstr(p_path);
}

static WINAPI void tt_BaseInvalidateDllSearchPathCache(void)
{
    SaveLastError save_le;
    g_dll_path_cache_gen.fetch_add(1u, std::memory_order_acq_rel);
}

static WINAPI void tt_BaseInvalidateProcessSearchPathCache(void)
{
    SaveLastError save_le;
    g_proc_path_cache_gen.fetch_add(1u, std::memory_order_acq_rel);
}

/* ---- 4C. Object Attributes & Private Namespace (3 exports) ---- */

static WINAPI NTSTATUS tt_BaseFormatObjectAttributes(tt_oa_raw *oa,
                                                     const SECURITY_ATTRIBUTES_KB5 *sa,
                                                     UNICODE_STRING *object_name,
                                                     tt_oa_raw **returned_oa)
{
    SaveLastError save_le;
    if (!returned_oa) return ST_INVALID_PARAMETER_;
    NTSTATUS st = ST_SUCCESS_;
    if (!tt_probe_write_range(returned_oa, sizeof(*returned_oa), &st)) return st;
    *returned_oa = nullptr;

    if (!sa && !object_name) return ST_SUCCESS_;
    if (!oa) return ST_INVALID_PARAMETER_;
    if (!tt_probe_write_range(oa, sizeof(*oa), &st)) return st;

    SECURITY_ATTRIBUTES_KB5 sa_copy{};
    if (sa) {
        if (!tt_probe_read_range(sa, sizeof(sa_copy), &st)) return st;
        memcpy(&sa_copy, sa, sizeof(sa_copy));
    }
    if (object_name && !tt_probe_read_range(object_name, sizeof(*object_name), &st)) return st;

    oa->Length = sizeof(tt_oa_raw);
    oa->RootDirectory = nullptr;
    oa->ObjectName = object_name;
    oa->Attributes = (sa && sa_copy.bInheritHandle) ? 0x00000002u /* OBJ_INHERIT */ : 0u;
    oa->SecurityDescriptor = sa ? sa_copy.lpSecurityDescriptor : nullptr;
    oa->SecurityQualityOfService = nullptr;
    *returned_oa = oa;
    return ST_SUCCESS_;
}

static WINAPI void tt_BasepAdjustObjectAttributesForPrivateNamespace(tt_oa_raw *oa)
{
    SaveLastError save_le;
    if (!oa) return;
    if (!probe_write(oa, sizeof(*oa))) return;
    if (oa->Length == sizeof(tt_oa_raw) && oa->RootDirectory) {
        /* Private namespace objects carry caller-provided attributes without OBJ_PERMANENT */
        oa->Attributes &= ~0x00000010u; /* clear OBJ_PERMANENT */
    }
}

static WINAPI void *tt_GetAdjustObjectAttributesForPrivateNamespaceRoutine(void)
{
    SaveLastError save_le;
    static void *s_guest_thunk = nullptr;
    void *fn = __atomic_load_n(&s_guest_thunk, __ATOMIC_ACQUIRE);
    if (fn) return fn;

    static void *s_gmha = nullptr;
    static void *s_lla = nullptr;
    auto pGMH = cached_fn<HMODULE (WINAPI *)(LPCSTR)>(&s_gmha, "kernel32", "GetModuleHandleA");
    auto pLL  = cached_fn<HMODULE (WINAPI *)(LPCSTR)>(&s_lla, "kernel32", "LoadLibraryA");
    HMODULE kb = pGMH ? pGMH("kernelbase.dll") : nullptr;
    if (!kb && pLL) kb = pLL("kernelbase.dll");
    if (!kb) return nullptr;

    fn = (void *)tt_GetProcAddress(kb, "BasepAdjustObjectAttributesForPrivateNamespace");
    if (fn) __atomic_store_n(&s_guest_thunk, fn, __ATOMIC_RELEASE);
    return fn;
}

/* ---- 4D. File & Mount Manager APIs (8 exports) ---- */

static WINAPI void tt_BaseMarkFileForDelete(HANDLE file_handle, ULONG file_attributes)
{
    SaveLastError save_le;
    if (!file_handle || file_handle == INVALID_HANDLE_VALUE || is_pseudo_handle(file_handle))
        return;
    struct {
        ULONG_PTR Status;
        ULONG_PTR Information;
    } iosb{};
    if (file_attributes & 0x1u /* FILE_ATTRIBUTE_READONLY */) {
        struct {
            int64_t CreationTime;
            int64_t LastAccessTime;
            int64_t LastWriteTime;
            int64_t ChangeTime;
            DWORD   FileAttributes;
            DWORD   Pad;
        } bi{};
        DWORD cleared = file_attributes & ~0x1u;
        bi.FileAttributes = cleared ? cleared : 0x80u /* FILE_ATTRIBUTE_NORMAL */;
        (void)tt_nt_set_info_file_internal(file_handle, &iosb, &bi, sizeof(bi),
                                           4 /* FileBasicInformation */);
    }
    BYTE delete_flag = 1u;
    (void)tt_nt_set_info_file_internal(file_handle, &iosb, &delete_flag, sizeof(delete_flag),
                                       13 /* FileDispositionInformation */);
}

static WINAPI DWORD tt_BasepCopyFileCallback(LONGLONG total_file_size,
                                             LONGLONG total_bytes_transferred,
                                             LONGLONG stream_size,
                                             LONGLONG stream_bytes_transferred,
                                             DWORD stream_number,
                                             DWORD callback_reason,
                                             HANDLE src_file,
                                             HANDLE dst_file,
                                             void *data)
{
    SaveLastError save_le;
    (void)total_file_size;
    (void)total_bytes_transferred;
    (void)stream_size;
    (void)stream_bytes_transferred;
    (void)stream_number;
    (void)callback_reason;
    (void)src_file;
    (void)dst_file;
    (void)data;
    return 0u; /* PROGRESS_CONTINUE */
}

static WINAPI BOOL tt_BasepCopyFileExW(LPCWSTR existing_name, LPCWSTR new_name,
                                       void *progress_routine, void *data, BOOL *pb_cancel,
                                       DWORD copy_flags, DWORD basep_flags,
                                       HANDLE *lp_existing_handle, HANDLE *lp_new_handle)
{
    (void)basep_flags;
    if (!existing_name || !new_name) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    size_t len = 0u;
    if (!tt_safe_cwcsnlen(existing_name, 32768u, &len) ||
        !tt_safe_cwcsnlen(new_name, 32768u, &len)) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    if (pb_cancel && !probe_read(pb_cancel, sizeof(*pb_cancel))) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    if (lp_existing_handle && !probe_write(lp_existing_handle, sizeof(*lp_existing_handle))) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    if (lp_new_handle && !probe_write(lp_new_handle, sizeof(*lp_new_handle))) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    if (lp_existing_handle) *lp_existing_handle = INVALID_HANDLE_VALUE;
    if (lp_new_handle) *lp_new_handle = INVALID_HANDLE_VALUE;

    static void *s_cf = nullptr;
    auto fn = cached_fn<BOOL (WINAPI *)(LPCWSTR, LPCWSTR, void *, void *, BOOL *, DWORD)>(
        &s_cf, "kernel32", "CopyFileExW");
    if (!fn) {
        tt_set_last_error(ERR_NOT_SUPPORTED_);
        return FALSE;
    }
    return fn(existing_name, new_name, progress_routine, data, pb_cancel, copy_flags);
}

static WINAPI NTSTATUS tt_BasepNotifyTrackingService(HANDLE *existing_handle,
                                                     const tt_oa_raw *oa,
                                                     HANDLE new_handle,
                                                     const UNICODE_STRING *new_path)
{
    SaveLastError save_le;
    (void)new_handle;
    NTSTATUS st = ST_SUCCESS_;
    if (existing_handle && !tt_probe_write_range(existing_handle, sizeof(*existing_handle), &st))
        return st;
    if (oa) {
        tt_oa parsed{};
        if (!tt_probe_oa(oa, parsed, &st)) return st;
    }
    if (new_path) {
        std::u16string tmp;
        if (!probe_unicode_str(new_path, tmp, &st)) return st;
    }
    /* Standalone workstation: Distributed Link Tracking service not required */
    return ST_SUCCESS_;
}

static WINAPI BOOL tt_PrivCopyFileExW(LPCWSTR existing_name, LPCWSTR new_name,
                                      void *progress_routine, void *data, BOOL *pb_cancel,
                                      DWORD copy_flags)
{
    if (!existing_name || !new_name) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    size_t len = 0u;
    if (!tt_safe_cwcsnlen(existing_name, 32768u, &len) ||
        !tt_safe_cwcsnlen(new_name, 32768u, &len)) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    if (pb_cancel && !probe_read(pb_cancel, sizeof(*pb_cancel))) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    static void *s_cf = nullptr;
    auto fn = cached_fn<BOOL (WINAPI *)(LPCWSTR, LPCWSTR, void *, void *, BOOL *, DWORD)>(
        &s_cf, "kernel32", "CopyFileExW");
    if (!fn) {
        tt_set_last_error(ERR_NOT_SUPPORTED_);
        return FALSE;
    }
    return fn(existing_name, new_name, progress_routine, data, pb_cancel, copy_flags);
}

static bool validate_ktm_tx_kb5(HANDLE h)
{
    if (!h || h == INVALID_HANDLE_VALUE) {
        tt_set_last_error(ERR_INVALID_TRANSACTION_);
        return false;
    }
    int st = tt_ktm_tx_state(h);
    if (st == 0) return true;
    if (st == 1 || st == 2) {
        tt_set_last_error(ERR_TRANSACTION_NOT_ACTIVE_);
        return false;
    }
    tt_set_last_error(ERR_INVALID_TRANSACTION_);
    return false;
}

static WINAPI BOOL tt_MoveFileWithProgressTransactedW(LPCWSTR existing_name, LPCWSTR new_name,
                                                      void *progress_routine, void *data,
                                                      DWORD flags, HANDLE tx)
{
    if (!validate_ktm_tx_kb5(tx)) return FALSE;
    if (!existing_name) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    size_t len = 0u;
    if (!tt_safe_cwcsnlen(existing_name, 32768u, &len)) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    if (new_name && !tt_safe_cwcsnlen(new_name, 32768u, &len)) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    static void *s_mfp = nullptr;
    auto fn = cached_fn<BOOL (WINAPI *)(LPCWSTR, LPCWSTR, void *, void *, DWORD)>(
        &s_mfp, "kernel32", "MoveFileWithProgressW");
    if (!fn) {
        tt_set_last_error(ERR_NOT_SUPPORTED_);
        return FALSE;
    }
    return fn(existing_name, new_name, progress_routine, data, flags);
}

static WINAPI BOOL tt_ReplaceFileExInternal(LPCWSTR replaced, LPCWSTR replacement,
                                            LPCWSTR backup, DWORD flags,
                                            void *exclude, void *reserved)
{
    if (!replaced || !replacement) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    size_t len = 0u;
    if (!tt_safe_cwcsnlen(replaced, 32768u, &len) ||
        !tt_safe_cwcsnlen(replacement, 32768u, &len)) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    if (backup && !tt_safe_cwcsnlen(backup, 32768u, &len)) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    static void *s_rf = nullptr;
    auto fn = cached_fn<BOOL (WINAPI *)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, void *, void *)>(
        &s_rf, "kernel32", "ReplaceFileW");
    if (!fn) {
        tt_set_last_error(ERR_NOT_SUPPORTED_);
        return FALSE;
    }
    return fn(replaced, replacement, backup, flags, exclude, reserved);
}

static WINAPI BOOL tt_NotifyMountMgr(LPCWSTR file_name, LPCWSTR volume_name, BOOL is_volume_name)
{
    (void)is_volume_name;
    if (!file_name && !volume_name) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    size_t len = 0u;
    if (file_name && !tt_safe_cwcsnlen(file_name, 32768u, &len)) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    if (volume_name && !tt_safe_cwcsnlen(volume_name, 32768u, &len)) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    return TRUE;
}

/* ---- 4E. Named Pipe, Atom, WER, CRT-3 (9 exports) ---- */

static WINAPI BOOL tt_GetNamedPipeAttribute(HANDLE pipe, DWORD attr_type, LPSTR attr_name,
                                            void *attr_val, SIZE_T *attr_val_len)
{
    if (!pipe || pipe == INVALID_HANDLE_VALUE || is_pseudo_handle(pipe)) {
        tt_set_last_error(ERR_INVALID_HANDLE_);
        return FALSE;
    }
    tt::Ref f = tt::handle(pipe, 0);
    if (!f || f->type != TT_OBJ_FILE || !f->u.file.pipe) {
        tt_set_last_error(ERR_INVALID_HANDLE_);
        return FALSE;
    }
    if (attr_type > 2u /* PipeHandleAttribute */ || !attr_name || !attr_val_len) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    std::string name;
    if (!probe_copy_astr(attr_name, name, 1024)) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    if (name.empty()) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (!probe_write(attr_val_len, sizeof(*attr_val_len))) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    SIZE_T cap = *attr_val_len;
    if (cap > 0u) {
        if (!attr_val) {
            tt_set_last_error(ERR_INVALID_PARAMETER_);
            return FALSE;
        }
        if (!probe_write(attr_val, (size_t)cap)) {
            tt_set_last_error(ERR_NOACCESS_);
            return FALSE;
        }
    }

    std::vector<uint8_t> val;
    if (!tt_pipe_get_attr(f.get(), attr_type, name, val)) {
        tt_set_last_error(ERR_NOT_FOUND_);
        return FALSE;
    }
    if (cap < val.size() || (val.size() > 0u && !attr_val)) {
        *attr_val_len = (SIZE_T)val.size();
        tt_set_last_error(ERR_INSUFFICIENT_BUFFER_);
        return FALSE;
    }
    if (!val.empty()) memcpy(attr_val, val.data(), val.size());
    *attr_val_len = (SIZE_T)val.size();
    return TRUE;
}

static WINAPI BOOL tt_NamedPipeEventSelect(HANDLE pipe, DWORD event_mask, HANDLE event_handle)
{
    if (!pipe || pipe == INVALID_HANDLE_VALUE || is_pseudo_handle(pipe)) {
        tt_set_last_error(ERR_INVALID_HANDLE_);
        return FALSE;
    }
    tt::Ref f = tt::handle(pipe, 0);
    if (!f || f->type != TT_OBJ_FILE || !f->u.file.pipe) {
        tt_set_last_error(ERR_INVALID_HANDLE_);
        return FALSE;
    }
    if (event_handle) {
        if (event_handle == INVALID_HANDLE_VALUE || is_pseudo_handle(event_handle)) {
            tt_set_last_error(ERR_INVALID_HANDLE_);
            return FALSE;
        }
        tt::Ref ev = tt::handle(event_handle, TT_OBJ_EVENT);
        if (!ev) {
            tt_set_last_error(ERR_INVALID_HANDLE_);
            return FALSE;
        }
    }

    if (event_mask == 0u && !event_handle) {
        (void)tt_pipe_set_attr(f.get(), PIPE_ATTR_INTERNAL_EV_, "__np_ev_mask", nullptr, 0u);
        return TRUE;
    }
    uint8_t raw[sizeof(DWORD)];
    memcpy(raw, &event_mask, sizeof(DWORD));
    if (!tt_pipe_set_attr(f.get(), PIPE_ATTR_INTERNAL_EV_, "__np_ev_mask", raw, sizeof(raw))) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_NamedPipeEventEnum(HANDLE pipe, DWORD *p_event_mask, HANDLE event_handle)
{
    if (!pipe || pipe == INVALID_HANDLE_VALUE || is_pseudo_handle(pipe)) {
        tt_set_last_error(ERR_INVALID_HANDLE_);
        return FALSE;
    }
    tt::Ref f = tt::handle(pipe, 0);
    if (!f || f->type != TT_OBJ_FILE || !f->u.file.pipe) {
        tt_set_last_error(ERR_INVALID_HANDLE_);
        return FALSE;
    }
    if (!p_event_mask) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (!probe_write(p_event_mask, sizeof(*p_event_mask))) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    if (event_handle) {
        if (event_handle == INVALID_HANDLE_VALUE || is_pseudo_handle(event_handle)) {
            tt_set_last_error(ERR_INVALID_HANDLE_);
            return FALSE;
        }
        tt::Ref ev = tt::handle(event_handle, TT_OBJ_EVENT);
        if (!ev) {
            tt_set_last_error(ERR_INVALID_HANDLE_);
            return FALSE;
        }
    }

    DWORD mask = 0u;
    std::vector<uint8_t> raw;
    if (tt_pipe_get_attr(f.get(), PIPE_ATTR_INTERNAL_EV_, "__np_ev_mask", raw) &&
        raw.size() == sizeof(DWORD)) {
        memcpy(&mask, raw.data(), sizeof(DWORD));
    }
    *p_event_mask = mask;
    return TRUE;
}

static WINAPI BOOL tt_GetSerializedAtomBytes(WORD atom, void *buffer, DWORD *p_size)
{
    if (!p_size) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (!probe_write(p_size, sizeof(*p_size))) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    DWORD cap = *p_size;
    if (cap > 0u) {
        if (!buffer) {
            tt_set_last_error(ERR_INVALID_PARAMETER_);
            return FALSE;
        }
        if (!probe_write(buffer, cap)) {
            tt_set_last_error(ERR_NOACCESS_);
            return FALSE;
        }
    }
    if (!atom) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }

    static void *s_gan = nullptr;
    static void *s_ggan = nullptr;
    auto pGAN  = cached_fn<UINT (WINAPI *)(WORD, LPWSTR, int)>(&s_gan, "kernel32", "GetAtomNameW");
    auto pGGAN = cached_fn<UINT (WINAPI *)(WORD, LPWSTR, int)>(&s_ggan, "kernel32", "GlobalGetAtomNameW");

    constexpr int scratch_cch = 260;
    WCHAR *scratch = (WCHAR *)tt_heap_alloc((size_t)scratch_cch * sizeof(WCHAR), true);
    if (!scratch) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
        return FALSE;
    }
    UINT len = 0u;
    {
        SaveLastError save_le;
        if (pGAN) len = pGAN(atom, scratch, scratch_cch);
        if (!len && pGGAN) len = pGGAN(atom, scratch, scratch_cch);
    }
    if (!len || len >= (UINT)scratch_cch) {
        tt_heap_free(scratch);
        tt_set_last_error(ERR_FILE_NOT_FOUND_);
        return FALSE;
    }
    DWORD need = (DWORD)((len + 1u) * sizeof(WCHAR));
    if (cap < need || !buffer) {
        *p_size = need;
        tt_heap_free(scratch);
        tt_set_last_error(ERR_INSUFFICIENT_BUFFER_);
        return FALSE;
    }
    memcpy(buffer, scratch, need);
    *p_size = need;
    tt_heap_free(scratch);
    return TRUE;
}

static WINAPI HRESULT tt_WerpNotifyLoadStringResource(HMODULE h_module, LPCWSTR lp_string,
                                                      HANDLE h_wait, DWORD dw_flags)
{
    SaveLastError save_le;
    (void)h_module;
    (void)h_wait;
    (void)dw_flags;
    size_t len = 0u;
    if (lp_string && !tt_safe_cwcsnlen(lp_string, 32768u, &len))
        return hr_from_win32(ERR_NOACCESS_);
    return S_OK;
}

static WINAPI HRESULT tt_WerpNotifyUseStringResource(LPCWSTR lp_string)
{
    SaveLastError save_le;
    size_t len = 0u;
    if (lp_string && !tt_safe_cwcsnlen(lp_string, 32768u, &len))
        return hr_from_win32(ERR_NOACCESS_);
    return S_OK;
}

typedef void (CDECL *kb5_onexit_fn)(void);

static CDECL kb5_onexit_fn tt___dllonexit3(kb5_onexit_fn fn, kb5_onexit_fn **begin,
                                           kb5_onexit_fn **end)
{
    SaveLastError save_le;
    if (!fn || !begin || !end) return nullptr;
    if (!probe_write(begin, sizeof(*begin)) || !probe_write(end, sizeof(*end))) return nullptr;
    kb5_onexit_fn *b = *begin;
    kb5_onexit_fn *e = *end;
    if ((b == nullptr) != (e == nullptr)) return nullptr;
    if (b && (e < b || (((uintptr_t)e - (uintptr_t)b) % sizeof(*b)) != 0u)) return nullptr;
    size_t n = b ? (size_t)(e - b) : 0u;
    if (n >= MAX_DLLONEXIT_SLOTS_) return nullptr;
    kb5_onexit_fn *t = (kb5_onexit_fn *)tt_heap_realloc(b, (n + 1u) * sizeof(*t), false);
    if (!t) return nullptr;
    t[n] = fn;
    *begin = t;
    *end = t + n + 1u;
    return fn;
}

static CDECL WCHAR *tt_hgets(WCHAR *buf, int max_count, HANDLE h_file)
{
    SaveLastError save_le;
    if (!buf || max_count <= 0) return nullptr;
    if ((size_t)max_count > (SIZE_MAX / sizeof(WCHAR))) return nullptr;
    if (!probe_write(buf, (size_t)max_count * sizeof(WCHAR))) return nullptr;
    if (!h_file || h_file == INVALID_HANDLE_VALUE || is_pseudo_handle(h_file)) return nullptr;
    if (max_count == 1) {
        buf[0] = 0;
        return buf;
    }

    static void *s_rf = nullptr;
    auto pRF = cached_fn<BOOL (WINAPI *)(HANDLE, void *, DWORD, DWORD *, void *)>(
        &s_rf, "kernel32", "ReadFile");
    if (!pRF) return nullptr;

    struct HgetsScratch {
        unsigned char ch;
        DWORD got;
    };
    auto *sc = (HgetsScratch *)tt_heap_alloc(sizeof(HgetsScratch), true);
    if (!sc) return nullptr;

    auto read_byte = [&](unsigned char &out_b) -> bool {
        sc->got = 0u;
        if (!pRF(h_file, &sc->ch, 1u, &sc->got, nullptr) || sc->got == 0u) return false;
        out_b = sc->ch;
        return true;
    };

    int pos = 0;
    while (pos < max_count - 1) {
        unsigned char b0 = 0u;
        if (!read_byte(b0)) break;
        if (b0 == '\r') continue;
        if (b0 < 0x80u) {
            buf[pos++] = (WCHAR)b0;
            if (b0 == '\n') break;
            continue;
        }
        uint32_t cp = 0xFFFDu;
        if (b0 >= 0xC2u && b0 <= 0xDFu) {
            unsigned char b1 = 0u;
            if (read_byte(b1) && (b1 & 0xC0u) == 0x80u)
                cp = ((uint32_t)(b0 & 0x1Fu) << 6) | (uint32_t)(b1 & 0x3Fu);
        } else if (b0 >= 0xE0u && b0 <= 0xEFu) {
            unsigned char b1 = 0u, b2 = 0u;
            if (read_byte(b1) && (b1 & 0xC0u) == 0x80u &&
                read_byte(b2) && (b2 & 0xC0u) == 0x80u) {
                uint32_t v = ((uint32_t)(b0 & 0x0Fu) << 12) | ((uint32_t)(b1 & 0x3Fu) << 6) | (uint32_t)(b2 & 0x3Fu);
                if (v >= 0x800u && !(v >= 0xD800u && v <= 0xDFFFu)) cp = v;
            }
        } else if (b0 >= 0xF0u && b0 <= 0xF4u) {
            unsigned char b1 = 0u, b2 = 0u, b3 = 0u;
            if (read_byte(b1) && (b1 & 0xC0u) == 0x80u &&
                read_byte(b2) && (b2 & 0xC0u) == 0x80u &&
                read_byte(b3) && (b3 & 0xC0u) == 0x80u) {
                uint32_t v = ((uint32_t)(b0 & 0x07u) << 18) | ((uint32_t)(b1 & 0x3Fu) << 12) |
                             ((uint32_t)(b2 & 0x3Fu) << 6) | (uint32_t)(b3 & 0x3Fu);
                if (v >= 0x10000u && v <= 0x10FFFFu) cp = v;
            }
        }
        if (cp <= 0xFFFFu) {
            buf[pos++] = (WCHAR)cp;
        } else if (pos + 2 <= max_count - 1) {
            cp -= 0x10000u;
            buf[pos++] = (WCHAR)(0xD800u | (cp >> 10));
            buf[pos++] = (WCHAR)(0xDC00u | (cp & 0x3FFu));
        } else {
            buf[pos++] = (WCHAR)0xFFFDu;
        }
    }
    tt_heap_free(sc);
    if (pos == 0) return nullptr;
    buf[pos] = 0;
    return buf;
}

static CDECL int tt_hwprintf(HANDLE h_file, const WCHAR *fmt, ...)
{
    SaveLastError save_le;
    if (!fmt || !h_file || h_file == INVALID_HANDLE_VALUE || is_pseudo_handle(h_file)) return -1;
    size_t flen = 0u;
    if (!tt_safe_cwcsnlen(fmt, 32768u, &flen)) return -1;

    static void *s_vsnw = nullptr;
    auto pVsnw = cached_fn<int (CDECL *)(WCHAR *, size_t, const WCHAR *, void *)>(
        &s_vsnw, "msvcrt", "_vsnwprintf");
    if (!pVsnw) return -1;

    constexpr size_t cap = 4096u;
    WCHAR *wbuf = (WCHAR *)tt_heap_alloc(cap * sizeof(WCHAR), true);
    if (!wbuf) return -1;

    tt_va_list ap;
    tt_va_start(ap, fmt);
    int n = pVsnw(wbuf, cap - 1u, fmt, (void *)ap);
    tt_va_end(ap);
    wbuf[cap - 1u] = 0;
    if (n < 0) {
        size_t actual = 0u;
        while (actual < cap - 1u && wbuf[actual]) actual++;
        if (actual == 0u) {
            tt_heap_free(wbuf);
            return -1;
        }
        n = (int)actual;
    }

    /* Check if handle is a console or a regular file/pipe */
    static void *s_gcm = nullptr;
    static void *s_wcw = nullptr;
    static void *s_wf = nullptr;
    auto pGCM = cached_fn<BOOL (WINAPI *)(HANDLE, DWORD *)>(&s_gcm, "kernel32", "GetConsoleMode");
    auto pWCW = cached_fn<BOOL (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD *, void *)>(
        &s_wcw, "kernel32", "WriteConsoleW");
    auto pWF  = cached_fn<BOOL (WINAPI *)(HANDLE, const void *, DWORD, DWORD *, void *)>(
        &s_wf, "kernel32", "WriteFile");

    DWORD *scratch_dw = (DWORD *)tt_heap_alloc(sizeof(DWORD) * 2u, true);
    if (!scratch_dw) {
        tt_heap_free(wbuf);
        return -1;
    }

    int ret = -1;
    if (pGCM && pWCW && pGCM(h_file, &scratch_dw[0])) {
        if (pWCW(h_file, wbuf, (DWORD)n, &scratch_dw[1], nullptr)) ret = n;
    } else if (pWF) {
        std::u16string u16((const char16_t *)wbuf, (size_t)n);
        std::string utf8 = u16_to_utf8(u16);
        if (utf8.empty()) {
            /* Validate handle with 0-byte write */
            if (pWF(h_file, wbuf, 0u, &scratch_dw[1], nullptr)) ret = 0;
        } else {
            char *ubuf = (char *)tt_heap_alloc(utf8.size(), false);
            if (ubuf) {
                memcpy(ubuf, utf8.data(), utf8.size());
                if (pWF(h_file, ubuf, (DWORD)utf8.size(), &scratch_dw[1], nullptr)) ret = n;
                tt_heap_free(ubuf);
            }
        }
    }

    tt_heap_free(scratch_dw);
    tt_heap_free(wbuf);
    return ret;
}

TT_EXPORTS("kernelbase", kernelbase_internal_ext,
    /* 1. Documented & Ds NGC (4) */
    TT_X(DsBindWithSpnExW),
    TT_X(DsFreeNgcKey),
    TT_X(DsReadNgcKeyW),
    TT_X(DsWriteNgcKeyW),

    /* 2. Pcw* Perf Counter Windows (17) */
    TT_X(PcwAddQueryItem),
    TT_X(PcwClearCounterSetSecurity),
    TT_X(PcwCollectData),
    TT_X(PcwCompleteNotification),
    TT_X(PcwCreateNotifier),
    TT_X(PcwCreateQuery),
    TT_X(PcwDisconnectCounterSet),
    TT_X(PcwEnumerateInstances),
    TT_X(PcwIsNotifierAlive),
    TT_X(PcwQueryCounterSetSecurity),
    TT_X(PcwReadNotificationData),
    TT_X(PcwRegisterCounterSet),
    TT_X(PcwRemoveQueryItem),
    TT_X(PcwSendNotification),
    TT_X(PcwSendStatelessNotification),
    TT_X(PcwSetCounterSetSecurity),
    TT_X(PcwSetQueryItemUserData),

    /* 3. RegKrn* & Registry Internal (20) */
    TT_X(CLOSE_LOCAL_HANDLE_INTERNAL),
    TT_X(GetHivePath),
    TT_X(GetRegistryExtensionFlags),
    TT_X(MapPredefinedHandleInternal),
    TT_X(OpenRegKey),
    TT_X(PoolPerAppKeyStateInternal),
    TT_X(RegCreateKeyExInternalA),
    TT_X(RegCreateKeyExInternalW),
    TT_X(RegDeleteKeyExInternalA),
    TT_X(RegDeleteKeyExInternalW),
    TT_X(RegKrnGetAppKeyEventAddressInternal),
    TT_X(RegKrnGetAppKeyLoaded),
    TT_X(RegKrnGetClassesEnumTableAddressInternal),
    TT_X(RegKrnGetHKEY_ClassesRootAddress),
    TT_X(RegKrnGetTermsrvRegistryExtensionFlags),
    TT_X(RegKrnResetAppKeyLoaded),
    TT_X(RegKrnSetDllHasThreadStateGlobal),
    TT_X(RegKrnSetTermsrvRegistryExtensionFlags),
    TT_X(RegOpenKeyExInternalA),
    TT_X(RegOpenKeyExInternalW),

    /* 4. Base* / AppCompat / File / Pipe / WER / CRT-3 (37) */
    TT_X(BaseCheckAppcompatCache),
    TT_X(BaseCheckAppcompatCacheEx),
    TT_X(BaseCleanupAppcompatCacheSupport),
    TT_X(BaseDllFreeResourceId),
    TT_X(BaseDllMapResourceIdW),
    TT_X(BaseDumpAppcompatCache),
    TT_X(BaseFormatObjectAttributes),
    TT_X(BaseFreeAppCompatDataForProcess),
    TT_X(BaseGetProcessDllPath),
    TT_X(BaseGetProcessExePath),
    TT_X(BaseInitAppcompatCacheSupport),
    TT_X(BaseInvalidateDllSearchPathCache),
    TT_X(BaseInvalidateProcessSearchPathCache),
    TT_X(BaseIsAppcompatInfrastructureDisabled),
    TT_X(BaseMarkFileForDelete),
    TT_X(BaseReadAppCompatDataForProcess),
    TT_X(BaseReleaseProcessDllPath),
    TT_X(BaseReleaseProcessExePath),
    TT_X(BaseUpdateAppcompatCache),
    TT_X(BasepAdjustObjectAttributesForPrivateNamespace),
    TT_X(BasepCopyFileCallback),
    TT_X(BasepCopyFileExW),
    TT_X(BasepNotifyTrackingService),
    TT_X(GetAdjustObjectAttributesForPrivateNamespaceRoutine),
    TT_X(GetNamedPipeAttribute),
    TT_X(GetSerializedAtomBytes),
    TT_X(MoveFileWithProgressTransactedW),
    TT_X(NamedPipeEventEnum),
    TT_X(NamedPipeEventSelect),
    TT_X(NotifyMountMgr),
    TT_X(PrivCopyFileExW),
    TT_X(ReplaceFileExInternal),
    TT_X(WerpNotifyLoadStringResource),
    TT_X(WerpNotifyUseStringResource),
    TT_X(__dllonexit3),
    TT_X(hgets),
    TT_X(hwprintf))

} // namespace
