/*
 * shlwapi/kernelbase "user-specific" registry keys (SHReg*US*): one handle that stands for a path
 * below HKCU and below HKLM, reads preferring the user's value, writes to either or both, and the
 * smaller SHReg* helpers (paths, integers, CLSID keys, duplicated handles).
 */
#include "titania.h"
#include "nls.h"
#include "com.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/str_conv.h"
#include "util/reg_list.h"
#include "util/sized_read.h"
#include "util/guid.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include <climits>
#include <string>
#include <unordered_set>
#include <vector>
#include <wctype.h>

#define HKCU_ ((HANDLE)(ULONG_PTR)0x80000001)
#define HKLM_ ((HANDLE)(ULONG_PTR)0x80000002)
#define ERROR_KEY_HAS_CHILDREN_ 1020
#define ERROR_INVALID_FUNCTION_ 1
#define ERROR_NO_MORE_ITEMS_ 259
#define REG_SZ_ 1
#define REG_EXPAND_SZ_ 2
#define REG_BINARY_ 3
#define REG_DWORD_ 4

/* SHREGENUM_FLAGS, SHREGDEL_FLAGS and the SHREGSET_* write flags */
enum { ENUM_DEFAULT = 0, ENUM_HKCU = 1, ENUM_HKLM = 0x10, ENUM_BOTH = 0x11 };
enum { SET_HKCU = 1, SET_FORCE_HKCU = 2, SET_HKLM = 4, SET_FORCE_HKLM = 8 };

namespace {
#define REG(var, name, ...) typedef __VA_ARGS__; static void *var##_slot_; name##_t const var = (name##_t)tt_cached_builtin(&var##_slot_, "advapi32", #name)
typedef LONG (WINAPI *RegOpenKeyExW_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
typedef LONG (WINAPI *RegCreateKeyExW_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
typedef LONG (WINAPI *RegCloseKey_t)(HANDLE);
typedef LONG (WINAPI *RegQueryValueExW_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *RegSetValueExW_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *RegDeleteValueW_t)(HANDLE, const WCHAR *);
typedef LONG (WINAPI *RegDeleteKeyW_t)(HANDLE, const WCHAR *);
typedef LONG (WINAPI *RegEnumKeyExW_t)(HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, void *);
typedef LONG (WINAPI *RegEnumValueW_t)(HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *RegQueryInfoKeyW_t)(HANDLE, WCHAR *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, void *);
typedef LONG (WINAPI *RegGetValueW_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
typedef LONG (WINAPI *RegGetValueA_t)(HANDLE, const char *, const char *, DWORD, DWORD *, void *, DWORD *);
RegOpenKeyExW_t reg_open() { static void *s_; return (RegOpenKeyExW_t)tt_cached_builtin(&s_, "advapi32", "RegOpenKeyExW"); }
RegCreateKeyExW_t reg_create() { static void *s_; return (RegCreateKeyExW_t)tt_cached_builtin(&s_, "advapi32", "RegCreateKeyExW"); }
RegCloseKey_t reg_close() { static void *s_; return (RegCloseKey_t)tt_cached_builtin(&s_, "advapi32", "RegCloseKey"); }
RegQueryValueExW_t reg_query() { static void *s_; return (RegQueryValueExW_t)tt_cached_builtin(&s_, "advapi32", "RegQueryValueExW"); }

const uint32_t USKEY_MAGIC = 0x59454b55;   /* 'UKEY' */
struct BothEntry { HANDLE key; std::u16string name; };
struct USKey {
    uint32_t magic;
    LONG refs = 1;
    HANDLE cu_start, cu, lm_start, lm;   /* the start keys and the opened keys below them (NULL: not there) */
    std::u16string path;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::vector<BothEntry> both_keys, both_vals;
    bool both_keys_valid = false, both_vals_valid = false;
    ~USKey() { pthread_mutex_destroy(&lock); }
};
pthread_mutex_t us_table_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<USKey *> *us_live = nullptr;
void invalidate_both(USKey *k)
{
    tt::SysvScopedLock l(k->lock);
    k->both_keys_valid = false;
    k->both_vals_valid = false;
    k->both_keys.clear();
    k->both_vals.clear();
}
bool is_predef(HANDLE h) { ULONG_PTR v = (ULONG_PTR)h & 0xFFFFFFFFu; return v >= 0x80000000u && v <= 0x80000006u; }
void close_key(HANDLE h) { if (h && !is_predef(h)) reg_close()(h); }
LONG close_us_final(USKey *k)
{
    close_key(k->cu); close_key(k->cu_start); close_key(k->lm); close_key(k->lm_start);
    tt::kill_magic(k->magic);
    delete k;
    return ERROR_SUCCESS;
}
void us_release(USKey *k)
{
    if (k && __atomic_sub_fetch(&k->refs, 1, __ATOMIC_ACQ_REL) == 0) close_us_final(k);
}
bool us_register(USKey *k)
{
    tt::SysvScopedLock l(us_table_lock);
    if (!us_live) us_live = new (std::nothrow) std::unordered_set<USKey *>();
    if (!us_live || !tt::try_hash_insert_probe(*us_live)) return false;
    us_live->insert(k);
    return true;
}
struct USRef {
    USKey *k = nullptr;
    USRef() = default;
    explicit USRef(USKey *p) : k(p) {}
    ~USRef() { us_release(k); }
    USRef(const USRef &) = delete;
    USRef &operator=(const USRef &) = delete;
    explicit operator bool() const { return k != nullptr; }
    USKey *operator->() const { return k; }
};
USRef us_acquire(void *h)
{
    if (!h || is_predef(h)) return USRef();
    tt::SysvScopedLock l(us_table_lock);
    if (!us_live || !us_live->count((USKey *)h)) return USRef();
    USKey *k = (USKey *)h;
    __atomic_add_fetch(&k->refs, 1, __ATOMIC_ACQ_REL);
    return USRef(k);
}
/* the HKCU or HKLM key of a USKey (a predefined key stands for itself) */
HANDLE side(USKey *k, void *h, bool cu)
{
    if (is_predef(h)) return (HANDLE)h;
    return k ? (cu ? __atomic_load_n(&k->cu, __ATOMIC_ACQUIRE) : __atomic_load_n(&k->lm, __ATOMIC_ACQUIRE)) : nullptr;
}
HANDLE dup(HANDLE h)
{
    if (!h || is_predef(h)) return h;
    HANDLE r = nullptr;
    return reg_open()(h, (const WCHAR *)u"", 0, 0x02000000 /* MAXIMUM_ALLOWED */, &r) ? nullptr : r;
}
USKey *make(const WCHAR *path, void *relative, USKey *rel_k)
{
    USKey *k = new (std::nothrow) USKey();
    if (!k) return nullptr;
    k->magic = USKEY_MAGIC;
    if (path) k->path = (const char16_t *)path;
    if (relative) { k->cu_start = dup(side(rel_k, relative, true)); k->lm_start = dup(side(rel_k, relative, false)); }
    else { k->cu_start = HKCU_; k->lm_start = HKLM_; }
    return k;
}
bool read_astr_u16(const char *s, std::u16string &out)
{
    out.clear();
    std::string a;
    if (!tt_peek_guest_astr(s, a, true)) return false;
    if (a.empty()) return true;
    return tt_acp_to_u16(a, out);
}
std::u16string w(const char *s)
{
    std::u16string r;
    read_astr_u16(s, r);
    return r;
}
const WCHAR *wp(const char *s, const std::u16string &x) { return s ? (const WCHAR *)x.c_str() : nullptr; }
/* UTF-16 string data in the ANSI code page, for the A functions */
void narrow_strings(DWORD type, std::vector<BYTE> &d)
{
    if (type != REG_SZ_ && type != REG_EXPAND_SZ_ && type != 7) return;
    int n = tt_utf16_to_acp((const WCHAR *)d.data(), (int)(d.size() / 2), nullptr, 0);
    std::vector<BYTE> o((size_t)(n > 0 ? n : 0));
    if (n > 0) tt_utf16_to_acp((const WCHAR *)d.data(), (int)(d.size() / 2), (char *)o.data(), n);
    d.swap(o);
}
LONG copy_out(const std::vector<BYTE> &d, void *data, DWORD *len)
{
    if (!len) return data ? ERROR_INVALID_PARAMETER : ERROR_SUCCESS;
    DWORD cap = 0;
    if (!tt_mem_writable(len, sizeof(*len)) || !tt_peek_u32(len, &cap)) return ERROR_INVALID_PARAMETER;
    DWORD need = (DWORD)d.size();
    if (data && cap < need) { return tt_poke(len, need) ? ERROR_MORE_DATA : ERROR_INVALID_PARAMETER; }
    if (data && need && !tt_poke_copy(data, d.data(), need)) return ERROR_INVALID_PARAMETER;
    return tt_poke(len, need) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}
/* the default data for a value that is not there: only whole (Win11 26100), else the lookup's error */
LONG use_default(LONG r, const void *def, DWORD deflen, void *data, DWORD *len)
{
    if (!def || !deflen || !len) return r;
    DWORD cap = 0;
    if (!tt_mem_writable(len, sizeof(*len)) || !tt_peek_u32(len, &cap)) return ERROR_INVALID_PARAMETER;
    if (deflen > cap) return r;
    if (!tt_mem_readable(def, deflen)) return ERROR_INVALID_PARAMETER;
    if (data && !tt_copy_guest(data, def, deflen)) return ERROR_INVALID_PARAMETER;
    return tt_poke(len, deflen) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}
}

/* ------------------------------------------------------------------ open, create, close */

static WINAPI LONG tt_SHRegOpenUSKeyW(const WCHAR *path, DWORD sam, void *relative, void **out, BOOL ignore_hkcu)
{
    if (out) {
        if (!tt_mem_writable(out, sizeof(*out))) return ERROR_INVALID_PARAMETER;
        *out = nullptr;
    }
    std::u16string path_s;
    bool oom = false;
    if (path && !tt_peek_guest_wstr(path, path_s, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    const WCHAR *pathp = path ? (const WCHAR *)path_s.c_str() : nullptr;
    USRef rel = us_acquire(relative);
    if (relative && !is_predef(relative) && !rel) return ERROR_INVALID_PARAMETER;
    USKey *k = make(pathp, relative, rel.k);
    if (!k) return ERROR_NOT_ENOUGH_MEMORY;
    LONG r1 = ~0, r2;
    if (!ignore_hkcu && (r1 = k->cu_start ? reg_open()(k->cu_start, pathp, 0, sam, &k->cu) : 2)) k->cu = nullptr;
    if ((r2 = k->lm_start ? reg_open()(k->lm_start, pathp, 0, sam, &k->lm) : 2)) k->lm = nullptr;
    if (r1 && r2) { close_us_final(k); return r2; }   /* neither exists */
    if (out) {
        if (!us_register(k)) { close_us_final(k); return ERROR_NOT_ENOUGH_MEMORY; }
        *out = k;
    } else close_us_final(k);
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_SHRegOpenUSKeyA(const char *path, DWORD sam, void *relative, void **out, BOOL ignore_hkcu)
{
    std::u16string p;
    if (!read_astr_u16(path, p)) return ERROR_INVALID_PARAMETER;
    return tt_SHRegOpenUSKeyW(wp(path, p), sam, relative, out, ignore_hkcu);
}
/* SHRegCreateUSKey: SHREGSET_HKCU / SHREGSET_FORCE_HKCU create below HKCU, the HKLM flags below HKLM */
static WINAPI LONG tt_SHRegCreateUSKeyW(const WCHAR *path, DWORD sam, void *relative, void **out, DWORD flags)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return ERROR_INVALID_PARAMETER;
    *out = nullptr;
    if ((flags & ~0xFu) || !(flags & 0xF)) return ERROR_INVALID_PARAMETER;
    std::u16string path_s;
    bool oom = false;
    if (path && !tt_peek_guest_wstr(path, path_s, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    const WCHAR *pathp = path ? (const WCHAR *)path_s.c_str() : nullptr;
    USRef rel = us_acquire(relative);
    if (relative && !is_predef(relative) && !rel) return ERROR_INVALID_PARAMETER;
    USKey *k = make(pathp, relative, rel.k);
    if (!k) return ERROR_NOT_ENOUGH_MEMORY;
    LONG r = ERROR_SUCCESS;
    if (flags & (SET_HKCU | SET_FORCE_HKCU)) r = reg_create()(k->cu_start, pathp, 0, nullptr, 0, sam, nullptr, &k->cu, nullptr);
    if (!r && (flags & (SET_HKLM | SET_FORCE_HKLM))) r = reg_create()(k->lm_start, pathp, 0, nullptr, 0, sam, nullptr, &k->lm, nullptr);
    if (rel) invalidate_both(rel.k);
    if (r) { close_us_final(k); return r; }
    if (!us_register(k)) { close_us_final(k); return ERROR_NOT_ENOUGH_MEMORY; }
    *out = k;
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_SHRegCreateUSKeyA(const char *path, DWORD sam, void *relative, void **out, DWORD flags)
{
    std::u16string p;
    if (!read_astr_u16(path, p)) return ERROR_INVALID_PARAMETER;
    return tt_SHRegCreateUSKeyW(wp(path, p), sam, relative, out, flags);
}
static WINAPI LONG tt_SHRegCloseUSKey(void *h)
{
    if (!h || is_predef(h)) return ERROR_INVALID_PARAMETER;
    USKey *k = nullptr;
    {
        tt::SysvScopedLock l(us_table_lock);
        if (us_live && us_live->erase((USKey *)h)) k = (USKey *)h;
    }
    if (!k) return ERROR_INVALID_PARAMETER;
    us_release(k);
    return ERROR_SUCCESS;
}

/* ------------------------------------------------------------------ values */

/* the user's value first (unless ignored), then the machine's, then the default data */
static WINAPI LONG tt_SHRegQueryUSValueW(void *h, const WCHAR *value, DWORD *type, void *data, DWORD *len, BOOL ignore_hkcu, void *def, DWORD deflen)
{
    USRef uk = us_acquire(h);
    if (!is_predef(h) && !uk) return ERROR_INVALID_PARAMETER;
    LONG r = ~0;
    HANDLE k;
    if (!ignore_hkcu && (k = side(uk.k, h, true))) r = reg_query()(k, value, nullptr, type, (BYTE *)data, len);
    if (r && r != ERROR_MORE_DATA && (k = side(uk.k, h, false))) r = reg_query()(k, value, nullptr, type, (BYTE *)data, len);
    if (r == ~0) r = 2;   /* ERROR_FILE_NOT_FOUND */
    if (r && r != ERROR_MORE_DATA) r = use_default(r, def, deflen, data, len);
    return r;
}
static WINAPI LONG tt_SHRegQueryUSValueA(void *h, const char *value, DWORD *type, void *data, DWORD *len, BOOL ignore_hkcu, void *def, DWORD deflen)
{
    std::u16string v;
    if (!read_astr_u16(value, v)) return ERROR_INVALID_PARAMETER;
    if (type && !tt_mem_writable(type, sizeof(*type))) return ERROR_INVALID_PARAMETER;
    if (len && !tt_mem_writable(len, sizeof(*len))) return ERROR_INVALID_PARAMETER;
    DWORD t = 0, n = 0;
    LONG r = tt_SHRegQueryUSValueW(h, wp(value, v), &t, nullptr, &n, ignore_hkcu, nullptr, 0);
    std::vector<BYTE> d;
    if (!r) r = tt_sized_read(n, ERROR_MORE_DATA, [&](DWORD &size) { d.resize(size); return tt_SHRegQueryUSValueW(h, wp(value, v), &t, d.data(), &size, ignore_hkcu, nullptr, 0); });
    if (r) {
        return use_default(r, def, deflen, data, len);
    }
    d.resize(n);
    narrow_strings(t, d);
    if (type) *type = t;
    return copy_out(d, data, len);
}
static WINAPI LONG tt_SHRegGetUSValueW(const WCHAR *sub, const WCHAR *value, DWORD *type, void *data, DWORD *len, BOOL ignore_hkcu, void *def, DWORD deflen)
{
    if (!data && !len && !type) return ERROR_SUCCESS;
    void *h = nullptr;
    LONG r = tt_SHRegOpenUSKeyW(sub, 0x1 /* KEY_QUERY_VALUE */, nullptr, &h, ignore_hkcu);
    if (r) {
        return use_default(r, def, deflen, data, len);
    }
    r = tt_SHRegQueryUSValueW(h, value, type, data, len, ignore_hkcu, def, deflen);
    tt_SHRegCloseUSKey(h);
    return r;
}
static WINAPI LONG tt_SHRegGetUSValueA(const char *sub, const char *value, DWORD *type, void *data, DWORD *len, BOOL ignore_hkcu, void *def, DWORD deflen)
{
    if (!data && !len && !type) return ERROR_SUCCESS;
    std::u16string s, v;
    if (!read_astr_u16(sub, s) || !read_astr_u16(value, v)) return ERROR_INVALID_PARAMETER;
    void *h = nullptr;
    LONG r = tt_SHRegOpenUSKeyW(wp(sub, s), 0x1, nullptr, &h, ignore_hkcu);
    if (r) {
        return use_default(r, def, deflen, data, len);
    }
    r = tt_SHRegQueryUSValueA(h, value, type, data, len, ignore_hkcu, def, deflen);
    tt_SHRegCloseUSKey(h);
    return r;
}
/* "yes"/"true"/"no"/"false" strings, DWORDs and one-byte binaries; anything else is the default */
static BOOL to_bool(DWORD type, const BYTE *d, DWORD n, BOOL def)
{
    if (type == REG_DWORD_ && n >= 4) return *(const DWORD *)d != 0;
    if (type == REG_BINARY_ && n == 1) return d[0] != 0;
    if (type == REG_SZ_) {
        std::u16string s((const char16_t *)d, n / 2);
        while (!s.empty() && !s.back()) s.pop_back();
        for (auto &c : s) c = (char16_t)tt_downcase16_hot(c);
        if (s == u"yes" || s == u"true" || s == u"1") return TRUE;
        if (s == u"no" || s == u"false" || s == u"0") return FALSE;
        return def;
    }
    return FALSE;
}
static WINAPI BOOL tt_SHRegGetBoolUSValueW(const WCHAR *sub, const WCHAR *value, BOOL ignore_hkcu, BOOL def)
{
    BYTE d[64]; DWORD t = 0, n = sizeof d - 2;
    if (tt_SHRegGetUSValueW(sub, value, &t, d, &n, ignore_hkcu, nullptr, 0)) return def;
    return to_bool(t, d, n, def);
}
static WINAPI BOOL tt_SHRegGetBoolUSValueA(const char *sub, const char *value, BOOL ignore_hkcu, BOOL def)
{
    std::u16string s, v;
    if (!read_astr_u16(sub, s) || !read_astr_u16(value, v)) return def;
    return tt_SHRegGetBoolUSValueW(wp(sub, s), wp(value, v), ignore_hkcu, def);
}

/* SHREGSET_HKCU/HKLM write where the value is missing, the FORCE flags always; a missing key is created */
static WINAPI LONG tt_SHRegWriteUSValueW(void *h, const WCHAR *value, DWORD type, const void *data, DWORD len, DWORD flags)
{
    USRef uk = us_acquire(h);
    USKey *k = uk.k;
    if (!k) return ERROR_INVALID_PARAMETER;   /* no flag at all: success, nothing to write */
    REG(set, RegSetValueExW, LONG (WINAPI *RegSetValueExW_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD));
    LONG r = ERROR_SUCCESS;
    for (int cu = 1; cu >= 0; cu--) {
        DWORD want = cu ? SET_HKCU : SET_HKLM, force = cu ? SET_FORCE_HKCU : SET_FORCE_HKLM;
        if (!(flags & (want | force))) continue;
        HANDLE key = side(k, h, cu != 0);
        HANDLE start = cu ? k->cu_start : k->lm_start;
        if (!key) {
            HANDLE created = nullptr;
            if ((r = reg_create()(start, (const WCHAR *)k->path.c_str(), 0, nullptr, 0, 0x02000000, nullptr, &created, nullptr))) {
                if (flags & force) { invalidate_both(k); return r; }
                continue;
            }
            HANDLE extra = nullptr;
            {
                tt::SysvScopedLock l(k->lock);
                HANDLE *slot = cu ? &k->cu : &k->lm;
                if (!*slot) { __atomic_store_n(slot, created, __ATOMIC_RELEASE); key = created; }
                else { key = *slot; extra = created; }
            }
            if (extra) close_key(extra);
        }
        DWORD n = 0;
        if ((flags & force) || reg_query()(key, value, nullptr, nullptr, nullptr, &n)) r = set(key, value, 0, type, (const BYTE *)data, len);
        if (r) { invalidate_both(k); return r; }
    }
    invalidate_both(k);
    return r;
}
static WINAPI LONG tt_SHRegWriteUSValueA(void *h, const char *value, DWORD type, const void *data, DWORD len, DWORD flags)
{
    std::u16string v;
    if (!read_astr_u16(value, v)) return ERROR_INVALID_PARAMETER;
    if (type == REG_SZ_ || type == REG_EXPAND_SZ_ || type == 7) {   /* narrow string data */
        if (len > (DWORD)INT_MAX) return ERROR_INVALID_PARAMETER;
        if (len && (!data || !tt_mem_readable(data, len))) return ERROR_INVALID_PARAMETER;
        std::vector<WCHAR> d;
        if (len) {
            int n = tt_acp_to_utf16((const char *)data, (int)len, nullptr, 0);
            if (n > 0) {
                if ((size_t)n > (size_t)UINT32_MAX / 2) return ERROR_NOT_ENOUGH_MEMORY;
                d.resize((size_t)n);
                tt_acp_to_utf16((const char *)data, (int)len, d.data(), n);
            }
        }
        return tt_SHRegWriteUSValueW(h, wp(value, v), type, d.data(), (DWORD)(d.size() * 2), flags);
    }
    return tt_SHRegWriteUSValueW(h, wp(value, v), type, data, len, flags);
}
static WINAPI LONG tt_SHRegSetUSValueW(const WCHAR *sub, const WCHAR *value, DWORD type, const void *data, DWORD len, DWORD flags)
{
    if (!data) return ERROR_INVALID_FUNCTION_;
    void *h = nullptr;
    LONG r = tt_SHRegCreateUSKeyW(sub, 0xF003F /* KEY_ALL_ACCESS */, nullptr, &h, flags & 0xF);
    if (r) return r;
    r = tt_SHRegWriteUSValueW(h, value, type, data, len, flags);
    tt_SHRegCloseUSKey(h);
    return r;
}
static WINAPI LONG tt_SHRegSetUSValueA(const char *sub, const char *value, DWORD type, const void *data, DWORD len, DWORD flags)
{
    if (!data) return ERROR_INVALID_FUNCTION_;
    std::u16string s, v;
    if (!read_astr_u16(sub, s) || !read_astr_u16(value, v)) return ERROR_INVALID_PARAMETER;
    void *h = nullptr;
    LONG r = tt_SHRegCreateUSKeyW(wp(sub, s), 0xF003F, nullptr, &h, flags & 0xF);
    if (r) return r;
    r = tt_SHRegWriteUSValueA(h, value, type, data, len, flags);
    tt_SHRegCloseUSKey(h);
    return r;
}
/* SHREGDEL_DEFAULT: the user's value if the key is open there, else the machine's; HKCU, HKLM, BOTH */
static WINAPI LONG tt_SHRegDeleteUSValueW(void *h, const WCHAR *value, int flags)
{
    USRef uk = us_acquire(h);
    USKey *k = uk.k;
    if (!k) return ERROR_INVALID_PARAMETER;
    REG(del, RegDeleteValueW, LONG (WINAPI *RegDeleteValueW_t)(HANDLE, const WCHAR *));
    HANDLE hcu = side(k, h, true), hlm = side(k, h, false);
    bool cu = flags == ENUM_HKCU || flags == ENUM_BOTH || (flags == ENUM_DEFAULT && hcu);
    bool lm = flags == ENUM_HKLM || flags == ENUM_BOTH || (flags == ENUM_DEFAULT && !hcu);
    LONG r = 2, r2;
    if (cu && hcu) r = del(hcu, value);
    if (lm && hlm && (r2 = del(hlm, value)) != 2) r = r == 0 ? r : r2;
    if (lm && !hlm) r = 2;   /* no machine key: ERROR_FILE_NOT_FOUND, also for BOTH after the user's value went (Win11 26100) */
    invalidate_both(k);
    return r;
}
static WINAPI LONG tt_SHRegDeleteUSValueA(void *h, const char *value, int flags)
{
    std::u16string v;
    if (!read_astr_u16(value, v)) return ERROR_INVALID_PARAMETER;
    return tt_SHRegDeleteUSValueW(h, wp(value, v), flags);
}
/* a subkey without values and subkeys; ERROR_KEY_HAS_CHILDREN otherwise */
static LONG delete_empty(HANDLE parent, const WCHAR *sub)
{
    REG(info, RegQueryInfoKeyW, LONG (WINAPI *RegQueryInfoKeyW_t)(HANDLE, WCHAR *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, void *));
    REG(delk, RegDeleteKeyW, LONG (WINAPI *RegDeleteKeyW_t)(HANDLE, const WCHAR *));
    HANDLE k = nullptr;
    LONG r = reg_open()(parent, sub, 0, 0x1, &k);
    if (r) return r;
    DWORD subs = 0, vals = 0;
    r = info(k, nullptr, nullptr, nullptr, &subs, nullptr, nullptr, &vals, nullptr, nullptr, nullptr, nullptr);
    reg_close()(k);
    if (r) return r;
    if (subs || vals) return ERROR_KEY_HAS_CHILDREN_;
    return delk(parent, sub);
}
static WINAPI LONG tt_SHRegDeleteEmptyUSKeyW(void *h, const WCHAR *sub, int flags)
{
    USRef uk = us_acquire(h);
    USKey *k = uk.k;
    if (!k) return ERROR_INVALID_PARAMETER;
    HANDLE hcu = side(k, h, true), hlm = side(k, h, false);
    bool cu = flags == ENUM_HKCU || flags == ENUM_BOTH || (flags == ENUM_DEFAULT && hcu);
    bool lm = flags == ENUM_HKLM || flags == ENUM_BOTH || (flags == ENUM_DEFAULT && !hcu);
    LONG r = 2, r2;
    if (cu && hcu) r = delete_empty(hcu, sub);
    if (lm && hlm && (r2 = delete_empty(hlm, sub)) != 2) r = r == 0 ? r : r2;
    invalidate_both(k);
    return r;
}
static WINAPI LONG tt_SHRegDeleteEmptyUSKeyA(void *h, const char *sub, int flags)
{
    std::u16string s;
    if (!read_astr_u16(sub, s)) return ERROR_INVALID_PARAMETER;
    return tt_SHRegDeleteEmptyUSKeyW(h, wp(sub, s), flags);
}

/* ------------------------------------------------------------------ enumeration */

namespace {
/* the names below one side; keys or values via atomic registry snapshot */
std::vector<std::u16string> names(HANDLE k, bool keys)
{
    std::vector<std::u16string> out;
    if (!k) return out;
    if (keys) {
        tt_reg_list_keys(k, out);
        return out;
    }
    std::vector<tt_reg_item> items;
    if (tt_reg_list_values(k, items) == 0 && tt::try_vec_grow(out, items.size())) {
        for (auto &it : items) out.push_back(std::move(it.name));
    }
    return out;
}
bool try_lower_u16(const std::u16string &s, std::u16string &r)
{
    r.clear();
    if (!tt::try_str_reserve(r, s.size())) return false;
    r = s;
    for (auto &c : r) c = (char16_t)tt_downcase16_hot(c);
    return true;
}
/* SHREGENUM_BOTH: O(N) merged, deduplicated list (HKCU first, then HKLM entries not in HKCU) */
void rebuild_both_locked(USKey *k, bool keys)
{
    auto &cache = keys ? k->both_keys : k->both_vals;
    cache.clear();
    std::unordered_set<std::u16string> seen;
    std::vector<std::u16string> cu = names(k->cu, keys);
    if (!tt::try_vec_grow(cache, cu.size())) {
        (keys ? k->both_keys_valid : k->both_vals_valid) = false;
        return;
    }
    for (auto &n : cu) {
        std::u16string low;
        if (!try_lower_u16(n, low)) {
            cache.clear();
            (keys ? k->both_keys_valid : k->both_vals_valid) = false;
            return;
        }
        if (seen.find(low) == seen.end()) {
            if (!tt::try_hash_insert_probe(seen)) {
                cache.clear();
                (keys ? k->both_keys_valid : k->both_vals_valid) = false;
                return;
            }
            seen.insert(std::move(low));
        }
        cache.push_back({ k->cu, std::move(n) });
    }
    std::vector<std::u16string> lm = names(k->lm, keys);
    for (auto &n : lm) {
        std::u16string low;
        if (!try_lower_u16(n, low)) {
            cache.clear();
            (keys ? k->both_keys_valid : k->both_vals_valid) = false;
            return;
        }
        if (seen.find(low) == seen.end()) {
            if (!tt::try_vec_grow(cache, cache.size() + 1)) {
                cache.clear();
                (keys ? k->both_keys_valid : k->both_vals_valid) = false;
                return;
            }
            cache.push_back({ k->lm, std::move(n) });
        }
    }
    (keys ? k->both_keys_valid : k->both_vals_valid) = true;
}
bool both_entry(USKey *k, DWORD i, bool keys, HANDLE *key, std::u16string *name, bool rebuild_zero = true)
{
    tt::SysvScopedLock l(k->lock);
    bool &valid = keys ? k->both_keys_valid : k->both_vals_valid;
    if ((i == 0 && rebuild_zero) || !valid) rebuild_both_locked(k, keys);
    const auto &cache = keys ? k->both_keys : k->both_vals;
    if (i >= cache.size()) return false;
    if (!tt::try_str_reserve(*name, cache[i].name.size())) return false;
    *key = cache[i].key;
    *name = cache[i].name;
    return true;
}
HANDLE enum_side(USKey *k, void *h, int flags)
{
    if (flags == ENUM_HKCU) return side(k, h, true);
    if (flags == ENUM_HKLM) return side(k, h, false);
    HANDLE c = side(k, h, true);   /* DEFAULT: the user's key if there is one */
    return c ? c : side(k, h, false);
}
}

static LONG enum_us_key_w(void *h, DWORD i, WCHAR *name, DWORD *len, int flags, bool rebuild_zero)
{
    USRef uk = us_acquire(h);
    if (!len || !tt_mem_writable(len, sizeof(*len)) || (!is_predef(h) && !uk)) return ERROR_INVALID_PARAMETER;
    static void *ek_slot_;
    RegEnumKeyExW_t const ek = (RegEnumKeyExW_t)tt_cached_builtin(&ek_slot_, "advapi32", "RegEnumKeyExW");
    if (flags == ENUM_BOTH && uk) {
        HANDLE k; std::u16string n;
        if (!both_entry(uk.k, i, true, &k, &n, rebuild_zero)) return ERROR_NO_MORE_ITEMS_;
        DWORD cap = 0;
        if (!tt_peek_u32(len, &cap)) return ERROR_INVALID_PARAMETER;
        if (cap <= n.size()) return ERROR_MORE_DATA;
        if (name && (!tt_probe_write_array(name, n.size() + 1, sizeof(WCHAR)) ||
                     !tt_poke_copy(name, n.c_str(), (n.size() + 1) * 2)))
            return ERROR_INVALID_PARAMETER;
        return tt_poke(len, (DWORD)n.size()) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
    }
    if (flags != ENUM_DEFAULT && flags != ENUM_HKCU && flags != ENUM_HKLM && flags != ENUM_BOTH) return ERROR_INVALID_FUNCTION_;
    HANDLE k = enum_side(uk.k, h, flags);
    return k ? ek(k, i, name, len, nullptr, nullptr, nullptr, nullptr) : 2;   /* that side's key is missing: ERROR_FILE_NOT_FOUND (Win11 26100) */
}
static WINAPI LONG tt_SHRegEnumUSKeyW(void *h, DWORD i, WCHAR *name, DWORD *len, int flags)
{ return enum_us_key_w(h, i, name, len, flags, true); }
static WINAPI LONG tt_SHRegEnumUSKeyA(void *h, DWORD i, char *name, DWORD *len, int flags)
{
    DWORD cap = 0;
    if (!len || !tt_mem_writable(len, sizeof(*len)) || !tt_peek_u32(len, &cap)) return ERROR_INVALID_PARAMETER;
    WCHAR sb[256];
    std::vector<WCHAR> hb;
    WCHAR *bp = sb;
    DWORD n = 256;
    LONG r = enum_us_key_w(h, i, bp, &n, flags, true);
    if (r == ERROR_MORE_DATA) {
        hb.resize(16384);
        bp = hb.data();
        n = (DWORD)hb.size();
        r = enum_us_key_w(h, i, bp, &n, flags, false);
    }
    if (r) return r;
    char *u = tt_w2acp(bp, (int)n);
    if (!u) return ERROR_NOT_ENOUGH_MEMORY;
    DWORD l = (DWORD)strlen(u);
    if (cap <= l) { free(u); return ERROR_MORE_DATA; }
    if (name && !tt_poke_copy(name, u, (size_t)l + 1)) { free(u); return ERROR_INVALID_PARAMETER; }
    free(u);
    return tt_poke(len, l) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}
static LONG enum_us_value_w(void *h, DWORD i, WCHAR *name, DWORD *nlen, DWORD *type, void *data, DWORD *dlen, int flags, bool rebuild_zero)
{
    USRef uk = us_acquire(h);
    if (!nlen || !tt_mem_writable(nlen, sizeof(*nlen)) || (!is_predef(h) && !uk)) return ERROR_INVALID_PARAMETER;
    static void *ev_slot_;
    RegEnumValueW_t const ev = (RegEnumValueW_t)tt_cached_builtin(&ev_slot_, "advapi32", "RegEnumValueW");
    if (flags == ENUM_BOTH && uk) {
        HANDLE k; std::u16string n;
        if (!both_entry(uk.k, i, false, &k, &n, rebuild_zero)) return ERROR_NO_MORE_ITEMS_;
        DWORD cap = 0;
        if (!tt_peek_u32(nlen, &cap)) return ERROR_INVALID_PARAMETER;
        if (cap <= n.size()) return ERROR_MORE_DATA;
        if (name && !tt_probe_write_array(name, n.size() + 1, sizeof(WCHAR))) return ERROR_INVALID_PARAMETER;
        LONG r = reg_query()(k, (const WCHAR *)n.c_str(), nullptr, type, (BYTE *)data, dlen);
        if (r) return r;
        if (name && !tt_poke_copy(name, n.c_str(), (n.size() + 1) * 2)) return ERROR_INVALID_PARAMETER;
        return tt_poke(nlen, (DWORD)n.size()) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
    }
    if (flags != ENUM_DEFAULT && flags != ENUM_HKCU && flags != ENUM_HKLM) return ERROR_INVALID_FUNCTION_;
    HANDLE k = enum_side(uk.k, h, flags);
    return k ? ev(k, i, name, nlen, nullptr, type, (BYTE *)data, dlen) : 2;   /* that side's key is missing: ERROR_FILE_NOT_FOUND (Win11 26100) */
}
static WINAPI LONG tt_SHRegEnumUSValueW(void *h, DWORD i, WCHAR *name, DWORD *nlen, DWORD *type, void *data, DWORD *dlen, int flags)
{ return enum_us_value_w(h, i, name, nlen, type, data, dlen, flags, true); }
static WINAPI LONG tt_SHRegEnumUSValueA(void *h, DWORD i, char *name, DWORD *nlen, DWORD *type, void *data, DWORD *dlen, int flags)
{
    DWORD ncap = 0;
    if (!nlen || !tt_mem_writable(nlen, sizeof(*nlen)) || !tt_peek_u32(nlen, &ncap)) return ERROR_INVALID_PARAMETER;
    if (type && !tt_mem_writable(type, sizeof(*type))) return ERROR_INVALID_PARAMETER;
    if (dlen && !tt_mem_writable(dlen, sizeof(*dlen))) return ERROR_INVALID_PARAMETER;
    WCHAR sb[256];
    std::vector<WCHAR> hb;
    WCHAR *bp = sb;
    DWORD cap = 256, n = cap, t = 0, dn = 0;
    DWORD *dn_ptr = (data || dlen) ? &dn : nullptr;
    LONG r = enum_us_value_w(h, i, bp, &n, &t, nullptr, dn_ptr, flags, true);
    if (r == ERROR_MORE_DATA) {
        hb.resize(16384);
        bp = hb.data();
        cap = (DWORD)hb.size();
        n = cap;
        dn = 0;
        r = enum_us_value_w(h, i, bp, &n, &t, nullptr, dn_ptr, flags, false);
    }
    if (r) return r;
    std::vector<BYTE> d;
    if (data || dlen) {
        d.resize(dn);
        n = cap;
        if ((r = enum_us_value_w(h, i, bp, &n, &t, d.data(), &dn, flags, false))) return r;
        d.resize(dn);
        narrow_strings(t, d);
    }
    char *u = tt_w2acp(bp, (int)n);
    if (!u) return ERROR_NOT_ENOUGH_MEMORY;
    DWORD l = (DWORD)strlen(u);
    if (ncap <= l) { free(u); return ERROR_MORE_DATA; }
    if (name && !tt_poke_copy(name, u, (size_t)l + 1)) { free(u); return ERROR_INVALID_PARAMETER; }
    free(u);
    if (!tt_poke(nlen, l)) return ERROR_INVALID_PARAMETER;
    if (type && !tt_poke(type, t)) return ERROR_INVALID_PARAMETER;
    return (data || dlen) ? copy_out(d, data, dlen) : ERROR_SUCCESS;
}
static WINAPI LONG tt_SHRegQueryInfoUSKeyW(void *h, DWORD *subs, DWORD *maxsub, DWORD *vals, DWORD *maxval, int flags)
{
    USRef uk = us_acquire(h);
    if (!is_predef(h) && !uk) return ERROR_INVALID_PARAMETER;
    static void *info_slot_;
    RegQueryInfoKeyW_t const info = (RegQueryInfoKeyW_t)tt_cached_builtin(&info_slot_, "advapi32", "RegQueryInfoKeyW");
    if (flags == ENUM_BOTH && uk) {
        USKey *k = uk.k;
        DWORD ns = 0, nv = 0, ms = 0, mv = 0;
        {
            tt::SysvScopedLock l(k->lock);
            if (subs || maxsub) {
                rebuild_both_locked(k, true);
                ns = (DWORD)k->both_keys.size();
                for (const auto &e : k->both_keys) if (e.name.size() > ms) ms = (DWORD)e.name.size();
            }
            if (vals || maxval) {
                rebuild_both_locked(k, false);
                nv = (DWORD)k->both_vals.size();
                for (const auto &e : k->both_vals) if (e.name.size() > mv) mv = (DWORD)e.name.size();
            }
        }
        if (subs && !tt_mem_writable(subs, sizeof(*subs))) return ERROR_INVALID_PARAMETER;
        if (maxsub && !tt_mem_writable(maxsub, sizeof(*maxsub))) return ERROR_INVALID_PARAMETER;
        if (vals && !tt_mem_writable(vals, sizeof(*vals))) return ERROR_INVALID_PARAMETER;
        if (maxval && !tt_mem_writable(maxval, sizeof(*maxval))) return ERROR_INVALID_PARAMETER;
        if (subs) *subs = ns;
        if (maxsub) *maxsub = ms;
        if (vals) *vals = nv;
        if (maxval) *maxval = mv;
        return ERROR_SUCCESS;
    }
    if (flags == ENUM_DEFAULT || flags == ENUM_HKCU) {
        HANDLE k = side(uk.k, h, true);
        if (k) { LONG r = info(k, nullptr, nullptr, nullptr, subs, maxsub, nullptr, vals, maxval, nullptr, nullptr, nullptr); if (!r || flags == ENUM_HKCU) return r; }
    }
    if (flags == ENUM_DEFAULT || flags == ENUM_HKLM) {
        HANDLE k = side(uk.k, h, false);
        if (k) return info(k, nullptr, nullptr, nullptr, subs, maxsub, nullptr, vals, maxval, nullptr, nullptr, nullptr);
    }
    return ERROR_INVALID_FUNCTION_;
}
static WINAPI LONG tt_SHRegQueryInfoUSKeyA(void *h, DWORD *subs, DWORD *maxsub, DWORD *vals, DWORD *maxval, int flags)
{ return tt_SHRegQueryInfoUSKeyW(h, subs, maxsub, vals, maxval, flags); }

/* ------------------------------------------------------------------ the smaller helpers */

/* a path value (REG_EXPAND_SZ expanded), at most MAX_PATH characters */
static WINAPI __attribute__((no_stack_protector)) DWORD tt_SHRegGetPathW(HANDLE k, const WCHAR *sub, const WCHAR *value, WCHAR *path, DWORD flags)
{
    (void)flags;
    if (!k || !path) return ERROR_INVALID_PARAMETER;
    static void *gv_slot_;
    RegGetValueW_t const gv = (RegGetValueW_t)tt_cached_builtin(&gv_slot_, "advapi32", "RegGetValueW");
    DWORD n = 260 * 2;
    return gv(k, sub, value, 0x2 | 0x4 /* RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ */, nullptr, path, &n);
}
static WINAPI DWORD tt_SHRegGetPathA(HANDLE k, const char *sub, const char *value, char *path, DWORD flags)
{
    if (!k || !path || !tt_mem_writable(path, 260)) return ERROR_INVALID_PARAMETER;
    std::u16string s, v;
    if (!read_astr_u16(sub, s) || !read_astr_u16(value, v)) return ERROR_INVALID_PARAMETER;
    WCHAR b[260];
    DWORD r = tt_SHRegGetPathW(k, wp(sub, s), wp(value, v), b, flags);
    if (!r) tt_utf16_to_acp(b, -1, path, 260);
    return r;
}
static WINAPI DWORD tt_SHRegSetPathW(HANDLE k, const WCHAR *sub, const WCHAR *value, const WCHAR *path, DWORD flags)
{
    (void)flags;
    typedef LONG (WINAPI *RegSetKeyValueW_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, const void *, DWORD);
    static void *sv_slot_;
    RegSetKeyValueW_t const sv = (RegSetKeyValueW_t)tt_cached_builtin(&sv_slot_, "advapi32", "RegSetKeyValueW");
    std::u16string p_s;
    bool oom = false;
    if (!path || !tt_peek_guest_wstr(path, p_s, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    size_t chars = 0, bytes = 0;
    if (!tt::checked_add(p_s.size(), (size_t)1u, &chars) ||
        !tt::checked_mul(chars, sizeof(WCHAR), &bytes) || bytes > UINT32_MAX)
        return ERROR_NOT_ENOUGH_MEMORY;
    return sv(k, sub, value, REG_SZ_, (const WCHAR *)p_s.c_str(), (DWORD)bytes);
}
static WINAPI DWORD tt_SHRegSetPathA(HANDLE k, const char *sub, const char *value, const char *path, DWORD flags)
{
    std::u16string s, v, p;
    if (!path || !read_astr_u16(sub, s) || !read_astr_u16(value, v) || !read_astr_u16(path, p)) return ERROR_INVALID_PARAMETER;
    return tt_SHRegSetPathW(k, wp(sub, s), wp(value, v), wp(path, p), flags);
}
/* a decimal string value as a number, else the default */
static WINAPI __attribute__((no_stack_protector)) int tt_SHRegGetIntW(HANDLE k, const WCHAR *value, int def)
{
    WCHAR b[32] = { 0 }; DWORD n = sizeof b - 2, t = 0;
    if (reg_query()(k, value, nullptr, &t, (BYTE *)b, &n) || (t != REG_SZ_ && t != REG_EXPAND_SZ_)) return def;
    b[31] = 0;
    if (b[0] < '0' || b[0] > '9') return def;
    uint32_t v = 0;
    for (const WCHAR *p = b; *p >= '0' && *p <= '9'; p++) v = v * 10u + (uint32_t)(*p - '0');
    return (int)v;
}
static WINAPI __attribute__((no_stack_protector)) HANDLE tt_SHRegDuplicateHKey(HANDLE k)
{
    HANDLE r = nullptr;
    if (reg_open()(k, nullptr, 0, 0x02000000, &r)) return nullptr;
    if (is_predef(r)) reg_create()(k, (const WCHAR *)u"", 0, nullptr, 0, 0x02000000, nullptr, &r, nullptr);   /* a handle of its own */
    return r;
}
/* HKCU or HKLM\Software\Microsoft\Windows\CurrentVersion\Explorer\CLSID\{clsid}[\value] */
static WINAPI LONG tt_SHRegGetCLSIDKeyW(const GUID *g, const WCHAR *value, BOOL user, BOOL create, DWORD sam, HANDLE *out)
{
    if (!g || !out || !tt_mem_readable(g, sizeof(*g)) || !tt_mem_writable(out, sizeof(*out))) return ERROR_INVALID_PARAMETER;
    std::u16string val_s;
    bool oom = false;
    if (value && !tt_peek_guest_wstr(value, val_s, false, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    GUID gs{};
    if (!tt_peek_copy(&gs, g, sizeof(gs))) return ERROR_INVALID_PARAMETER;
    char gbuf[40], s[96];
    tt_guid_format_a(gs, gbuf, sizeof gbuf, true, true);
    snprintf(s, sizeof s, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\CLSID\\%s", gbuf);
    std::u16string p = w(s);
    if (value) { p += u"\\"; p += val_s; }
    HANDLE root = user ? HKCU_ : HKLM_;
    DWORD access = sam ? sam : 0x02000000u;
    return create ? reg_create()(root, (const WCHAR *)p.c_str(), 0, nullptr, 0, access, nullptr, out, nullptr)
                  : reg_open()(root, (const WCHAR *)p.c_str(), 0, access, out);
}
static WINAPI LONG tt_SHRegGetCLSIDKeyA(const GUID *g, const char *value, BOOL user, BOOL create, HANDLE *out)
{
    std::u16string v;
    if (value) {
        std::string va;
        bool oom = false;
        if (!tt_peek_guest_astr(value, va, false, &oom))
            return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
        if (va.size() > (size_t)INT_MAX) return ERROR_NOT_ENOUGH_MEMORY;
        WCHAR *x = tt_acp2w(va.c_str(), (int)va.size());
        if (!x) return ERROR_NOT_ENOUGH_MEMORY;
        v.assign((const char16_t *)x);
        free(x);
    }
    return tt_SHRegGetCLSIDKeyW(g, wp(value, v), user, create, 0x02000000u, out);
}

#define US_EXPORTS \
    TT_X(SHRegOpenUSKeyW), TT_X(SHRegOpenUSKeyA), TT_X(SHRegCreateUSKeyW), TT_X(SHRegCreateUSKeyA), TT_X(SHRegCloseUSKey), \
    TT_X(SHRegQueryUSValueW), TT_X(SHRegQueryUSValueA), TT_X(SHRegGetUSValueW), TT_X(SHRegGetUSValueA), TT_X(SHRegGetBoolUSValueW), \
    TT_X(SHRegGetBoolUSValueA), TT_X(SHRegWriteUSValueW), TT_X(SHRegWriteUSValueA), TT_X(SHRegSetUSValueW), TT_X(SHRegSetUSValueA), \
    TT_X(SHRegDeleteUSValueW), TT_X(SHRegDeleteUSValueA), TT_X(SHRegDeleteEmptyUSKeyW), TT_X(SHRegDeleteEmptyUSKeyA), \
    TT_X(SHRegEnumUSKeyW), TT_X(SHRegEnumUSKeyA), TT_X(SHRegEnumUSValueW), TT_X(SHRegEnumUSValueA), TT_X(SHRegQueryInfoUSKeyW), \
    TT_X(SHRegQueryInfoUSKeyA)
TT_EXPORTS("shlwapi", shreg, US_EXPORTS,
    TT_X(SHRegGetPathW), TT_X(SHRegGetPathA), TT_X(SHRegSetPathW), TT_X(SHRegSetPathA), TT_X(SHRegGetIntW),
    TT_X(SHRegDuplicateHKey), TT_X(SHRegGetCLSIDKeyW), TT_X(SHRegGetCLSIDKeyA))
TT_EXPORTS("kernelbase", shreg_kb, US_EXPORTS)
