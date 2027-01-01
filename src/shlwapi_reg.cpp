/*
 * shlwapi registry helpers, ANSI and Unicode: SHGetValue/SHSetValue/SHQueryValueEx (expanding
 * REG_EXPAND_SZ like Windows), SHRegGetValue, SHDeleteKey/SHDeleteEmptyKey/SHDeleteOrphanKey/
 * SHDeleteValue, SHCopyKey, SHEnumKeyEx/SHEnumValue/SHQueryInfoKey, the shell keys
 * (SHGetShellKey, SKGetValue & co.) and the MIME database helpers. The SHReg*US* functions live
 * in src/shreg.cpp. Expected values come from Microsoft's documentation and Wine's tests
 * (shreg.c, ordinal.c).
 */
#include "shlwapi_int.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/k32_alloc.h"
#include "util/sized_read.h"
#include "util/reg_walk.h"
#include "util/try_alloc.h"
#include <vector>

using namespace shl;

namespace {
#define HKCR_ ((HANDLE)(ULONG_PTR)0x80000000)
#define HKCU_ ((HANDLE)(ULONG_PTR)0x80000001)
#define HKLM_ ((HANDLE)(ULONG_PTR)0x80000002)
constexpr LONG ERROR_FILE_NOT_FOUND_ = 2, ERROR_INVALID_PARAMETER_ = 87, ERROR_DIR_NOT_EMPTY_ = 145, ERROR_MORE_DATA_ = 234, ERROR_KEY_HAS_CHILDREN_ = 1020,
               ERROR_OUTOFMEMORY_ = 14;
constexpr DWORD REG_SZ_ = 1, REG_EXPAND_SZ_ = 2, REG_MULTI_SZ_ = 7, KEY_READ_ = 0x20019, KEY_ALL_ = 0xF003F, MAXIMUM_ALLOWED_ = 0x02000000;
constexpr DWORD SRRF_RT_REG_EXPAND_SZ = 4, SRRF_RT_ANY = 0xFFFF, SRRF_NOEXPAND = 0x10000000;

#define ADV(name, ret, ...) SHL_API("advapi32", name, ret, __VA_ARGS__)
LONG reg_open(HANDLE k, const WCHAR *sub, DWORD access, HANDLE *out)
{
    return ADV(RegOpenKeyExW, LONG, HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *)(k, sub, 0, access, out);
}
LONG reg_create(HANDLE k, const WCHAR *sub, HANDLE *out)
{
    return ADV(RegCreateKeyExW, LONG, HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *)(k, sub, 0, nullptr, 0, MAXIMUM_ALLOWED_, nullptr, out, nullptr);
}
LONG reg_close(HANDLE k) { return ADV(RegCloseKey, LONG, HANDLE)(k); }
LONG reg_query(HANDLE k, const WCHAR *name, DWORD *type, BYTE *data, DWORD *len)
{
    return ADV(RegQueryValueExW, LONG, HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)(k, name, nullptr, type, data, len);
}
LONG reg_set(HANDLE k, const WCHAR *name, DWORD type, const void *data, DWORD len)
{
    return ADV(RegSetValueExW, LONG, HANDLE, const WCHAR *, DWORD, DWORD, const void *, DWORD)(k, name, 0, type, data, len);
}
LONG reg_enum_key(HANDLE k, DWORD i, WCHAR *name, DWORD *len)
{
    return ADV(RegEnumKeyExW, LONG, HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, void *)(k, i, name, len, nullptr, nullptr, nullptr, nullptr);
}
LONG reg_enum_value(HANDLE k, DWORD i, WCHAR *name, DWORD *nlen, DWORD *type, BYTE *data, DWORD *dlen)
{
    return ADV(RegEnumValueW, LONG, HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, DWORD *, BYTE *, DWORD *)(k, i, name, nlen, nullptr, type, data, dlen);
}
LONG reg_info(HANDLE k, DWORD *subs, DWORD *maxsub, DWORD *vals, DWORD *maxname, DWORD *maxdata)
{
    return ADV(RegQueryInfoKeyW, LONG, HANDLE, WCHAR *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, void *)(
        k, nullptr, nullptr, nullptr, subs, maxsub, nullptr, vals, maxname, maxdata, nullptr, nullptr);
}
struct Key {   /* an opened key closed at scope exit */
    HANDLE h = nullptr;
    ~Key() { if (h) reg_close(h); }
};
const WCHAR *opt(const wstr &s, const char *orig) { return orig ? s.c_str() : nullptr; }
bool safe_to_w(const char *s, wstr &out)
{
    out.clear();
    if (!s) return true;
    std::string a;
    if (!tt_read_guest_astr(s, a)) return false;
    out = to_w(a.c_str());
    return true;
}

/* SHQueryValueEx on an open key: a REG_EXPAND_SZ comes back expanded as REG_SZ; the size is the
 * larger of the stored and the expanded string, and a buffer that holds the stored string but not
 * the expanded one is left empty (ERROR_MORE_DATA) */
LONG query_value(HANDLE k, const WCHAR *name, DWORD *type, void *data, DWORD *len)
{
    if (!k) return ERROR_INVALID_PARAMETER_;
    if (data && !len) return ERROR_INVALID_PARAMETER_;
    if (type && !tt_mem_writable(type, sizeof(*type))) return ERROR_INVALID_PARAMETER_;
    if (len && !tt_mem_writable(len, sizeof(*len))) return ERROR_INVALID_PARAMETER_;
    DWORD cap = len ? *len : 0;
    DWORD t = 0, n = 0;
    LONG r = reg_query(k, name, &t, nullptr, &n);
    if (r) return r;
    std::vector<BYTE> raw;
    if ((r = tt_sized_read(n, ERROR_MORE_DATA_, [&](DWORD &size) { raw.assign((size_t)size + 2, 0); return reg_query(k, name, &t, raw.data(), &size); }))) return r;
    DWORD out_n = n, raw_n = n;
    if (t == REG_EXPAND_SZ_) {
        auto ees = SHL_API("kernel32", ExpandEnvironmentStringsW, DWORD, const WCHAR *, WCHAR *, DWORD);
        DWORD need = ees((const WCHAR *)raw.data(), nullptr, 0);
        std::vector<BYTE> exp((size_t)need * 2 + 2, 0);
        ees((const WCHAR *)raw.data(), (WCHAR *)exp.data(), need);
        DWORD exp_n = (DWORD)(slen((const WCHAR *)exp.data()) + 1) * 2;
        if (data && cap >= n && cap < exp_n) {
            if (tt_mem_writable(data, sizeof(WCHAR))) *(WCHAR *)data = 0;
            *len = exp_n > n ? exp_n : n;
            if (type) *type = REG_SZ_;
            return ERROR_MORE_DATA_;
        }
        out_n = exp_n > n ? exp_n : n;
        raw.swap(exp); n = exp_n; t = REG_SZ_;
    }
    if (type) *type = t;
    if (!len) return ERROR_SUCCESS;
    if (data) {
        if (cap < n || cap < raw_n) { *len = out_n; return ERROR_MORE_DATA_; }   /* the stored string is read first */
        if (n && !tt_mem_writable(data, n)) return ERROR_NOACCESS;
        if (n) memcpy(data, raw.data(), n);
    }
    *len = out_n;
    return ERROR_SUCCESS;
}
/* the ANSI version: strings converted to the ANSI code page with the same rules */
LONG query_value_a(HANDLE k, const WCHAR *name, DWORD *type, void *data, DWORD *len)
{
    if (data && !len) return ERROR_INVALID_PARAMETER_;
    if (type && !tt_mem_writable(type, sizeof(*type))) return ERROR_INVALID_PARAMETER_;
    if (len && !tt_mem_writable(len, sizeof(*len))) return ERROR_INVALID_PARAMETER_;
    DWORD cap = len ? *len : 0;
    DWORD t = 0, n = 0;
    LONG r = query_value(k, name, &t, nullptr, &n);
    if (r) return r;
    std::vector<BYTE> buf;
    if ((r = tt_sized_read(n, ERROR_MORE_DATA_, [&](DWORD &size) { buf.assign((size_t)size + 2, 0); return query_value(k, name, &t, buf.data(), &size); }))) return r;
    if (t == REG_SZ_ || t == REG_EXPAND_SZ_ || t == REG_MULTI_SZ_) {
        int need = tt_utf16_to_acp((const WCHAR *)buf.data(), (int)(n / 2), nullptr, 0);
        std::vector<BYTE> nb((size_t)need + 1, 0);
        tt_utf16_to_acp((const WCHAR *)buf.data(), (int)(n / 2), (char *)nb.data(), need);
        buf.swap(nb); n = (DWORD)need;
    }
    DWORD out_n = n;
    DWORD st = 0, sn = 0;   /* a REG_EXPAND_SZ: the same rules on the stored string's ANSI size */
    if (!reg_query(k, name, &st, nullptr, &sn) && st == REG_EXPAND_SZ_) {
        std::vector<BYTE> raw;
        tt_sized_read(sn, ERROR_MORE_DATA_, [&](DWORD &size) { raw.assign((size_t)size + 2, 0); return reg_query(k, name, &st, raw.data(), &size); });
        DWORD raw_a = (DWORD)tt_utf16_to_acp((const WCHAR *)raw.data(), -1, nullptr, 0);
        if (raw_a > out_n) out_n = raw_a;
        if (data && cap >= raw_a && cap < n) {
            if (tt_mem_writable(data, 1)) *(char *)data = 0;
            *len = out_n;
            if (type) *type = t;
            return ERROR_MORE_DATA_;
        }
    }
    if (type) *type = t;
    if (!len) return ERROR_SUCCESS;
    if (data) {
        if (cap < n) { *len = out_n; return ERROR_MORE_DATA_; }
        if (n && !tt_mem_writable(data, n)) return ERROR_NOACCESS;
        if (n) memcpy(data, buf.data(), n);
    }
    *len = out_n;
    return ERROR_SUCCESS;
}
LONG get_value(HANDLE k, const WCHAR *sub, const WCHAR *name, DWORD *type, void *data, DWORD *len, bool ansi)
{
    if (!k) return ERROR_INVALID_PARAMETER_;
    Key key;
    LONG r = reg_open(k, sub, KEY_READ_, &key.h);
    if (r) return r;
    return ansi ? query_value_a(key.h, name, type, data, len) : query_value(key.h, name, type, data, len);
}
/* SHDeleteKey: the subkey with everything below it (no subkey: everything below k) */
LONG delete_key(HANDLE k, const WCHAR *sub)
{
    Key key;
    LONG r = reg_open(k, sub, KEY_ALL_, &key.h);
    if (r) return r;
    bool some;
    r = tt_reg_delete_listable(k, (const char16_t *)sub, 0, &some, true);
    reg_close(key.h); key.h = nullptr;
    /* tried also when a subkey stayed: its answer is the result (Win11 26100, q1440.hkcr.SHDeleteKeyW.*) */
    return sub && *sub ? ADV(RegDeleteKeyW, LONG, HANDLE, const WCHAR *)(k, sub) : r;
}
LONG delete_empty_key(HANDLE k, const WCHAR *sub, bool orphan)
{
    Key key;
    LONG r = reg_open(k, sub, KEY_READ_, &key.h);
    if (r) return r;
    DWORD subs = 0, vals = 0;
    if ((r = reg_info(key.h, &subs, nullptr, &vals, nullptr, nullptr))) return r;
    if (orphan) {   /* SHDeleteOrphanKey: no subkeys and no default value */
        DWORD t, n = 0;
        if (subs || reg_query(key.h, nullptr, &t, nullptr, &n) == ERROR_SUCCESS) return ERROR_KEY_HAS_CHILDREN_;
    } else if (subs || vals) return ERROR_DIR_NOT_EMPTY_;
    reg_close(key.h); key.h = nullptr;
    return ADV(RegDeleteKeyW, LONG, HANDLE, const WCHAR *)(k, sub ? sub : (const WCHAR *)u"");
}
LONG copy_key(HANDLE src, HANDLE dst)
{
    std::vector<tt_reg_item> vals;
    std::vector<std::u16string> subs;
    LONG r = tt_reg_list_values(src, vals);
    if (!r) r = tt_reg_list_keys(src, subs);
    if (r) return r;
    for (const tt_reg_item &v : vals) if ((r = reg_set(dst, (const WCHAR *)v.name.c_str(), v.type, v.data.data(), (DWORD)v.data.size()))) return r;
    for (const std::u16string &name : subs) {
        const std::u16string sub = tt_reg_walk_name(name);
        Key s, d;
        if ((r = reg_create(dst, (const WCHAR *)sub.c_str(), &d.h))) return r;   /* before the source is opened (Win11 26100, q1440.nul.SHCopyKeyW.NUL_in_the_middle) */
        if ((r = reg_open(src, (const WCHAR *)sub.c_str(), KEY_READ_, &s.h))) return r;
        if ((r = copy_key(s.h, d.h))) return r;
    }
    return ERROR_SUCCESS;
}

/* SHGetShellKey: a root (SHKEY_Root_HKCU 1, SHKEY_Root_HKLM 2), a key below it and a subkey */
HANDLE shell_key(DWORD flags, const WCHAR *sub, BOOL create)
{
    static const char *const keys[] = { "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer", "Software\\Microsoft\\Windows\\Shell",
                                        "Software\\Microsoft\\Windows\\ShellNoRoam", "Software\\Classes" };
    static const char *const subs[] = { "", "\\LocalizedResourceName", "\\Handlers", "\\Associations", "\\Volatile", "\\MUICache", "\\FileExts" };
    HANDLE root = (flags & 0xF) == 1 ? HKCU_ : (flags & 0xF) == 2 ? HKLM_ : nullptr;
    DWORD ki = (flags >> 4) & 0xF, si = (flags >> 12) & 0xF;
    if (!root || ki > 3 || si > 6) return nullptr;
    wstr path;
    for (const char *c = keys[ki]; *c; c++) path += (WCHAR)*c;
    for (const char *c = subs[si]; *c; c++) path += (WCHAR)*c;
    if (sub) {
        std::u16string sub_s;
        if (!tt_read_guest_wstr(sub, sub_s)) return nullptr;
        if (!sub_s.empty()) { path += '\\'; path.append((const WCHAR *)sub_s.c_str(), sub_s.size()); }
    }
    HANDLE h = nullptr;
    if (create ? reg_create(root, path.c_str(), &h) : reg_open(root, path.c_str(), MAXIMUM_ALLOWED_, &h)) return nullptr;
    return h;
}
HRESULT hr_from(LONG e) { return e <= 0 ? (HRESULT)e : (HRESULT)(((DWORD)e & 0xFFFF) | 0x80070000u); }

/* the MIME database: HKCR\MIME\Database\Content Type\<type> */
wstr mime_key(const WCHAR *type)
{
    wstr k = (const WCHAR *)u"MIME\\Database\\Content Type\\";
    return k + type;
}
} // namespace

/* ------------------------------------------------------------------ exports */

static WINAPI LONG tt_SHGetValueW(HANDLE k, const WCHAR *sub, const WCHAR *v, DWORD *t, void *d, DWORD *n) { return get_value(k, sub, v, t, d, n, false); }
static WINAPI LONG tt_SHGetValueA(HANDLE k, const char *sub, const char *v, DWORD *t, void *d, DWORD *n)
{
    wstr s, vv;
    if (!safe_to_w(sub, s) || !safe_to_w(v, vv)) return ERROR_INVALID_PARAMETER_;
    return get_value(k, opt(s, sub), opt(vv, v), t, d, n, true);
}
/* SHGetValueGoodBoot: SHGetValue, except in a fail-safe boot (never here) */
static WINAPI LONG tt_SHGetValueGoodBootW(HANDLE k, const WCHAR *sub, const WCHAR *v, DWORD *t, void *d, DWORD *n) { return tt_SHGetValueW(k, sub, v, t, d, n); }
static WINAPI LONG tt_SHGetValueGoodBootA(HANDLE k, const char *sub, const char *v, DWORD *t, void *d, DWORD *n) { return tt_SHGetValueA(k, sub, v, t, d, n); }
static WINAPI LONG tt_SHQueryValueExW(HANDLE k, const WCHAR *name, DWORD *res, DWORD *t, void *d, DWORD *n) { (void)res; return query_value(k, name, t, d, n); }
static WINAPI LONG tt_SHQueryValueExA(HANDLE k, const char *name, DWORD *res, DWORD *t, void *d, DWORD *n)
{
    (void)res;
    wstr w;
    if (!safe_to_w(name, w)) return ERROR_INVALID_PARAMETER_;
    return query_value_a(k, opt(w, name), t, d, n);
}
/* SHSetValue: creates the subkey */
static WINAPI LONG tt_SHSetValueW(HANDLE k, const WCHAR *sub, const WCHAR *v, DWORD t, const void *d, DWORD n)
{
    std::u16string sub_s;
    if (sub && !tt_read_guest_wstr(sub, sub_s)) return ERROR_INVALID_PARAMETER_;
    Key key;
    LONG r = (sub && !sub_s.empty()) ? reg_create(k, (const WCHAR *)sub_s.c_str(), &key.h) : reg_open(k, nullptr, KEY_ALL_, &key.h);
    if (r) return r;
    return reg_set(key.h, v, t, d, n);
}
static WINAPI LONG tt_SHSetValueA(HANDLE k, const char *sub, const char *v, DWORD t, const void *d, DWORD n)
{
    wstr s, vv, data;
    if (!safe_to_w(sub, s) || !safe_to_w(v, vv)) return ERROR_INVALID_PARAMETER_;
    if (t == REG_MULTI_SZ_ && d) {   /* every string converted: RegSetValueExA does it */
        Key key;
        LONG r = (sub && !s.empty()) ? reg_create(k, s.c_str(), &key.h) : reg_open(k, nullptr, KEY_ALL_, &key.h);
        if (r) return r;
        return ADV(RegSetValueExA, LONG, HANDLE, const char *, DWORD, DWORD, const void *, DWORD)(key.h, v, 0, t, d, n);
    }
    if ((t == REG_SZ_ || t == REG_EXPAND_SZ_) && d) {   /* an ANSI string: stored as UTF-16 */
        size_t alen = 0;
        if (n && !tt_safe_strnlen(d, 1, n, &alen)) return ERROR_NOACCESS;
        std::string a((const char *)d, alen);
        data = to_w(a.c_str());
        return tt_SHSetValueW(k, opt(s, sub), opt(vv, v), t, data.c_str(), (DWORD)(data.size() + 1) * 2);
    }
    return tt_SHSetValueW(k, opt(s, sub), opt(vv, v), t, d, n);
}
static WINAPI LONG tt_SHDeleteKeyW(HANDLE k, const WCHAR *sub) { return delete_key(k, sub); }
static WINAPI LONG tt_SHDeleteKeyA(HANDLE k, const char *sub) { wstr s; if (!safe_to_w(sub, s)) return ERROR_INVALID_PARAMETER_; return delete_key(k, opt(s, sub)); }
static WINAPI LONG tt_SHDeleteEmptyKeyW(HANDLE k, const WCHAR *sub) { return delete_empty_key(k, sub, false); }
static WINAPI LONG tt_SHDeleteEmptyKeyA(HANDLE k, const char *sub) { wstr s; if (!safe_to_w(sub, s)) return ERROR_INVALID_PARAMETER_; return delete_empty_key(k, opt(s, sub), false); }
static WINAPI LONG tt_SHDeleteOrphanKeyW(HANDLE k, const WCHAR *sub) { return delete_empty_key(k, sub, true); }
static WINAPI LONG tt_SHDeleteOrphanKeyA(HANDLE k, const char *sub) { wstr s; if (!safe_to_w(sub, s)) return ERROR_INVALID_PARAMETER_; return delete_empty_key(k, opt(s, sub), true); }
static WINAPI LONG tt_SHDeleteValueW(HANDLE k, const WCHAR *sub, const WCHAR *v)
{
    Key key;
    LONG r = reg_open(k, sub, KEY_ALL_, &key.h);
    if (r) return r;
    return ADV(RegDeleteValueW, LONG, HANDLE, const WCHAR *)(key.h, v);
}
static WINAPI LONG tt_SHDeleteValueA(HANDLE k, const char *sub, const char *v) { wstr s, vv; if (!safe_to_w(sub, s) || !safe_to_w(v, vv)) return ERROR_INVALID_PARAMETER_; return tt_SHDeleteValueW(k, opt(s, sub), opt(vv, v)); }
static WINAPI LONG tt_SHCopyKeyW(HANDLE src, const WCHAR *sub, HANDLE dst, DWORD reserved)
{
    (void)reserved;
    if (!src) return ERROR_INVALID_PARAMETER_;
    Key s;
    LONG r = reg_open(src, sub, KEY_READ_, &s.h);
    if (r) return r;
    if (!dst) return ERROR_INVALID_PARAMETER_;
    return copy_key(s.h, dst);
}
static WINAPI LONG tt_SHCopyKeyA(HANDLE src, const char *sub, HANDLE dst, DWORD reserved) { wstr s; if (!safe_to_w(sub, s)) return ERROR_INVALID_PARAMETER_; return tt_SHCopyKeyW(src, opt(s, sub), dst, reserved); }
static WINAPI LONG tt_SHEnumKeyExW(HANDLE k, DWORD i, WCHAR *name, DWORD *len) { return reg_enum_key(k, i, name, len); }
static WINAPI LONG tt_SHEnumKeyExA(HANDLE k, DWORD i, char *name, DWORD *len)
{
    if (!name || !len) return ERROR_INVALID_PARAMETER_;
    /* RegEnumKeyExA's results: a buffer too small is ERROR_MORE_DATA with *len unchanged */
    return ADV(RegEnumKeyExA, LONG, HANDLE, DWORD, char *, DWORD *, DWORD *, char *, DWORD *, void *)(k, i, name, len, nullptr, nullptr, nullptr, nullptr);
}
static WINAPI LONG tt_SHEnumValueW(HANDLE k, DWORD i, WCHAR *name, DWORD *nlen, DWORD *t, void *d, DWORD *dlen)
{
    return reg_enum_value(k, i, name, nlen, t, (BYTE *)d, dlen);
}
static WINAPI LONG tt_SHEnumValueA(HANDLE k, DWORD i, char *name, DWORD *nlen, DWORD *t, void *d, DWORD *dlen)
{
    if (!k) return ERROR_INVALID_PARAMETER_;
    if ((name || nlen) && (!name || !nlen)) return ERROR_INVALID_PARAMETER_;
    if (nlen && !tt_mem_writable(nlen, sizeof(*nlen))) return ERROR_INVALID_PARAMETER_;
    if (t && !tt_mem_writable(t, sizeof(*t))) return ERROR_INVALID_PARAMETER_;
    if (dlen && !tt_mem_writable(dlen, sizeof(*dlen))) return ERROR_INVALID_PARAMETER_;
    DWORD ncap = nlen ? *nlen : 0;
    DWORD dcap = dlen ? *dlen : 0;
    std::vector<WCHAR> w(16384); DWORD n = 16384, type = 0, dn = 0;
    LONG r = reg_enum_value(k, i, w.data(), &n, &type, nullptr, &dn);
    if (r) return r;
    std::vector<BYTE> data;
    if ((r = tt_sized_read(dn, ERROR_MORE_DATA_, [&](DWORD &size) { data.assign((size_t)size + 2, 0); n = 16384; return reg_enum_value(k, i, w.data(), &n, &type, data.data(), &size); }))) return r;
    if (name && nlen) {
        std::string a = to_a(w.data());
        if (a.size() >= ncap) { *nlen = (DWORD)a.size() + 1; return ERROR_MORE_DATA_; }
        if (!tt_mem_writable(name, a.size() + 1)) return ERROR_NOACCESS;
        put(name, a.c_str(), a.size(), ncap);
        *nlen = (DWORD)a.size();
    }
    if (type == REG_SZ_ || type == REG_EXPAND_SZ_ || type == REG_MULTI_SZ_) {
        int need = tt_utf16_to_acp((const WCHAR *)data.data(), (int)(dn / 2), nullptr, 0);
        std::vector<BYTE> nb((size_t)need + 1, 0);
        tt_utf16_to_acp((const WCHAR *)data.data(), (int)(dn / 2), (char *)nb.data(), need);
        data.swap(nb); dn = (DWORD)need;
    }
    if (t) *t = type;
    if (dlen) {
        if (d && dcap < dn) { *dlen = dn; return ERROR_MORE_DATA_; }
        if (d && dn) {
            if (!tt_mem_writable(d, dn)) return ERROR_NOACCESS;
            memcpy(d, data.data(), dn);
        }
        *dlen = dn;
    }
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_SHQueryInfoKeyW(HANDLE k, DWORD *subs, DWORD *maxsub, DWORD *vals, DWORD *maxname) { return reg_info(k, subs, maxsub, vals, maxname, nullptr); }
static WINAPI LONG tt_SHQueryInfoKeyA(HANDLE k, DWORD *subs, DWORD *maxsub, DWORD *vals, DWORD *maxname) { return reg_info(k, subs, maxsub, vals, maxname, nullptr); }
/* SHRegGetValue: RegGetValue, but SRRF_RT_REG_EXPAND_SZ needs SRRF_NOEXPAND (the value would come
 * back expanded, as REG_SZ) */
static WINAPI LONG tt_SHRegGetValueW(HANDLE k, const WCHAR *sub, const WCHAR *v, DWORD flags, DWORD *t, void *d, DWORD *n)
{
    if (!k) return ERROR_INVALID_PARAMETER_;
    if ((flags & SRRF_RT_ANY) == SRRF_RT_REG_EXPAND_SZ && !(flags & SRRF_NOEXPAND)) return ERROR_INVALID_PARAMETER_;
    return ADV(RegGetValueW, LONG, HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *)(k, sub, v, flags, t, d, n);
}
static WINAPI LONG tt_SHRegGetValueA(HANDLE k, const char *sub, const char *v, DWORD flags, DWORD *t, void *d, DWORD *n)
{
    if (!k) return ERROR_INVALID_PARAMETER_;
    if ((flags & SRRF_RT_ANY) == SRRF_RT_REG_EXPAND_SZ && !(flags & SRRF_NOEXPAND)) return ERROR_INVALID_PARAMETER_;
    return ADV(RegGetValueA, LONG, HANDLE, const char *, const char *, DWORD, DWORD *, void *, DWORD *)(k, sub, v, flags, t, d, n);
}

static WINAPI HANDLE tt_SHGetShellKey(DWORD flags, const WCHAR *sub, BOOL create) { return shell_key(flags, sub, create); }
static WINAPI HRESULT tt_SKGetValueW(DWORD flags, const WCHAR *sub, const WCHAR *v, DWORD *t, void *d, DWORD *n)
{
    Key key; key.h = shell_key(flags, sub, FALSE);
    if (!key.h) return hr_from(ERROR_FILE_NOT_FOUND_);
    return hr_from(query_value(key.h, v, t, d, n));
}
static WINAPI HRESULT tt_SKSetValueW(DWORD flags, const WCHAR *sub, const WCHAR *v, DWORD t, const void *d, DWORD n)
{
    Key key; key.h = shell_key(flags, sub, TRUE);
    if (!key.h) return E_FAIL;
    return hr_from(reg_set(key.h, v, t, d, n));
}
static WINAPI HRESULT tt_SKDeleteValueW(DWORD flags, const WCHAR *sub, const WCHAR *v)
{
    Key key; key.h = shell_key(flags, sub, FALSE);
    if (!key.h) return hr_from(ERROR_FILE_NOT_FOUND_);
    return hr_from(ADV(RegDeleteValueW, LONG, HANDLE, const WCHAR *)(key.h, v));
}
/* SKAllocValueW: the value in LocalAlloc'd memory */
static WINAPI HRESULT tt_SKAllocValueW(DWORD flags, const WCHAR *sub, const WCHAR *v, DWORD *t, void **d, DWORD *n)
{
    if (!d || !tt_mem_writable(d, sizeof(*d))) return E_INVALIDARG;
    *d = nullptr;
    if (t && !tt_mem_writable(t, sizeof(*t))) return E_INVALIDARG;
    if (n && !tt_mem_writable(n, sizeof(*n))) return E_INVALIDARG;
    Key key; key.h = shell_key(flags, sub, FALSE);
    if (!key.h) return hr_from(ERROR_FILE_NOT_FOUND_);
    DWORD size = 0;
    LONG r = query_value(key.h, v, nullptr, nullptr, &size);
    if (r) return hr_from(r);
    void *buf = nullptr;
    r = tt_sized_read(size, ERROR_MORE_DATA_, [&](DWORD &len) {
        if (buf) tt_LocalFree(buf);
        return (buf = tt_local_alloc((size_t)len + 2, true)) ? query_value(key.h, v, t, buf, &len) : (LONG)ERROR_NOT_ENOUGH_MEMORY;
    });
    if (!buf) return E_OUTOFMEMORY;
    if (r) { tt_LocalFree(buf); return hr_from(r); }
    if ((n && !tt_poke_copy(n, &size, sizeof(size))) ||
        !tt_poke_copy(d, &buf, sizeof(buf))) {
        tt_LocalFree(buf);
        return E_POINTER;
    }
    return S_OK;
}

/* MIME helpers */
static WINAPI BOOL tt_GetMIMETypeSubKeyW(const WCHAR *type, WCHAR *buf, DWORD len)
{
    std::u16string type_s;
    if (!type || !buf || !tt_read_guest_wstr(type, type_s)) return FALSE;
    wstr k = mime_key((const WCHAR *)type_s.c_str());
    if (k.size() >= len) { if (len && tt_mem_writable(buf, sizeof(WCHAR))) *buf = 0; return FALSE; }
    if (!tt_probe_write_array(buf, k.size() + 1, sizeof(WCHAR))) return FALSE;
    put(buf, k.c_str(), k.size(), len);
    return TRUE;
}
static WINAPI BOOL tt_GetMIMETypeSubKeyA(const char *type, char *buf, DWORD len)
{
    wstr w;
    if (!type || !buf || !safe_to_w(type, w)) return FALSE;
    std::string k = to_a(mime_key(w.c_str()).c_str());
    if (k.size() >= len) { if (len && tt_mem_writable(buf, 1)) *buf = 0; return FALSE; }
    if (!tt_mem_writable(buf, k.size() + 1)) return FALSE;
    put(buf, k.c_str(), k.size(), len);
    return TRUE;
}
/* HKCR\.ext "Content Type" = type */
static WINAPI BOOL tt_RegisterMIMETypeForExtensionW(const WCHAR *ext, const WCHAR *type)
{
    std::u16string ext_s, type_s;
    if (!ext || !type || !tt_read_guest_wstr(ext, ext_s) || !tt_read_guest_wstr(type, type_s)) return FALSE;
    size_t chars = 0, bytes = 0;
    if (__builtin_add_overflow(type_s.size(), (size_t)1, &chars) ||
        __builtin_mul_overflow(chars, sizeof(WCHAR), &bytes) || bytes > UINT32_MAX)
        return FALSE;
    return tt_SHSetValueW(HKCR_, (const WCHAR *)ext_s.c_str(), (const WCHAR *)u"Content Type", REG_SZ_,
                          (const WCHAR *)type_s.c_str(), (DWORD)bytes) == ERROR_SUCCESS;
}
static WINAPI BOOL tt_RegisterMIMETypeForExtensionA(const char *ext, const char *type)
{
    wstr e, t;
    if (!ext || !type || !safe_to_w(ext, e) || !safe_to_w(type, t)) return FALSE;
    return tt_RegisterMIMETypeForExtensionW(e.c_str(), t.c_str());
}
static WINAPI BOOL tt_UnregisterMIMETypeForExtensionW(const WCHAR *ext)
{
    std::u16string ext_s;
    if (!ext || !tt_read_guest_wstr(ext, ext_s)) return FALSE;
    LONG r = tt_SHDeleteValueW(HKCR_, (const WCHAR *)ext_s.c_str(), (const WCHAR *)u"Content Type");
    return r == ERROR_SUCCESS || r == ERROR_FILE_NOT_FOUND_;
}
static WINAPI BOOL tt_UnregisterMIMETypeForExtensionA(const char *ext)
{
    wstr e;
    if (!ext || !safe_to_w(ext, e)) return FALSE;
    return tt_UnregisterMIMETypeForExtensionW(e.c_str());
}
/* HKCR\MIME\Database\Content Type\<type> "Extension" = .ext */
static WINAPI BOOL tt_RegisterExtensionForMIMETypeW(const WCHAR *ext, const WCHAR *type)
{
    std::u16string ext_s, type_s;
    if (!ext || !type || !tt_read_guest_wstr(ext, ext_s) || !tt_read_guest_wstr(type, type_s)) return FALSE;
    size_t chars = 0, bytes = 0;
    if (__builtin_add_overflow(ext_s.size(), (size_t)1, &chars) ||
        __builtin_mul_overflow(chars, sizeof(WCHAR), &bytes) || bytes > UINT32_MAX)
        return FALSE;
    wstr k = mime_key((const WCHAR *)type_s.c_str());
    return tt_SHSetValueW(HKCR_, k.c_str(), (const WCHAR *)u"Extension", REG_SZ_,
                          (const WCHAR *)ext_s.c_str(), (DWORD)bytes) == ERROR_SUCCESS;
}
static WINAPI BOOL tt_RegisterExtensionForMIMETypeA(const char *ext, const char *type)
{
    wstr e, t;
    if (!ext || !type || !safe_to_w(ext, e) || !safe_to_w(type, t)) return FALSE;
    return tt_RegisterExtensionForMIMETypeW(e.c_str(), t.c_str());
}
static WINAPI BOOL tt_UnregisterExtensionForMIMETypeW(const WCHAR *type)
{
    std::u16string type_s;
    if (!type || !tt_read_guest_wstr(type, type_s)) return FALSE;
    wstr k = mime_key((const WCHAR *)type_s.c_str());
    LONG r = tt_SHDeleteValueW(HKCR_, k.c_str(), (const WCHAR *)u"Extension");
    return r == ERROR_SUCCESS || r == ERROR_FILE_NOT_FOUND_;
}
static WINAPI BOOL tt_UnregisterExtensionForMIMETypeA(const char *type)
{
    wstr t;
    if (!type || !safe_to_w(type, t)) return FALSE;
    return tt_UnregisterExtensionForMIMETypeW(t.c_str());
}
/* MIME_GetExtension: the type's "Extension", with its leading '.' */
static bool mime_get_extension_w(const WCHAR *type_w, wstr &out)
{
    out.clear();
    wstr k = mime_key(type_w);
    DWORD n = 0;
    if (get_value(HKCR_, k.c_str(), (const WCHAR *)u"Extension", nullptr, nullptr, &n, false)) return false;
    std::vector<WCHAR> buf;
    if (tt_sized_read(n, ERROR_MORE_DATA_, [&](DWORD &size) -> LONG {
            size_t chars = (size_t)(size / sizeof(WCHAR)) + 2u;
            if (!tt::try_vec_grow(buf, chars)) return ERROR_OUTOFMEMORY_;
            buf.assign(chars, 0);
            return get_value(HKCR_, k.c_str(), (const WCHAR *)u"Extension", nullptr, buf.data(), &size, false);
        })) return false;
    size_t wlen = (size_t)(n / sizeof(WCHAR));
    if (wlen >= buf.size()) wlen = buf.size() - 1u;
    buf[wlen] = 0;
    wstr v(buf.data());
    out = (!v.empty() && v[0] == '.') ? std::move(v) : wstr((const WCHAR *)u".") + v;
    return out.size() >= 2;
}
static WINAPI BOOL tt_MIME_GetExtensionW(const WCHAR *type, WCHAR *ext, int len)
{
    std::u16string type_s;
    if (!type || !ext || len < 2 || !tt_mem_writable(ext, sizeof(WCHAR))) return FALSE;
    *ext = 0;
    if (!tt_read_guest_wstr(type, type_s)) return FALSE;
    wstr e;
    if (!mime_get_extension_w((const WCHAR *)type_s.c_str(), e)) return FALSE;
    if (e.size() >= (size_t)len) return FALSE;
    if (!tt_probe_write_array(ext, e.size() + 1, sizeof(WCHAR))) return FALSE;
    put(ext, e.c_str(), e.size(), (size_t)len);
    return TRUE;
}
static WINAPI BOOL tt_MIME_GetExtensionA(const char *type, char *ext, int len)
{
    wstr t;
    if (!type || !ext || len < 2 || !tt_mem_writable(ext, 1)) return FALSE;
    *ext = 0;
    if (!safe_to_w(type, t)) return FALSE;
    wstr w;
    if (!mime_get_extension_w(t.c_str(), w)) return FALSE;
    std::string a = to_a(w.c_str());
    if (a.size() >= (size_t)len || !tt_mem_writable(ext, a.size() + 1)) return FALSE;
    put(ext, a.c_str(), a.size(), (size_t)len);
    return TRUE;
}

TT_EXPORTS("shlwapi", shlwapi_reg,
    TT_X(SHGetValueA), TT_X(SHGetValueW), TT_X(SHGetValueGoodBootA), TT_X(SHGetValueGoodBootW),
    TT_X(SHQueryValueExA), TT_X(SHQueryValueExW), TT_X(SHSetValueA), TT_X(SHSetValueW),
    TT_X(SHDeleteKeyA), TT_X(SHDeleteKeyW), TT_X(SHDeleteEmptyKeyA), TT_X(SHDeleteEmptyKeyW),
    TT_X(SHDeleteOrphanKeyA), TT_X(SHDeleteOrphanKeyW), TT_X(SHDeleteValueA), TT_X(SHDeleteValueW),
    TT_X(SHCopyKeyA), TT_X(SHCopyKeyW), TT_X(SHEnumKeyExA), TT_X(SHEnumKeyExW),
    TT_X(SHEnumValueA), TT_X(SHEnumValueW), TT_X(SHQueryInfoKeyA), TT_X(SHQueryInfoKeyW),
    TT_X(SHRegGetValueA), TT_X(SHRegGetValueW),
    TT_X(SHGetShellKey), TT_X(SKGetValueW), TT_X(SKSetValueW), TT_X(SKDeleteValueW), TT_X(SKAllocValueW),
    TT_X(GetMIMETypeSubKeyA), TT_X(GetMIMETypeSubKeyW),
    TT_X(RegisterMIMETypeForExtensionA), TT_X(RegisterMIMETypeForExtensionW),
    TT_X(UnregisterMIMETypeForExtensionA), TT_X(UnregisterMIMETypeForExtensionW),
    TT_X(RegisterExtensionForMIMETypeA), TT_X(RegisterExtensionForMIMETypeW),
    TT_X(UnregisterExtensionForMIMETypeA), TT_X(UnregisterExtensionForMIMETypeW),
    TT_X(MIME_GetExtensionA), TT_X(MIME_GetExtensionW))
