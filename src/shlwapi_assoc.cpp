/*
 * shlwapi file associations: AssocCreate and the QueryAssociations object (IQueryAssociations),
 * AssocQueryString(ByKey)A/W, AssocQueryKeyA/W, AssocIsDangerous, AssocGetPerceivedType.
 * Everything is read from HKEY_CLASSES_ROOT the way Windows lays it out:
 *   HKCR\.ext (default: the ProgID; "Content Type", "PerceivedType", ShellEx, ShellNew)
 *   HKCR\<ProgID> (default: the friendly document name; FriendlyTypeName, DefaultIcon, EditFlags,
 *     shell\<verb>\command, shell\<verb>\ddeexec, Application\ApplicationName ...)
 *   HKCR\CLSID\{...}\ProgID, HKCR\Applications\<exe> (FriendlyAppName), HKCR\* and HKCR\Folder.
 * Titania does not seed HKCR with Windows' default associations, so a type nothing registered has
 * no association (HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION)), as on a Windows without that handler.
 */
#include "shlwapi_int.h"
#include "util/com_alloc.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/sized_read.h"
#include "util/try_alloc.h"
#include <new>
#include <vector>

extern "C" WINAPI void tt_RaiseException(DWORD code, DWORD flags, DWORD n, const ULONG_PTR *args);

using namespace shl;

namespace {
constexpr HRESULT E_NO_ASSOC = (HRESULT)0x80070483;        /* HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION) */
constexpr HRESULT E_NOT_FOUND_FILE = (HRESULT)0x80070002;  /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
constexpr HRESULT CO_E_APPNOTFOUND_ = (HRESULT)0x800401F5;
constexpr HRESULT CLASS_E_CLASSNOTAVAILABLE_ = (HRESULT)0x80040111;
constexpr DWORD KEY_READ_ = 0x20019;
constexpr DWORD ASSOCF_INIT_BYEXENAME = 2, ASSOCF_INIT_DEFAULTTOSTAR = 4, ASSOCF_INIT_DEFAULTTOFOLDER = 8, ASSOCF_NOTRUNCATE = 0x20,
                ASSOCF_VERIFY = 0x40, ASSOCF_INIT_IGNOREUNKNOWN = 0x400;
enum { STR_COMMAND = 1, STR_EXECUTABLE, STR_FRIENDLYDOCNAME, STR_FRIENDLYAPPNAME, STR_NOOPEN, STR_SHELLNEWVALUE, STR_DDECOMMAND,
       STR_DDEIFEXEC, STR_DDEAPPLICATION, STR_DDETOPIC, STR_INFOTIP, STR_QUICKTIP, STR_TILEINFO, STR_CONTENTTYPE, STR_DEFAULTICON,
       STR_SHELLEXTENSION, STR_DROPTARGET, STR_DELEGATEEXECUTE, STR_SUPPORTED_URI_PROTOCOLS, STR_PROGID, STR_APPID, STR_APPPUBLISHER,
       STR_APPICONREFERENCE, STR_MAX };
enum { KEY_SHELLEXECCLASS = 1, KEY_APP, KEY_CLASS, KEY_BASECLASS };
enum { DATA_MSIDESCRIPTOR = 1, DATA_NOACTIVATEHANDLER, DATA_QUERYCLASSSTORE, DATA_HASPERUSERASSOC, DATA_EDITFLAGS, DATA_VALUE };
const HANDLE HKCR = (HANDLE)(ULONG_PTR)0x80000000;
const HANDLE HKCU = (HANDLE)(ULONG_PTR)0x80000001;
constexpr HRESULT E_UNEXPECTED_ = (HRESULT)0x8000FFFF;
inline bool FAILED(HRESULT h) { return h < 0; }
inline bool SUCCEEDED(HRESULT h) { return h >= 0; }
template <class C> std::basic_string<C> L(const char *s) { std::basic_string<C> r; for (; *s; s++) r += (C)*s; return r; }

const GUID CLSID_QueryAssociations_ = { 0xa07034fd, 0x6caa, 0x4954, { 0xac, 0x3f, 0x97, 0xa2, 0x72, 0x16, 0xf9, 0x8a } };
const GUID IID_IQueryAssociations_ = { 0xc46ca590, 0x3c3f, 0x11d2, { 0xbe, 0xe6, 0x00, 0x00, 0xf8, 0x05, 0xca, 0x57 } };

#define ADV(name, ret, ...) SHL_API("advapi32", name, ret, __VA_ARGS__)
HANDLE open_key(HANDLE parent, const WCHAR *sub)
{
    HANDLE k = nullptr;
    if (!parent || ADV(RegOpenKeyExW, LONG, HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *)(parent, sub, 0, KEY_READ_, &k)) return nullptr;
    return k;
}
HANDLE open_key(HANDLE parent, const char *sub) { wstr w; for (; *sub; sub++) w += (WCHAR)*sub; return open_key(parent, w.c_str()); }
void close_key(HANDLE k) { if (k) ADV(RegCloseKey, LONG, HANDLE)(k); }
/* a value's raw bytes; false if it is missing */
bool raw_value(HANDLE k, const WCHAR *name, DWORD *type, std::vector<BYTE> &out)
{
    if (!k) return false;
    auto q = ADV(RegQueryValueExW, LONG, HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    DWORD n = 0;
    if (q(k, name, nullptr, type, nullptr, &n)) return false;
    if (n && tt_sized_read(n, ERROR_MORE_DATA, [&](DWORD &len) { out.resize(len); return q(k, name, nullptr, type, out.data(), &len); })) return false;
    out.resize(n);
    return true;
}
/* a string value (REG_EXPAND_SZ expanded); false if missing, not a string or empty */
bool str_value(HANDLE k, const WCHAR *name, wstr &out)
{
    DWORD t = 0;
    std::vector<BYTE> b;
    if (!raw_value(k, name, &t, b) || (t != 1 /* REG_SZ */ && t != 2 /* REG_EXPAND_SZ */)) return false;
    out.assign((const WCHAR *)b.data(), b.size() / sizeof(WCHAR));
    /* the string ends at its first NUL, so the returned length is what callers see (review L2; bug:
     * "a.exe\0hidden" came back 12 long) */
    size_t nul = out.find((WCHAR)0);
    if (nul != wstr::npos) out.resize(nul);
    if (t == 2) {
        auto exp = SHL_API("kernel32", ExpandEnvironmentStringsW, DWORD, const WCHAR *, WCHAR *, DWORD);
        DWORD n = exp(out.c_str(), nullptr, 0);
        if (n) { wstr e(n, 0); exp(out.c_str(), &e[0], n); while (!e.empty() && !e.back()) e.pop_back(); out.swap(e); }
    }
    return !out.empty();
}
bool str_value(HANDLE k, const char *name, wstr &out) { wstr w; for (; *name; name++) w += (WCHAR)*name; return str_value(k, w.c_str(), out); }
bool str_value_at(HANDLE k, const char *sub, const WCHAR *name, wstr &out)
{
    HANDLE s = open_key(k, sub);
    bool r = str_value(s, name, out);
    close_key(s);
    return r;
}

/* the string out-convention: no buffer -> S_FALSE and the size with the NUL; too small -> E_POINTER
 * and the size (ASSOCF_NOTRUNCATE: nothing written; else the string truncated, NUL-terminated);
 * success -> S_OK and the size with the NUL */
static bool poke_str_w(WCHAR *out, const WCHAR *src, size_t n, size_t cap)
{
    if (!cap) return true;
    size_t copy = n < cap ? n : cap - 1;
    WCHAR nul = 0;
    return (!copy || tt_poke_copy(out, src, copy * sizeof(WCHAR))) &&
           tt_poke_copy(out + copy, &nul, sizeof(nul));
}
static bool poke_str_a(char *out, const char *src, size_t n, size_t cap)
{
    if (!cap) return true;
    size_t copy = n < cap ? n : cap - 1;
    char nul = 0;
    return (!copy || tt_poke_copy(out, src, copy)) &&
           tt_poke_copy(out + copy, &nul, 1);
}
HRESULT return_string(DWORD flags, const wstr &s, WCHAR *out, DWORD *len, DWORD cap)
{
    DWORD need = (DWORD)s.size() + 1;
    if (!out) { return tt_poke_copy(len, &need, sizeof(need)) ? S_FALSE : E_POINTER; }
    if (cap == 0) { return tt_poke_copy(len, &need, sizeof(need)) ? E_INVALIDARG : E_POINTER; }
    if (cap < need) {
        if (flags & ASSOCF_NOTRUNCATE) {
            WCHAR nul = 0;
            if (!tt_poke_copy(out, &nul, sizeof(nul))) return E_POINTER;
        } else {
            if (!tt_probe_write_array(out, cap, sizeof(WCHAR)) || !poke_str_w(out, s.c_str(), s.size(), cap))
                return E_POINTER;
        }
        if (!tt_poke_copy(len, &need, sizeof(need))) return E_POINTER;
        return (flags & ASSOCF_NOTRUNCATE) ? E_POINTER : (HRESULT)0x8007007A /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */;
    }
    if (!tt_probe_write_array(out, need, sizeof(WCHAR)) || !poke_str_w(out, s.c_str(), s.size(), need) ||
        !tt_poke_copy(len, &need, sizeof(need)))
        return E_POINTER;
    return S_OK;
}
HRESULT return_data(const std::vector<BYTE> &d, void *out, DWORD *len)
{
    DWORD cap = 0;
    if (!len || !tt_mem_writable(len, sizeof(*len)) || !tt_peek_copy(&cap, len, sizeof(cap))) return E_POINTER;
    DWORD need = (DWORD)d.size();
    if (!out) { return tt_poke_copy(len, &need, sizeof(need)) ? S_FALSE : E_POINTER; }
    if (cap < d.size()) { (void)tt_poke_copy(len, &need, sizeof(need)); return E_POINTER; }
    if (!d.empty() && !tt_poke_copy(out, d.data(), d.size())) return E_POINTER;
    return tt_poke_copy(len, &need, sizeof(need)) ? S_OK : E_POINTER;
}

} // namespace

namespace tt_shlwapi_assoc_com {
struct IQueryAssociations_ : tt::IUnknown {
    virtual HRESULT WINAPI Init(DWORD flags, const WCHAR *assoc, HANDLE progid, HWND hwnd) = 0;
    virtual HRESULT WINAPI GetString(DWORD flags, int str, const WCHAR *extra, WCHAR *out, DWORD *len) = 0;
    virtual HRESULT WINAPI GetKey(DWORD flags, int key, const WCHAR *extra, HANDLE *out) = 0;
    virtual HRESULT WINAPI GetData(DWORD flags, int data, const WCHAR *extra, void *out, DWORD *len) = 0;
    virtual HRESULT WINAPI GetEnum(DWORD flags, int what, const WCHAR *extra, const GUID &iid, void **out) = 0;
};
} // namespace tt_shlwapi_assoc_com

namespace {
using tt_shlwapi_assoc_com::IQueryAssociations_;

struct QueryAssociations final : tt::Com<QueryAssociations, IQueryAssociations_> {
    HANDLE source = nullptr;   /* the key the association was named by (.ext, ProgID, CLSID, application) */
    HANDLE progid = nullptr;   /* the ProgID key (may be source itself) */
    wstr source_name;
    wstr progid_name;
    wstr exe_name;             /* ASSOCF_INIT_BYEXENAME: the application's file name */
    wstr ext;                  /* the extension the association was named by */
    bool inited = false;       /* a successful Init happened: GetString reads state Windows only has after one */
    bool named = false;        /* the key the type was named by exists (not only a fallback class) */
    bool from_api = false;     /* used by AssocQueryString*, not handed out as an object */

    ~QueryAssociations() { reset(); }
    void reset()
    {
        if (progid != source) close_key(progid);
        close_key(source);
        source = progid = nullptr;
        source_name.clear(); progid_name.clear(); exe_name.clear(); ext.clear();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IQueryAssociations_ }); }

    HRESULT WINAPI Init(DWORD flags, const WCHAR *assoc, HANDLE key, HWND) override
    {
        /* invalid arguments keep what an earlier Init set up (Win11 26100); "" names nothing */
        std::u16string assoc_s;
        if (assoc) {
            bool oom = false;
            if (!tt_peek_guest_wstr(assoc, assoc_s, false, &oom))
                return oom ? E_OUTOFMEMORY : E_INVALIDARG;
            if (assoc_s.empty()) return E_INVALIDARG;
            assoc = (const WCHAR *)assoc_s.c_str();
        } else if (!key) {
            return E_INVALIDARG;
        }
        reset();
        inited = true;
        auto try_set = [](wstr &dst, const WCHAR *src, size_t n) -> bool {
            dst.clear();
            if (!tt::try_str_reserve(dst, n)) return false;
            if (n) dst.assign(src, n);
            return true;
        };
        auto try_join = [](wstr &dst, const WCHAR *pre, size_t pn, const WCHAR *src, size_t sn) -> bool {
            size_t need = 0;
            dst.clear();
            if (!tt::checked_add(pn, sn, &need) || !tt::try_str_reserve(dst, need)) return false;
            if (pn) dst.assign(pre, pn);
            if (sn) dst.append(src, sn);
            return true;
        };
        auto oom_fail = [&]() -> HRESULT { reset(); return E_OUTOFMEMORY; };
        if (assoc) {
            size_t alen = assoc_s.size();
            if (flags & ASSOCF_INIT_BYEXENAME) {
                /* "notepad.exe" or a path to it: HKCR\Applications\<file name> */
                const WCHAR *n = assoc;
                for (const WCHAR *p = assoc; *p; p++) if (*p == '\\' || *p == '/' || *p == ':') n = p + 1;
                size_t nlen = alen - (size_t)(n - assoc);
                if (!try_set(exe_name, n, nlen)) return oom_fail();
                static const WCHAR kApps[] = { 'A','p','p','l','i','c','a','t','i','o','n','s','\\',0 };
                wstr sub;
                if (!try_join(sub, kApps, 13u, exe_name.c_str(), exe_name.size())) return oom_fail();
                source = progid = open_key(HKCR, sub.c_str());
                if (progid) {
                    if (!try_set(source_name, sub.c_str(), sub.size()) ||
                        !try_set(progid_name, sub.c_str(), sub.size()))
                        return oom_fail();
                }
            } else {
                /* a CLSID lives at HKCR\CLSID\{guid} (review L3; Wine and before: HKCR\{guid}, which Windows
                 * does not have) */
                if (assoc[0] == '{') {
                    static const WCHAR kClsid[] = { 'C','L','S','I','D','\\',0 };
                    wstr sub;
                    if (!try_join(sub, kClsid, 6u, assoc, alen)) return oom_fail();
                    source = open_key(HKCR, sub.c_str());
                    if (source && !try_set(source_name, sub.c_str(), sub.size())) return oom_fail();
                } else {
                    source = open_key(HKCR, assoc);
                    if (source && !try_set(source_name, assoc, alen)) return oom_fail();
                }
                if (source && assoc[0] != '.' && assoc[0] != '{') {
                    progid = source;
                    if (!try_set(progid_name, assoc, alen)) return oom_fail();
                } else if (source) {
                    /* an extension names its ProgID in its default value, a CLSID in its ProgID subkey */
                    wstr name;
                    bool have = assoc[0] == '.' ? str_value(source, (const WCHAR *)nullptr, name) : str_value_at(source, "ProgID", nullptr, name);
                    if (have && (progid = open_key(HKCR, name.c_str()))) {
                        if (!try_set(progid_name, name.c_str(), name.size())) return oom_fail();
                    }
                }
            }
            named = source != nullptr;
            /* the fallbacks for a type nothing registered */
            if (!source && flags & ASSOCF_INIT_DEFAULTTOSTAR) { source = progid = open_key(HKCR, "*"); progid_name = L<WCHAR>("*"); }
            if (!source && flags & ASSOCF_INIT_DEFAULTTOFOLDER) { source = progid = open_key(HKCR, "Folder"); progid_name = L<WCHAR>("Folder"); }
            /* an extension no class handles is Unknown's (Windows: OpenWith.exe), its own shell\ verbs first */
            if (assoc[0] == '.' && !(flags & ASSOCF_INIT_BYEXENAME)) {
                if (!try_set(ext, assoc, alen)) return oom_fail();
                if (!(flags & ASSOCF_INIT_IGNOREUNKNOWN)) {
                    HANDLE sh = source && !progid ? open_key(source, "shell") : nullptr;
                    if (!progid && !sh && (progid = open_key(HKCR, "Unknown")) && !source) source = progid;
                    close_key(sh);
                }
            }
            return S_OK;   /* an unknown type is not an error until something is asked for (Windows) */
        }
        source = progid = open_key(key, (const WCHAR *)nullptr);
        named = source != nullptr;
        return S_OK;
    }

    /* the keys values are looked up in: the ProgID first, then the key the type was named by */
    bool find_str(const WCHAR *name, wstr &out) const { return str_value(progid, name, out) || (source != progid && str_value(source, name, out)); }
    bool find_str(const char *name, wstr &out) const { wstr w; for (; *name; name++) w += (WCHAR)*name; return find_str(w.c_str(), out); }
    /* shell\: the ProgID's, else the extension's own */
    HANDLE shell_key() const
    {
        HANDLE s = open_key(progid, "shell");
        if (!s && source != progid) s = open_key(source, "shell");
        return s;
    }
    /* the verb's key: the one asked for, else the default verb (the shell key's default value, a
     * comma-separated list whose first existing entry wins), else "open", else the first verb */
    HRESULT verb_key(const WCHAR *verb, HANDLE *out) const
    {
        *out = nullptr;
        HANDLE shell = shell_key();
        if (!shell) return E_NO_ASSOC;
        HANDLE v = nullptr;
        if (verb) v = open_key(shell, verb);
        else {
            wstr def;
            if (str_value(shell, (const WCHAR *)nullptr, def)) {
                size_t i = 0;
                while (!v && i <= def.size()) {
                    size_t j = def.find(',', i);
                    if (j == wstr::npos) j = def.size();
                    size_t s = i, e = j;
                    while (s < e && def[s] == ' ') s++;
                    while (e > s && def[e - 1] == ' ') e--;
                    if (s < e) {
                        wstr one = def.substr(s, e - s);
                        v = open_key(shell, one.c_str());
                    }
                    i = j + 1;
                }
            }
            if (!v) v = open_key(shell, "open");
            if (!v) {
                WCHAR name[256]; DWORD n = 256;
                if (!ADV(RegEnumKeyExW, LONG, HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, void *)(shell, 0, name, &n, nullptr, nullptr, nullptr, nullptr))
                    v = open_key(shell, name);
            }
        }
        close_key(shell);
        if (!v) return E_NO_ASSOC;
        *out = v;
        return S_OK;
    }
    HRESULT verb_str(const WCHAR *verb, const char *sub, const WCHAR *name, wstr &out) const
    {
        HANDLE v;
        HRESULT hr = verb_key(verb, &v);
        if (FAILED(hr)) return hr;
        bool ok = sub ? str_value_at(v, sub, name, out) : str_value(v, name, out);
        close_key(v);
        return ok ? S_OK : E_NOT_FOUND_FILE;
    }
    HRESULT command(const WCHAR *verb, wstr &out) const { return verb_str(verb, "command", nullptr, out); }
    /* the program of a command line: the quoted part, else the longest prefix ending before a space
     * that names an existing file (C:\Program Files\x.exe unquoted), else the first word */
    HRESULT executable(DWORD flags, const WCHAR *verb, wstr &out) const
    {
        wstr cmd;
        HRESULT hr = command(verb, cmd);
        if (FAILED(hr)) return hr;
        auto search = [](const wstr &f, wstr &full) {
            WCHAR buf[MAXP * 4];
            DWORD n = SHL_API("kernel32", SearchPathW, DWORD, const WCHAR *, const WCHAR *, const WCHAR *, DWORD, WCHAR *, WCHAR **)(
                nullptr, f.c_str(), nullptr, MAXP * 4, buf, nullptr);
            if (!n || n >= MAXP * 4) return false;
            full.assign(buf, n);
            return true;
        };
        wstr first, full;
        if (cmd[0] == '"') {
            size_t e = cmd.find('"', 1);
            first = cmd.substr(1, e == wstr::npos ? wstr::npos : e - 1);
            if (search(first, full)) { out = full; return S_OK; }
        } else {
            size_t sp = cmd.find(' ');
            first = cmd.substr(0, sp);
            for (size_t p = sp; p != wstr::npos; p = cmd.find(' ', p + 1))
                if (search(cmd.substr(0, p), full)) { out = full; return S_OK; }
            if (search(cmd, full)) { out = full; return S_OK; }
        }
        if (first == L<WCHAR>("%1") && !(flags & ASSOCF_VERIFY)) { out = first; return S_OK; }
        return CO_E_APPNOTFOUND_;
    }
    /* FileDescription from the program's version resource */
    static bool file_description(const wstr &path, wstr &out)
    {
        DWORD h = 0;
        DWORD n = SHL_API("version", GetFileVersionInfoSizeW, DWORD, const WCHAR *, DWORD *)(path.c_str(), &h);
        if (!n) return false;
        std::vector<BYTE> vi(n);
        if (!SHL_API("version", GetFileVersionInfoW, BOOL, const WCHAR *, DWORD, DWORD, void *)(path.c_str(), 0, n, vi.data())) return false;
        auto query = SHL_API("version", VerQueryValueW, BOOL, const void *, const WCHAR *, void **, UINT *);
        WORD *tr = nullptr; UINT trn = 0;
        if (!query(vi.data(), (const WCHAR *)u"\\VarFileInfo\\Translation", (void **)&tr, &trn)) return false;
        for (UINT i = 0; i + 4 <= trn; i += 4) {
            char sub[64];
            snprintf(sub, sizeof sub, "\\StringFileInfo\\%04x%04x\\FileDescription", tr[i / 2], tr[i / 2 + 1]);
            wstr w; for (const char *c = sub; *c; c++) w += (WCHAR)*c;
            WCHAR *d = nullptr; UINT dn = 0;
            if (query(vi.data(), w.c_str(), (void **)&d, &dn) && d && *d) {
                /* bounded by the reported length, not by a NUL the block may lack (review L4) */
                out.assign(d, dn);
                size_t nul = out.find((WCHAR)0);
                if (nul != wstr::npos) out.resize(nul);
                return !out.empty();
            }
        }
        return false;
    }

    HRESULT WINAPI GetString(DWORD flags, int str, const WCHAR *extra, WCHAR *out, DWORD *len) override
    {
        /* Win11 26100 dereferences the state an Init sets up: before one, it faults */
        if (!inited) { ULONG_PTR info[2] = { 0, 0 }; tt_RaiseException(0xC0000005u, 0, 2, info); return E_UNEXPECTED_; }
        if (!len) return E_INVALIDARG;
        if (!tt_mem_writable(len, sizeof(*len))) return E_POINTER;
        if (str < STR_COMMAND || str >= STR_MAX) return E_INVALIDARG;
        std::u16string extra_s;
        if (extra) {
            if (!tt_read_guest_wstr(extra, extra_s)) return E_INVALIDARG;
            extra = (const WCHAR *)extra_s.c_str();
        }
        DWORD cap = *len;
        if (out && cap > 0 && tt_mem_writable(out, sizeof(WCHAR))) out[0] = 0;
        if (!source && !progid) return E_NO_ASSOC;
        wstr r;
        HRESULT hr = S_OK;
        switch (str) {
        case STR_COMMAND: hr = command(extra, r); break;
        case STR_EXECUTABLE: hr = executable(flags, extra, r); break;
        case STR_FRIENDLYDOCNAME:
            /* FriendlyTypeName ("@dll,-id" strings resolved), else the ProgID's default value */
            if (find_str("FriendlyTypeName", r) && r[0] == '@') {
                WCHAR buf[MAXP];
                if (SHL_API("shlwapi", SHLoadIndirectString, HRESULT, const WCHAR *, WCHAR *, UINT, void **)(r.c_str(), buf, MAXP, nullptr) == S_OK) r = buf;
                else r.clear();
            }
            if (r.empty() && !str_value(progid, (const WCHAR *)nullptr, r)) {
                /* a type without a name: "EXT File", as Explorer shows it, through AssocQueryString only; the object
                 * has no name for it (Win11 26100: HRESULT_FROM_WIN32(ERROR_NOT_FOUND)) */
                if (ext.size() < 2) hr = E_NO_ASSOC;
                else if (!from_api) hr = (HRESULT)0x80070490;
                else {
                    r = ext.substr(1);
                    SHL_API("user32", CharUpperBuffW, DWORD, WCHAR *, DWORD)(r.data(), (DWORD)r.size());
                    r += L<WCHAR>(" File");
                }
            }
            break;
        case STR_FRIENDLYAPPNAME: {
            /* Applications\<exe>\FriendlyAppName, else the program's FileDescription, else its file name */
            wstr exe;
            if (!exe_name.empty()) exe = exe_name;
            else if (FAILED(hr = executable(flags, extra, exe))) break;
            const WCHAR *base = exe.c_str();
            for (const WCHAR *p = base; *p; p++) if (*p == '\\' || *p == '/') base = p + 1;
            wstr app = L<WCHAR>("Applications\\") + base;
            HANDLE a = open_key(HKCR, app.c_str());
            bool have = str_value(a, "FriendlyAppName", r);
            close_key(a);
            if (have) {
                if (r[0] == '@') {
                    WCHAR buf[MAXP];
                    if (SHL_API("shlwapi", SHLoadIndirectString, HRESULT, const WCHAR *, WCHAR *, UINT, void **)(r.c_str(), buf, MAXP, nullptr) == S_OK) r = buf;
                    else have = false;
                }
            }
            if (!have && !file_description(exe, r)) {
                r = base;
                size_t dot = r.rfind('.');
                if (dot != wstr::npos && dot) r.resize(dot);
            }
            break;
        }
        case STR_NOOPEN: if (!find_str("NoOpen", r)) hr = E_NO_ASSOC; break;
        case STR_SHELLNEWVALUE: {
            /* the ShellNew key of the extension (or of its ProgID subkey): the first of its creation values */
            HANDLE sn = open_key(source, "ShellNew");
            if (!sn && !progid_name.empty() && source != progid) { wstr p = progid_name + L<WCHAR>("\\ShellNew"); sn = open_key(source, p.c_str()); }
            hr = E_NO_ASSOC;
            static const char *const names[] = { "Command", "Data", "FileName", "NullFile", "ItemName" };
            for (const char *n : names) {
                std::vector<BYTE> d; DWORD t; wstr w; for (const char *c = n; *c; c++) w += (WCHAR)*c;
                if (raw_value(sn, w.c_str(), &t, d)) { r = w; hr = S_OK; break; }
            }
            close_key(sn);
            break;
        }
        case STR_DDECOMMAND: hr = verb_str(extra, "ddeexec", nullptr, r); break;
        case STR_DDEIFEXEC: {
            HANDLE v; if (FAILED(hr = verb_key(extra, &v))) break;
            HANDLE d = open_key(v, "ddeexec");
            if (!d) hr = E_NOT_FOUND_FILE;
            else if (!str_value_at(d, "ifexec", nullptr, r)) hr = E_NOT_FOUND_FILE;
            close_key(d); close_key(v);
            break;
        }
        case STR_DDEAPPLICATION: case STR_DDETOPIC: {
            HANDLE v; if (FAILED(hr = verb_key(extra, &v))) break;
            HANDLE d = open_key(v, "ddeexec");
            if (!d) hr = E_NOT_FOUND_FILE;
            else if (!str_value_at(d, str == STR_DDETOPIC ? "topic" : "application", nullptr, r)) {
                /* the defaults: topic "System", application the program's name without extension */
                if (str == STR_DDETOPIC) r = L<WCHAR>("System");
                else if (SUCCEEDED(hr = executable(flags, extra, r))) {
                    const WCHAR *b = r.c_str();
                    for (const WCHAR *p = b; *p; p++) if (*p == '\\' || *p == '/') b = p + 1;
                    wstr n = b; size_t dot = n.rfind('.'); if (dot != wstr::npos && dot) n.resize(dot);
                    r = n;
                }
            }
            close_key(d); close_key(v);
            break;
        }
        case STR_INFOTIP: if (!find_str("InfoTip", r)) hr = E_NO_ASSOC; break;
        case STR_QUICKTIP: if (!find_str("QuickTip", r)) hr = E_NO_ASSOC; break;
        case STR_TILEINFO: if (!find_str("TileInfo", r)) hr = E_NO_ASSOC; break;
        /* a registered ProgID without the value: ERROR_FILE_NOT_FOUND (Win11 26100: txtfile); an extension (e.g. .bat): E_NO_ASSOC */
        case STR_CONTENTTYPE: if (!str_value(source, "Content Type", r)) hr = (named && ext.empty()) ? E_NOT_FOUND_FILE : E_NO_ASSOC; break;
        case STR_DEFAULTICON:
            if (!str_value_at(progid, "DefaultIcon", nullptr, r) && !(source != progid && str_value_at(source, "DefaultIcon", nullptr, r))) hr = E_NO_ASSOC;
            break;
        case STR_SHELLEXTENSION: {
            /* ShellEx\{interface}: extra is the interface's GUID string */
            GUID g;
            if (!extra || SHL_API("ole32", CLSIDFromString, HRESULT, const WCHAR *, GUID *)(extra, &g) != S_OK) { hr = E_INVALIDARG; break; }
            wstr sub = L<WCHAR>("ShellEx\\") + extra;
            HANDLE k = open_key(source, sub.c_str());
            if (!k && source != progid) k = open_key(progid, sub.c_str());
            if (!str_value(k, (const WCHAR *)nullptr, r)) hr = E_NOT_FOUND_FILE;
            close_key(k);
            break;
        }
        case STR_DROPTARGET: hr = verb_str(extra, "DropTarget", (const WCHAR *)u"Clsid", r); break;
        case STR_DELEGATEEXECUTE: hr = verb_str(extra, "command", (const WCHAR *)u"DelegateExecute", r); break;
        case STR_PROGID: if (progid_name.empty()) hr = E_NO_ASSOC; else r = progid_name; break;
        /* the application registration (Windows 8+): <ProgID>\Application */
        case STR_APPID: if (!str_value_at(progid, "Application", (const WCHAR *)u"AppUserModelID", r)) hr = E_NO_ASSOC; break;
        case STR_APPPUBLISHER: if (!str_value_at(progid, "Application", (const WCHAR *)u"ApplicationCompany", r)) hr = E_NO_ASSOC; break;
        case STR_APPICONREFERENCE: if (!str_value_at(progid, "Application", (const WCHAR *)u"ApplicationIcon", r)) hr = E_NO_ASSOC; break;
        case STR_SUPPORTED_URI_PROTOCOLS: hr = E_NO_ASSOC; break;   /* only for protocol handlers registered as apps */
        }
        if (FAILED(hr)) return hr;
        return return_string(flags, r, out, len, cap);
    }

    HRESULT WINAPI GetKey(DWORD flags, int what, const WCHAR *extra, HANDLE *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
        *out = nullptr;
        std::u16string extra_s;
        if (extra) {
            if (!tt_read_guest_wstr(extra, extra_s)) return E_INVALIDARG;
            extra = (const WCHAR *)extra_s.c_str();
        }
        if (!source && !progid) return E_NO_ASSOC;
        HANDLE k = nullptr;
        switch (what) {
        case KEY_SHELLEXECCLASS: {
            /* the key whose shell\ ShellExecute uses */
            HANDLE s = open_key(progid, "shell");
            k = open_key(s ? progid : source, (const WCHAR *)nullptr);
            close_key(s);
            break;
        }
        case KEY_CLASS: k = open_key(progid ? progid : source, (const WCHAR *)nullptr); break;
        case KEY_APP: {
            wstr exe;
            if (!exe_name.empty()) exe = exe_name;
            else { HRESULT hr = executable(flags, extra, exe); if (FAILED(hr)) return hr; }
            const WCHAR *b = exe.c_str();
            for (const WCHAR *p = b; *p; p++) if (*p == '\\' || *p == '/') b = p + 1;
            wstr sub = L<WCHAR>("Applications\\") + b;
            k = open_key(HKCR, sub.c_str());
            break;
        }
        case KEY_BASECLASS: {
            /* BaseClass names it; a type with a PerceivedType falls back on SystemFileAssociations\<type> */
            wstr name;
            if (find_str("BaseClass", name)) k = open_key(HKCR, name.c_str());
            else if (str_value(source, "PerceivedType", name)) { wstr sub = L<WCHAR>("SystemFileAssociations\\") + name; k = open_key(HKCR, sub.c_str()); }
            break;
        }
        default: return E_INVALIDARG;
        }
        if (!k) return E_NO_ASSOC;
        *out = k;
        return S_OK;
    }

    HRESULT WINAPI GetData(DWORD flags, int what, const WCHAR *extra, void *out, DWORD *len) override
    {
        if (!source && !progid) return E_NO_ASSOC;
        std::u16string extra_s;
        if (extra) {
            if (!tt_read_guest_wstr(extra, extra_s)) return E_INVALIDARG;
            extra = (const WCHAR *)extra_s.c_str();
        }
        std::vector<BYTE> d;
        DWORD t = 0;
        switch (what) {
        case DATA_EDITFLAGS:
            if (!raw_value(progid, (const WCHAR *)u"EditFlags", &t, d) && !(source != progid && raw_value(source, (const WCHAR *)u"EditFlags", &t, d))) return E_NO_ASSOC;
            break;
        case DATA_VALUE:
            if (!raw_value(progid, extra, &t, d) && !(source != progid && raw_value(source, extra, &t, d))) return E_NOT_FOUND_FILE;
            break;
        case DATA_NOACTIVATEHANDLER: {
            HANDLE v; HRESULT hr = verb_key(extra, &v);
            if (FAILED(hr)) return hr;
            bool has = raw_value(v, (const WCHAR *)u"NoActivateHandler", &t, d);
            close_key(v);
            if (!has) return S_FALSE;
            if (len) {
                if (!tt_mem_writable(len, sizeof(*len))) return E_POINTER;
                *len = 0;
            }
            return S_OK;
        }
        case DATA_MSIDESCRIPTOR: {
            /* the Windows Installer descriptor: the "command" value next to the command */
            HANDLE v; HRESULT hr = verb_key(extra, &v);
            if (FAILED(hr)) return hr;
            HANDLE c = open_key(v, "command");
            bool has = raw_value(c, (const WCHAR *)u"command", &t, d);
            close_key(c); close_key(v);
            if (!has) return E_NOT_FOUND_FILE;
            break;
        }
        case DATA_HASPERUSERASSOC: {
            auto has_hkcu_key = [](const wstr &sub) {
                HANDLE k = open_key(HKCU, sub.c_str());
                if (!k) return false;
                close_key(k);
                return true;
            };
            if (!ext.empty()) {
                wstr uc = L<WCHAR>("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\") + ext + L<WCHAR>("\\UserChoice");
                if (has_hkcu_key(uc) || has_hkcu_key(L<WCHAR>("Software\\Classes\\") + ext)) return S_OK;
            }
            if (!progid_name.empty() && has_hkcu_key(L<WCHAR>("Software\\Classes\\") + progid_name)) return S_OK;
            if (!source_name.empty() && source_name != progid_name && has_hkcu_key(L<WCHAR>("Software\\Classes\\") + source_name)) return S_OK;
            return S_FALSE;
        }
        case DATA_QUERYCLASSSTORE: return S_FALSE;
        default: return E_INVALIDARG;
        }
        return return_data(d, out, len);
    }
    HRESULT WINAPI GetEnum(DWORD, int, const WCHAR *, const GUID &, void **out) override
    {
        if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr;
        return E_NOTIMPL;
    }
};

HRESULT create_qa(const GUID &iid, void **out)
{
    QueryAssociations *q = new (std::nothrow) QueryAssociations;
    if (!q) {
        if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr;
        return E_OUTOFMEMORY;
    }
    HRESULT hr = q->QueryInterface(iid, out);
    q->Release();
    return hr;
}

/* the extensions Windows treats as dangerous without asking the registry (the attachment
 * manager's high-risk list), plus anything flagged FTA_AlwaysUnsafe */
const char *const dangerous[] = {
    ".ade", ".adp", ".app", ".asp", ".bas", ".bat", ".cer", ".chm", ".cmd", ".cnt", ".com", ".cpl", ".crt", ".csh", ".der", ".exe",
    ".fxp", ".gadget", ".grp", ".hlp", ".hpj", ".hta", ".inf", ".ins", ".isp", ".its", ".jar", ".js", ".jse", ".ksh", ".lnk", ".mad",
    ".maf", ".mag", ".mam", ".maq", ".mar", ".mas", ".mat", ".mau", ".mav", ".maw", ".mcf", ".mda", ".mdb", ".mde", ".mdt", ".mdw",
    ".mdz", ".msc", ".msh", ".msh1", ".msh1xml", ".msh2", ".msh2xml", ".mshxml", ".msi", ".msp", ".mst", ".ops", ".pcd", ".pif",
    ".pl", ".plg", ".prf", ".prg", ".ps1", ".ps1xml", ".ps2", ".ps2xml", ".psc1", ".psc2", ".pst", ".py", ".pyc", ".pyo", ".pyw",
    ".reg", ".scf", ".scr", ".sct", ".shb", ".shs", ".tmp", ".url", ".vb", ".vbe", ".vbp", ".vbs", ".vsmacros", ".vsw", ".ws", ".wsc",
    ".wsf", ".wsh", ".xbap", ".xnk",
};

/* AssocGetPerceivedType: Windows' built-in table first, then PerceivedType in the registry */
enum { PT_UNSPECIFIED = -2, PT_TEXT = 1, PT_IMAGE, PT_AUDIO, PT_VIDEO, PT_COMPRESSED, PT_DOCUMENT, PT_SYSTEM, PT_APPLICATION };
constexpr int PF_SOFTCODED = 1, PF_HARDCODED = 2, PF_NATIVESUPPORT = 4, PF_GDIPLUS = 0x10, PF_WMSDK = 0x20, PF_ZIPFOLDER = 0x40;
struct PerceivedKind { const char *name; int type, hard, soft; };
const PerceivedKind kinds[] = {
    { nullptr, PT_UNSPECIFIED, PF_HARDCODED, PF_SOFTCODED },
    { "text", PT_TEXT, PF_HARDCODED, PF_SOFTCODED | PF_NATIVESUPPORT },
    { "image", PT_IMAGE, PF_HARDCODED | PF_NATIVESUPPORT | PF_GDIPLUS, PF_SOFTCODED },
    { "audio", PT_AUDIO, PF_HARDCODED | PF_NATIVESUPPORT | PF_WMSDK, PF_SOFTCODED },
    { "video", PT_VIDEO, PF_HARDCODED | PF_NATIVESUPPORT | PF_WMSDK, PF_SOFTCODED },
    { "compressed", PT_COMPRESSED, PF_HARDCODED | PF_NATIVESUPPORT | PF_ZIPFOLDER, PF_SOFTCODED },
    { "document", PT_DOCUMENT, PF_HARDCODED, PF_SOFTCODED },
    { "system", PT_SYSTEM, PF_HARDCODED, PF_SOFTCODED },
    { "application", PT_APPLICATION, PF_HARDCODED, PF_SOFTCODED },
};
/* Windows 10's hard-coded extensions (kind index into kinds[]) */
const struct { const char *ext; int kind; } builtin_types[] = {
    { ".lnk", 0 }, { ".search-ms", 0 },
    { ".bmp", 2 }, { ".dib", 2 }, { ".emf", 2 }, { ".gif", 2 }, { ".ico", 2 }, { ".jfif", 2 }, { ".jpe", 2 }, { ".jpeg", 2 },
    { ".jpg", 2 }, { ".png", 2 }, { ".rle", 2 }, { ".tif", 2 }, { ".tiff", 2 }, { ".wmf", 2 },
    { ".aif", 3 }, { ".aifc", 3 }, { ".aiff", 3 }, { ".au", 3 }, { ".m3u", 3 }, { ".mid", 3 }, { ".midi", 3 }, { ".mp2", 3 },
    { ".mp3", 3 }, { ".rmi", 3 }, { ".snd", 3 }, { ".wav", 3 }, { ".wax", 3 }, { ".wma", 3 },
    { ".asf", 4 }, { ".asx", 4 }, { ".avi", 4 }, { ".dvr-ms", 4 }, { ".ivf", 4 }, { ".m1v", 4 }, { ".mp2v", 4 }, { ".mpa", 4 },
    { ".mpe", 4 }, { ".mpeg", 4 }, { ".mpg", 4 }, { ".mpv2", 4 }, { ".wm", 4 }, { ".wmv", 4 }, { ".wmx", 4 }, { ".wvx", 4 },
    { ".zip", 5 },
    { ".htm", 6 }, { ".html", 6 }, { ".mht", 6 },
    { ".cpl", 7 },
    { ".bas", 8 }, { ".bat", 8 }, { ".cmd", 8 }, { ".com", 8 }, { ".exe", 8 }, { ".hta", 8 }, { ".msi", 8 }, { ".pif", 8 },
    { ".reg", 8 }, { ".scr", 8 }, { ".vb", 8 },
};
bool ext_is(const WCHAR *ext, const char *s) { return !sicmp(ext, L<WCHAR>(s).c_str()); }
} // namespace

TT_COM_CLASS(QueryAssociations, CLSID_QueryAssociations_, create_qa)

static WINAPI HRESULT tt_AssocCreate(GUID clsid, const GUID *iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    *out = nullptr;
    GUID g{};
    if (!tt_probe_read_guid(iid, &g)) return E_INVALIDARG;
    /* Win11 26100 also takes IID_IQueryAssociations as the class (older SDK samples pass it) */
    if (clsid != CLSID_QueryAssociations_ && clsid != IID_IQueryAssociations_) return CLASS_E_CLASSNOTAVAILABLE_;
    return create_qa(g, out);
}

/* one association query: create, Init (with the ASSOCF_INIT_* bits), then the call */
template <class F> static HRESULT with_assoc(DWORD flags, const WCHAR *assoc, HANDLE key, F &&f)
{
    QueryAssociations *q = new (std::nothrow) QueryAssociations;
    if (!q) return E_OUTOFMEMORY;
    q->from_api = true;
    HRESULT hr = q->Init(flags, assoc, key, nullptr);
    if (SUCCEEDED(hr)) hr = f(q);
    q->Release();
    return hr;
}
/* AssocCreateForClasses / IShellItem::BindToHandler(BHID_AssociationArray) hand out an object already set up
 * (Windows); with nothing usable to set it up from, GetString answers "no association" instead of faulting */
HRESULT tt_assoc_create_inited(DWORD flags, const WCHAR *assoc, HANDLE key, const GUID &iid, void **out)
{
    QueryAssociations *q = new (std::nothrow) QueryAssociations;
    if (!q) {
        if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr;
        return E_OUTOFMEMORY;
    }
    if (FAILED(q->Init(flags, assoc, key, nullptr))) q->inited = true;
    HRESULT hr = q->QueryInterface(iid, out);
    q->Release();
    return hr;
}
static WINAPI HRESULT tt_AssocQueryStringW(DWORD flags, int str, const WCHAR *assoc, const WCHAR *extra, WCHAR *out, DWORD *len)
{
    std::u16string assoc_s;
    if (!assoc || !tt_read_guest_wstr(assoc, assoc_s) || assoc_s.empty()) return E_INVALIDARG;
    tt_set_last_error(0);
    if (!len) return E_INVALIDARG;
    if (!tt_mem_writable(len, sizeof(*len))) return E_POINTER;
    std::u16string extra_s;
    if (extra && !tt_read_guest_wstr(extra, extra_s)) return E_INVALIDARG;
    return with_assoc(flags, (const WCHAR *)assoc_s.c_str(), nullptr, [&](QueryAssociations *q) {
        return q->GetString(flags, str, extra ? (const WCHAR *)extra_s.c_str() : nullptr, out, len);
    });
}
static WINAPI HRESULT tt_AssocQueryStringByKeyW(DWORD flags, int str, HANDLE key, const WCHAR *extra, WCHAR *out, DWORD *len)
{
    if (!key) return E_INVALIDARG;
    if (!len) return E_INVALIDARG;
    if (!tt_mem_writable(len, sizeof(*len))) return E_POINTER;
    std::u16string extra_s;
    if (extra && !tt_read_guest_wstr(extra, extra_s)) return E_INVALIDARG;
    return with_assoc(flags, nullptr, key, [&](QueryAssociations *q) {
        return q->GetString(flags, str, extra ? (const WCHAR *)extra_s.c_str() : nullptr, out, len);
    });
}
/* the A versions: lengths in ANSI (UTF-8) bytes */
static HRESULT string_a(HRESULT hr, const wstr &w, char *out, DWORD *len, DWORD cap, DWORD flags)
{
    if (FAILED(hr)) return hr;
    std::string a = to_a(w.c_str());
    DWORD need = (DWORD)a.size() + 1;
    if (!out) { return tt_poke_copy(len, &need, sizeof(need)) ? S_FALSE : E_POINTER; }
    if (cap == 0) { return tt_poke_copy(len, &need, sizeof(need)) ? E_INVALIDARG : E_POINTER; }
    if (cap < need) {
        if (flags & ASSOCF_NOTRUNCATE) {
            char nul = 0;
            if (!tt_poke_copy(out, &nul, 1)) return E_POINTER;
        } else {
            if (!tt_mem_writable(out, cap) || !poke_str_a(out, a.c_str(), a.size(), cap)) return E_POINTER;
        }
        (void)tt_poke_copy(len, &need, sizeof(need));
        return E_POINTER;
    }
    if (!tt_mem_writable(out, need) || !poke_str_a(out, a.c_str(), a.size(), need) ||
        !tt_poke_copy(len, &need, sizeof(need)))
        return E_POINTER;
    return S_OK;
}
static HRESULT query_a(DWORD flags, int str, const wstr *assoc, HANDLE key, const char *extra, char *out, DWORD *len)
{
    DWORD cap = 0;
    if (!tt_mem_writable(len, sizeof(*len)) || !tt_peek_u32(len, &cap)) return E_POINTER;
    std::string extra_a;
    if (extra && !tt_read_guest_astr(extra, extra_a)) return E_INVALIDARG;
    wstr e = extra ? to_w(extra_a.c_str()) : wstr(), w;
    HRESULT hr = with_assoc(flags, assoc ? assoc->c_str() : nullptr, key, [&](QueryAssociations *q) {
        DWORD n = 0;
        HRESULT r = q->GetString(flags & ~ASSOCF_NOTRUNCATE, str, extra ? e.c_str() : nullptr, nullptr, &n);
        if (r != S_FALSE) return r;
        w.resize(n);
        r = q->GetString(flags & ~ASSOCF_NOTRUNCATE, str, extra ? e.c_str() : nullptr, &w[0], &n);
        while (!w.empty() && !w.back()) w.pop_back();
        return r;
    });
    if (FAILED(hr) && str >= STR_COMMAND && str < STR_MAX && out && cap > 0) { char nul = 0; (void)tt_poke_copy(out, &nul, 1); }
    return string_a(hr, w, out, len, cap, flags);
}
static WINAPI HRESULT tt_AssocQueryStringA(DWORD flags, int str, const char *assoc, const char *extra, char *out, DWORD *len)
{
    std::string assoc_a;
    if (!assoc || !tt_read_guest_astr(assoc, assoc_a) || assoc_a.empty()) return E_INVALIDARG;
    if (!len) return E_INVALIDARG;
    if (!tt_mem_writable(len, sizeof(*len))) return E_POINTER;
    wstr a = to_w(assoc_a.c_str());
    return query_a(flags, str, &a, nullptr, extra, out, len);
}
static WINAPI HRESULT tt_AssocQueryStringByKeyA(DWORD flags, int str, HANDLE key, const char *extra, char *out, DWORD *len)
{
    if (!key) return E_INVALIDARG;
    if (!len) return E_INVALIDARG;
    if (!tt_mem_writable(len, sizeof(*len))) return E_POINTER;
    return query_a(flags, str, nullptr, key, extra, out, len);
}
static WINAPI HRESULT tt_AssocQueryKeyW(DWORD flags, int what, const WCHAR *assoc, const WCHAR *extra, HANDLE *out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    *out = nullptr;
    std::u16string assoc_s, extra_s;
    if (!assoc || !tt_read_guest_wstr(assoc, assoc_s) || what < 1 || what > 4) return E_INVALIDARG;
    if (extra && !tt_read_guest_wstr(extra, extra_s)) return E_INVALIDARG;
    return with_assoc(flags, (const WCHAR *)assoc_s.c_str(), nullptr, [&](QueryAssociations *q) {
        return q->GetKey(flags, what, extra ? (const WCHAR *)extra_s.c_str() : nullptr, out);
    });
}
static WINAPI HRESULT tt_AssocQueryKeyA(DWORD flags, int what, const char *assoc, const char *extra, HANDLE *out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    *out = nullptr;
    std::string assoc_a, extra_a;
    if (!assoc || !tt_read_guest_astr(assoc, assoc_a)) return E_INVALIDARG;
    if (extra && !tt_read_guest_astr(extra, extra_a)) return E_INVALIDARG;
    wstr a = to_w(assoc_a.c_str()), e = extra ? to_w(extra_a.c_str()) : wstr();
    return tt_AssocQueryKeyW(flags, what, a.c_str(), extra ? e.c_str() : nullptr, out);
}

/* AssocIsDangerous: the high-risk extensions, or EditFlags with FTA_AlwaysUnsafe (0x20000) */
static WINAPI BOOL tt_AssocIsDangerous(const WCHAR *assoc)
{
    if (!assoc) return FALSE;
    std::u16string assoc_s;
    if (!tt_read_guest_wstr(assoc, assoc_s)) return FALSE;
    if (assoc_s.empty()) return TRUE;
    const WCHAR *src = (const WCHAR *)assoc_s.c_str();
    const WCHAR *ext = src;
    if (src[0] != '.') {   /* a file name or path: its extension */
        const WCHAR *dot = nullptr;
        for (const WCHAR *p = src; *p; p++) { if (*p == '.') dot = p; else if (*p == '\\' || *p == '/') dot = nullptr; }
        if (dot) ext = dot;
    }
    if (ext[0] == '.')
        for (const char *d : dangerous) if (ext_is(ext, d)) return TRUE;
    DWORD ef = 0, n = sizeof ef;
    HRESULT hr = with_assoc(0, ext, nullptr, [&](QueryAssociations *q) { return q->GetData(0, DATA_EDITFLAGS, nullptr, &ef, &n); });
    return hr == S_OK && n >= 4 && (ef & 0x20000);
}

static WINAPI HRESULT tt_AssocGetPerceivedType(const WCHAR *ext, int *type, int *flags, WCHAR **name)
{
    if (!ext || !type || !flags) return E_INVALIDARG;
    if (!tt_mem_writable(type, sizeof(*type)) || !tt_mem_writable(flags, sizeof(*flags))) return E_POINTER;
    if (name) {
        if (!tt_mem_writable(name, sizeof(*name))) return E_POINTER;
        *name = nullptr;   /* no type: NULL, as Windows 8+ (callers free it unconditionally) */
    }
    std::u16string ext_s;
    if (!tt_read_guest_wstr(ext, ext_s)) return E_INVALIDARG;
    const WCHAR *extp = (const WCHAR *)ext_s.c_str();
    const PerceivedKind *k = nullptr;
    int fl = 0;
    for (auto &b : builtin_types) if (ext_is(extp, b.ext)) { k = &kinds[b.kind]; fl = k->hard; break; }
    if (!k) {
        wstr pt;
        HANDLE e = open_key(HKCR, extp);
        bool have = str_value(e, "PerceivedType", pt);
        close_key(e);
        if (!have) {
            wstr sub = L<WCHAR>("SystemFileAssociations\\") + extp;
            HANDLE s = open_key(HKCR, sub.c_str());
            have = str_value(s, "PerceivedType", pt);
            close_key(s);
        }
        if (have)
            for (auto &c : kinds) if (c.name && !sicmp(pt.c_str(), L<WCHAR>(c.name).c_str())) { k = &c; fl = c.soft; break; }
    }
    if (!k) { *type = PT_UNSPECIFIED; *flags = 0; return E_NOT_FOUND_FILE; }
    *type = k->type;
    *flags = fl;
    if (!k->name) return E_FAIL;   /* known, but no type (.lnk) */
    if (name) {
        wstr n = L<WCHAR>(k->name);
        WCHAR *p = (WCHAR *)tt_CoTaskMemAlloc((n.size() + 1) * sizeof(WCHAR));
        if (!p) return E_OUTOFMEMORY;
        put(p, n.c_str(), n.size(), n.size() + 1);
        if (!tt_poke_copy(name, &p, sizeof(p))) {
            tt_CoTaskMemFree(p);
            return E_POINTER;
        }
    }
    return S_OK;
}

TT_EXPORTS("shlwapi", shlwapi_assoc,
    TT_X(AssocCreate), TT_X(AssocQueryStringW), TT_X(AssocQueryStringA), TT_X(AssocQueryStringByKeyW), TT_X(AssocQueryStringByKeyA),
    TT_X(AssocQueryKeyW), TT_X(AssocQueryKeyA), TT_X(AssocIsDangerous), TT_X(AssocGetPerceivedType))
