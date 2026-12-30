/*
 * shell32: SHGetFileInfo and icon extraction.
 *
 *  - SHGetFileInfoW: display names (the Explorer rule: a registered type's extension is hidden unless
 *    HideFileExt is 0; .lnk/.url never show theirs; drives read "Local Disk (C:)"), type names from
 *    the prefix's file associations (HKCR\.ext -> ProgID -> its name; "XYZ File" for unknown
 *    extensions, "File folder", "File"), SFGAO attributes, icon locations (DefaultIcon, the
 *    executable's own first icon), icons, indices into the system image lists (one small, one large,
 *    filled as icons are asked for), and SHGFI_EXETYPE from the PE header.
 *    SHGFI_USEFILEATTRIBUTES works without the file; SHGFI_PIDL takes an item ID list.
 *  - ExtractIcon(Ex): the real icons of an executable's icon groups or of a .ico file.
 */
#include "titania.h"
#include "util/fd_io.h"
#include "util/guest_probe.h"
#include "util/pe_view.h"
#include "util/try_alloc.h"
#include "shell32_ns.h"
#include "nls.h"
#include <string>
#include <unordered_map>
#include <vector>
#include <wctype.h>

#define FN(dll, name, ...) using name##_t = __VA_ARGS__; static void *name##_slot_; name##_t const name##_ = ::tt::builtin_fn<name##_t>(name##_slot_, (dll), #name)
typedef std::u16string ustr;
typedef void *HKEY;

namespace {
enum : UINT {
    SHGFI_LARGEICON = 0, SHGFI_SMALLICON = 1, SHGFI_OPENICON = 2, SHGFI_SHELLICONSIZE = 4, SHGFI_PIDL = 8, SHGFI_USEFILEATTRIBUTES = 0x10,
    SHGFI_ICON = 0x100, SHGFI_DISPLAYNAME = 0x200, SHGFI_TYPENAME = 0x400, SHGFI_ATTRIBUTES = 0x800, SHGFI_ICONLOCATION = 0x1000,
    SHGFI_EXETYPE = 0x2000, SHGFI_SYSICONINDEX = 0x4000, SHGFI_ATTR_SPECIFIED = 0x20000,
};
struct SHFILEINFOW_ { HANDLE hIcon; int iIcon; DWORD dwAttributes; WCHAR szDisplayName[260]; WCHAR szTypeName[80]; };
constexpr DWORD FILE_ATTRIBUTE_READONLY_ = 1, FILE_ATTRIBUTE_HIDDEN_ = 2, FILE_ATTRIBUTE_DIRECTORY_ = 0x10,
    FILE_ATTRIBUTE_COMPRESSED_ = 0x800, FILE_ATTRIBUTE_ENCRYPTED_ = 0x4000;

ustr U(const char *s) { ustr r; for (; *s; s++) r += (char16_t)(unsigned char)*s; return r; }
const WCHAR *W(const ustr &s) { return (const WCHAR *)s.c_str(); }
ustr lower(ustr s) { for (auto &c : s) c = (char16_t)tt_downcase16_hot(c); return s; }
bool reg_string(HKEY root, const ustr &key, const WCHAR *value, ustr *out)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    FN("advapi32", RegGetValueW, LONG (WINAPI *)(HKEY, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *));
    WCHAR buf[520]; DWORD n = sizeof buf;
    LONG rc = RegGetValueW_(root, W(key), value, 0x2 | 0x4 /* REG_SZ, REG_EXPAND_SZ */, nullptr, buf, &n);
    if (rc == 0) {
        size_t chars = n / sizeof(WCHAR);
        if (chars > 520) chars = 520;
        while (chars && buf[chars - 1] == 0) chars--;
        *out = ustr((const char16_t *)buf, chars);
        return true;
    }
    if (rc != 234 /* ERROR_MORE_DATA */) return false;
    std::vector<WCHAR> big;
    for (int tries = 0; tries < 4 && rc == 234; tries++) {
        size_t want = ((size_t)n + sizeof(WCHAR) - 1) / sizeof(WCHAR) + 1;
        if (want > UINT32_MAX / sizeof(WCHAR) || !tt::try_vec_grow(big, want)) return false;
        big.assign(want, 0);
        n = (DWORD)(big.size() * sizeof(WCHAR));
        rc = RegGetValueW_(root, W(key), value, 0x2 | 0x4, nullptr, big.data(), &n);
    }
    if (rc != 0) return false;
    size_t chars = n / sizeof(WCHAR);
    if (chars > big.size()) chars = big.size();
    while (chars && big[chars - 1] == 0) chars--;
    *out = ustr((const char16_t *)big.data(), chars);
    return true;
}
bool reg_dword(HKEY root, const ustr &key, const WCHAR *value, DWORD *out)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    FN("advapi32", RegGetValueW, LONG (WINAPI *)(HKEY, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *));
    DWORD n = sizeof *out;
    return !RegGetValueW_(root, W(key), value, 0x10 /* RRF_RT_REG_DWORD */, nullptr, out, &n);
}
HKEY const HKCR = (HKEY)(ULONG_PTR)0x80000000, HKCU = (HKEY)(ULONG_PTR)0x80000001;
ustr expand(const ustr &s)
{
    FN("kernel32", ExpandEnvironmentStringsW, DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD));
    WCHAR b[520];
    DWORD n = ExpandEnvironmentStringsW_(W(s), b, 520);
    if (n && n <= 520) return ustr((const char16_t *)b);
    if (n > 520) {
        std::vector<WCHAR> big;
        for (int tries = 0; tries < 4 && n > big.size(); tries++) {
            size_t want = (size_t)n + 1;
            if (want > UINT32_MAX || !tt::try_vec_grow(big, want)) return s;
            big.assign(want, 0);
            n = ExpandEnvironmentStringsW_(W(s), big.data(), (DWORD)big.size());
            if (n && n <= big.size()) return ustr((const char16_t *)big.data());
        }
    }
    return s;
}
/* the item: path, name part, extension (lower case, with the dot) */
struct item { ustr path, name, ext; bool folder = false, drive = false, system = false /* not in the file system */; DWORD attrs = 0; };
ustr progid_of(const ustr &ext) { ustr p; return !ext.empty() && reg_string(HKCR, ext, nullptr, &p) ? p : ustr(); }
ustr type_name(const item &it)
{
    if (it.drive) return u"Local Disk";
    if (it.system) return u"System Folder";
    if (it.folder) return u"File folder";
    ustr pid = progid_of(it.ext), n;
    if (!pid.empty() && reg_string(HKCR, pid, nullptr, &n) && !n.empty()) return n;
    static const struct { const char *ext, *name; } builtin[] = {   /* the names a fresh Windows registry has */
        { ".exe", "Application" }, { ".dll", "Application extension" }, { ".lnk", "Shortcut" }, { ".txt", "Text Document" },
        { ".bat", "Windows Batch File" }, { ".ini", "Configuration settings" }, { ".url", "Internet Shortcut" } };
    for (const auto &b : builtin) if (it.ext == U(b.ext)) return U(b.name);
    if (it.ext.size() > 1) { ustr e = it.ext.substr(1); for (auto &c : e) c = (char16_t)tt_upcase16_hot(c); return e + u" File"; }
    return u"File";
}
ustr display_name(const item &it)
{
    if (it.drive) { ustr d = u"Local Disk ("; d += it.path.substr(0, 2); d += u")"; return d; }
    if (it.folder || it.ext.empty()) return it.name;
    bool never = it.ext == u".lnk" || it.ext == u".url" || it.ext == u".pif";
    DWORD hide = 1;   /* Explorer's default: hide the extensions of known types */
    reg_dword(HKCU, u"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced", (const WCHAR *)u"HideFileExt", &hide);
    bool known = !progid_of(it.ext).empty();
    if (never || (hide && known)) return it.name.substr(0, it.name.size() - it.ext.size());
    return it.name;
}
/* icon groups of an already-loaded module: their names, in resource order */
std::vector<ustr> icon_group_names_mod(HMODULE h)
{
    std::vector<ustr> names;
    if (!h) return names;
    FN("kernel32", EnumResourceNamesW, BOOL (WINAPI *)(HMODULE, const WCHAR *, BOOL (WINAPI *)(HMODULE, const WCHAR *, WCHAR *, LONG_PTR), LONG_PTR));
    EnumResourceNamesW_(h, (const WCHAR *)(uintptr_t)14 /* RT_GROUP_ICON */, [](HMODULE, const WCHAR *, WCHAR *n, LONG_PTR p) WINAPI -> BOOL {
        auto *v = (std::vector<ustr> *)p;
        if ((uintptr_t)n >> 16) v->push_back((const char16_t *)n);
        else { ustr id = u"#"; char b[16]; snprintf(b, sizeof b, "%u", (unsigned)(uintptr_t)n); id += U(b); v->push_back(id); }
        return TRUE;
    }, (LONG_PTR)&names);
    return names;
}
bool is_ico(const ustr &f) { ustr l = lower(f); return l.size() > 4 && l.compare(l.size() - 4, 4, u".ico") == 0; }
/* RAII datafile module handle shared across icon_location / load_icon / sys_index / ExtractIconEx
 * so a single SHGetFileInfo or ExtractIconEx call loads an .exe/.dll at most once. */
struct LoadedMod {
    ustr path;
    HMODULE h = nullptr;
    std::vector<ustr> names;
    bool names_loaded = false;
    LoadedMod() = default;
    LoadedMod(const LoadedMod &) = delete;
    void close()
    {
        if (h) {
            FN("kernel32", FreeLibrary, BOOL (WINAPI *)(HMODULE));
            FreeLibrary_(h);
            h = nullptr;
        }
        path.clear();
        names.clear();
        names_loaded = false;
    }
    ~LoadedMod() { close(); }
    bool open(const ustr &f)
    {
        if (h && path == f) return true;
        close();
        if (f.empty() || is_ico(f)) return false;
        FN("kernel32", LoadLibraryExW, HMODULE (WINAPI *)(const WCHAR *, HANDLE, DWORD));
        h = LoadLibraryExW_(W(f), nullptr, 0x2 /* LOAD_LIBRARY_AS_DATAFILE */);
        if (h) path = f;
        return h != nullptr;
    }
    const std::vector<ustr> &groups()
    {
        if (!names_loaded) { names = icon_group_names_mod(h); names_loaded = true; }
        return names;
    }
};
/* Stock fallback icons for synthetic system modules that have no PE RT_GROUP_ICON resources */
UINT builtin_stock_icons(const ustr &file, const UINT **out_ids)
{
    static const UINT kShell32[] = { 32512, 32513, 32514, 32515, 32516, 32518 };
    static const UINT kNotepad[] = { 32512 };
    ustr lf = lower(file);
    size_t slash = lf.find_last_of(u"\\/");
    ustr base = slash == ustr::npos ? lf : lf.substr(slash + 1);
    if (slash != ustr::npos) {
        ustr dir = lf.substr(0, slash);
        for (auto &c : dir) if (c == u'/') c = u'\\';
        auto ends_with = [&](const char16_t *sfx, size_t n) {
            return dir.size() >= n && dir.compare(dir.size() - n, n, sfx) == 0;
        };
        if (!ends_with(u"\\system32", 9) && !ends_with(u"\\syswow64", 9) && !ends_with(u"\\windows", 8))
            return 0;
    }
    if (base == u"shell32.dll") { if (out_ids) *out_ids = kShell32; return (UINT)(sizeof(kShell32) / sizeof(kShell32[0])); }
    if (base == u"notepad.exe") { if (out_ids) *out_ids = kNotepad; return (UINT)(sizeof(kNotepad) / sizeof(kNotepad[0])); }
    return 0;
}
/* one icon of a file at the given size: index >= 0 counts icon groups, < 0 is a resource id */
HANDLE load_icon_mod(const ustr &file, int index, int size, LoadedMod *mod)
{
    FN("user32", LoadImageW, HANDLE (WINAPI *)(HMODULE, const WCHAR *, UINT, int, int, UINT));
    if (is_ico(file)) return index == 0 || index == -1 ? LoadImageW_(nullptr, W(file), 1 /* IMAGE_ICON */, size, size, 0x10 /* LR_LOADFROMFILE */) : nullptr;
    LoadedMod local;
    LoadedMod &m = mod ? *mod : local;
    if (m.open(file)) {
        const WCHAR *name = nullptr; ustr n;
        if (index < 0) {
            if (index >= -65535) name = (const WCHAR *)(uintptr_t)(-index);
        } else {
            const auto &names = m.groups();
            if ((size_t)index < names.size()) {
                n = names[(size_t)index];
                name = n[0] == u'#' ? (const WCHAR *)(uintptr_t)atoi(std::string(n.begin() + 1, n.end()).c_str()) : W(n);
            }
        }
        if (name) {
            HANDLE h = LoadImageW_(m.h, name, 1, size, size, 0);
            if (h) return h;
        }
        if (!m.groups().empty()) return nullptr;
    }
    const UINT *ids = nullptr;
    UINT nstock = builtin_stock_icons(file, &ids);
    if (nstock && index >= 0 && (UINT)index < nstock) {
        FN("user32", LoadIconW, HANDLE (WINAPI *)(HMODULE, const WCHAR *));
        FN("user32", CopyImage, HANDLE (WINAPI *)(HANDLE, UINT, int, int, UINT));
        HANDLE stock = LoadIconW_ ? LoadIconW_(nullptr, (const WCHAR *)(uintptr_t)ids[index]) : nullptr;
        return stock && CopyImage_ ? CopyImage_(stock, 1 /* IMAGE_ICON */, size, size, 0) : nullptr;
    }
    return nullptr;
}
/* where the item's icon comes from: "file", index */
void icon_location(const item &it, ustr *file, int *index, LoadedMod *mod)
{
    *file = u""; *index = 0;
    ustr di;
    if (!it.folder && !it.drive) {
        if (it.ext == u".ico") { *file = it.path; return; }
        if ((it.ext == u".exe" || it.ext == u".dll") && mod->open(it.path) && !mod->groups().empty()) { *file = it.path; return; }
        ustr pid = progid_of(it.ext);
        if (!pid.empty() && reg_string(HKCR, pid + u"\\DefaultIcon", nullptr, &di) && !di.empty()) {
            size_t comma = di.rfind(u',');
            ustr f = comma == ustr::npos ? di : di.substr(0, comma);
            if (f.size() >= 2 && f.front() == u'"' && f.back() == u'"') f = f.substr(1, f.size() - 2);
            if (f == u"%1") { *file = it.path; return; }
            *file = expand(f);
            *index = comma == ustr::npos ? 0 : atoi(std::string(di.begin() + (long)comma + 1, di.end()).c_str());
        }
    }
}
/* the system image lists: one icon per location, added on first use */
struct syslist { void *small = nullptr, *large = nullptr; std::unordered_map<ustr, int> key_map; };
syslist sys;
pthread_mutex_t sys_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_once_t sys_init_once = PTHREAD_ONCE_INIT;
void init_syslists()
{
    FN("comctl32", ImageList_Create, void *(WINAPI *)(int, int, UINT, int, int));
    FN("comctl32", ImageList_Destroy, BOOL (WINAPI *)(void *));
    FN("comctl32", HIMAGELIST_QueryInterface, HRESULT (WINAPI *)(void *, const GUID *, void **));
    if (!ImageList_Create_) return;
    void *sm = ImageList_Create_(16, 16, 0x20 | 0x1 /* ILC_COLOR32 | ILC_MASK */, 0, 16);
    void *lg = ImageList_Create_(32, 32, 0x20 | 0x1, 0, 16);
    if (!sm || !lg) {
        if (sm && ImageList_Destroy_) ImageList_Destroy_(sm);
        if (lg && ImageList_Destroy_) ImageList_Destroy_(lg);
        return;
    }
    /* Pin once at creation so an accidental caller ImageList_Destroy cannot free the system lists. */
    if (HIMAGELIST_QueryInterface_) {
        static const GUID kIUnk = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        void *unk = nullptr;
        HIMAGELIST_QueryInterface_(sm, &kIUnk, &unk);
        unk = nullptr;
        HIMAGELIST_QueryInterface_(lg, &kIUnk, &unk);
    }
    tt::ScopedLock l(sys_lock);
    sys.small = sm;
    sys.large = lg;
}
int sys_index(const ustr &file, int index, LoadedMod *mod, UINT res = 32512 /* IDI_APPLICATION */)   /* res: when there is no file */
{
    pthread_once(&sys_init_once, init_syslists);
    FN("comctl32", ImageList_ReplaceIcon, int (WINAPI *)(void *, int, HANDLE));
    FN("comctl32", ImageList_Remove, BOOL (WINAPI *)(void *, int));
    FN("user32", DestroyIcon, BOOL (WINAPI *)(HANDLE));
    FN("user32", LoadIconW, HANDLE (WINAPI *)(HMODULE, const WCHAR *));
    char b[16]; snprintf(b, sizeof b, ",%d", index);
    ustr key = file.empty() ? U(std::to_string(res).c_str()) : lower(file) + U(b);
    {
        tt::ScopedLock l(sys_lock);
        if (!sys.small || !sys.large) return -1;
        auto it = sys.key_map.find(key);
        if (it != sys.key_map.end()) return it->second;
    }
    /* Load icons off sys_lock to avoid lock-order inversion with loader/GDI/user locks. */
    HANDLE s = file.empty() ? nullptr : load_icon_mod(file, index, 16, mod);
    HANDLE g = file.empty() ? nullptr : load_icon_mod(file, index, 32, mod);
    HANDLE stock = (!s || !g) && LoadIconW_ ? LoadIconW_(nullptr, (const WCHAR *)(uintptr_t)res) : nullptr;
    int i = -1;
    {
        tt::ScopedLock l(sys_lock);
        if (sys.small && sys.large) {
            auto it = sys.key_map.find(key);
            if (it != sys.key_map.end()) {
                i = it->second;
            } else if (ImageList_ReplaceIcon_) {
                int is = ImageList_ReplaceIcon_(sys.small, -1, s ? s : stock);
                if (is >= 0) {
                    int il = ImageList_ReplaceIcon_(sys.large, -1, g ? g : stock);
                    if (il == is && tt::try_hash_insert_probe(sys.key_map)) {
                        sys.key_map.emplace(std::move(key), is);
                        i = is;
                    } else {
                        if (il >= 0 && ImageList_Remove_) ImageList_Remove_(sys.large, il);
                        if (ImageList_Remove_) ImageList_Remove_(sys.small, is);
                    }
                }
            }
        }
    }
    if (s && DestroyIcon_) DestroyIcon_(s);
    if (g && DestroyIcon_) DestroyIcon_(g);
    return i;
}
/* SHGFI_EXETYPE: 'PE' with the subsystem version for GUI programs, 0 in the high word for console ones */
DWORD_PTR exe_type(const ustr &path)
{
    tt::U8 u((const WCHAR *)path.c_str());
    char *p = tt_win_to_unix(u.c_str());
    int fd = p ? tt_open_regular_ro(p) : -1;
    free(p);
    if (fd < 0) return 0;
    unsigned char *h = (unsigned char *)malloc(4096);
    if (!h) { close(fd); return 0; }
    size_t n = 0;
    bool ok = tt_read_all_fd(fd, h, 4096, &n);
    close(fd);
    if (!ok || n < 64 || h[0] != 'M' || h[1] != 'Z') { free(h); return 0; }
    tt_pe_view pe{};
    bool parsed = tt_pe_parse(h, n, &pe, false);
    free(h);
    if (!parsed) return 0x5A4D;                                    /* 'MZ': DOS */
    if (pe.subsystem == 3 /* CUI */) return 0x4550;
    return 0x4550 | (DWORD_PTR)((pe.subsys_major << 8 | pe.subsys_minor) & 0xFFFF) << 16;
}
}   // namespace

static WINAPI DWORD_PTR tt_SHGetFileInfoW(const WCHAR *path, DWORD attrs, SHFILEINFOW_ *info, UINT cb, UINT flags)
{
    (void)cb;
    if (!path) return 0;
    SHFILEINFOW_ local_info = {};
    bool have_info = info && tt_mem_writable(info, sizeof(SHFILEINFOW_)) && tt_probe_peek_copy(&local_info, info, sizeof(local_info));
    if (have_info) {
        local_info.hIcon = nullptr;
        local_info.szDisplayName[0] = 0;
        local_info.szTypeName[0] = 0;
        if (!tt_probe_poke_copy(info, &local_info, sizeof(local_info))) have_info = false;
    }
    item it;
    tt_shell::Loc loc;   /* what the list names, or the path */
    bool empty_str = false;
    if (flags & SHGFI_PIDL) {
        loc = tt_shell::walk(loc, path);
        if (loc.kind == tt_shell::Ns::Invalid) return 0;
        std::basic_string<WCHAR> p;
        it.system = !loc.fs_path(p);
        it.path = (const char16_t *)p.c_str();
    } else {
        size_t plen = 0;
        if (!tt_safe_wcsnlen(path, 32768, &plen)) return 0;
        if (plen == 0) {
            empty_str = true;
            if (flags & SHGFI_USEFILEATTRIBUTES) {
                it.drive = true;
                it.path = u"C:\\";
            } else {
                it.system = true;
                it.name = u"Desktop";
            }
            tt_set_last_error(0);
        } else {
            if (!tt::try_str_reset_resize(it.path, plen) || !tt_probe_peek_copy(&it.path[0], path, plen * sizeof(WCHAR)))
                return 0;
        }
    }
    size_t slash = it.path.find_last_of(u"\\/");
    if (!empty_str) {
        it.name = slash == ustr::npos ? it.path : it.path.substr(slash + 1);
        it.drive = it.path.size() <= 3 && it.path.size() >= 2 && it.path[1] == u':' && (it.path.size() == 2 || it.path[2] == u'\\' || it.path[2] == u'/');
    }
    if (empty_str) it.attrs = 0;
    else if (it.system) it.attrs = tt_shell::attributes(loc, 0) & 0x20000000 /* SFGAO_FOLDER */ ? FILE_ATTRIBUTE_DIRECTORY_ : 0;
    else if (flags & SHGFI_USEFILEATTRIBUTES) it.attrs = attrs;
    else {
        FN("kernel32", GetFileAttributesW, DWORD (WINAPI *)(const WCHAR *));
        it.attrs = GetFileAttributesW_(W(it.path));
        if (it.attrs == 0xFFFFFFFF) {
            if (!(flags & SHGFI_PIDL)) return 0;              /* no such file (GetLastError says why) */
            it.attrs = loc.dir ? FILE_ATTRIBUTE_DIRECTORY_ : 0x80 /* NORMAL */;   /* the list says what it is */
        }
    }
    it.folder = it.drive || (it.attrs & FILE_ATTRIBUTE_DIRECTORY_);
    size_t dot = it.name.rfind(u'.');
    it.ext = !it.folder && dot != ustr::npos && (dot > 0 || ((flags & SHGFI_USEFILEATTRIBUTES) && dot + 1 < it.name.size())) ? lower(it.name.substr(dot)) : ustr();
    if ((flags & SHGFI_EXETYPE) && !(flags & (SHGFI_USEFILEATTRIBUTES | SHGFI_PIDL | SHGFI_SYSICONINDEX)))
        return it.system ? 0 : exe_type(it.path);
    bool large = !(flags & SHGFI_SMALLICON);
    DWORD_PTR ret = 1;
    ustr ifile; int iidx = 0;
    LoadedMod mod;
    if (flags & (SHGFI_ICON | SHGFI_ICONLOCATION | SHGFI_SYSICONINDEX)) icon_location(it, &ifile, &iidx, &mod);
    if (flags & SHGFI_SYSICONINDEX) {
        int i = sys_index(ifile, iidx, &mod);
        if (have_info) local_info.iIcon = i;
        void *himl = nullptr;
        {
            tt::ScopedLock l(sys_lock);
            himl = large ? sys.large : sys.small;
        }
        ret = (DWORD_PTR)himl;
    }
    if (!have_info) return (flags & SHGFI_SYSICONINDEX) ? ret : (flags & (SHGFI_ICON | SHGFI_DISPLAYNAME | SHGFI_TYPENAME | SHGFI_ATTRIBUTES | SHGFI_ICONLOCATION)) ? 0 : ret;
    auto put = [](WCHAR *dst, size_t cap, const ustr &s) { size_t n = s.size() < cap - 1 ? s.size() : cap - 1; memcpy(dst, s.data(), n * 2); dst[n] = 0; };
    if (flags & SHGFI_ICON) {
        int size = large ? 32 : 16;
        HANDLE h = ifile.empty() ? nullptr : load_icon_mod(ifile, iidx, size, &mod);
        if (!h) { FN("user32", CopyImage, HANDLE (WINAPI *)(HANDLE, UINT, int, int, UINT)); FN("user32", LoadIconW, HANDLE (WINAPI *)(HMODULE, const WCHAR *));
                  h = CopyImage_(LoadIconW_(nullptr, (const WCHAR *)(uintptr_t)32512), 1, size, size, 0); }
        local_info.hIcon = h;
        local_info.iIcon = sys_index(ifile, iidx, &mod);
        if (!(flags & SHGFI_ATTRIBUTES)) local_info.dwAttributes = 0;
    }
    if (flags & SHGFI_DISPLAYNAME) put(local_info.szDisplayName, 260, (flags & SHGFI_PIDL) && !loc.file ? ustr((const char16_t *)tt_shell::last_name(loc, path, 0).c_str()) : display_name(it));
    if (flags & SHGFI_TYPENAME) put(local_info.szTypeName, 80, type_name(it));
    if (flags & SHGFI_ICONLOCATION) { put(local_info.szDisplayName, 260, ifile); local_info.iIcon = iidx; }
    if (flags & SHGFI_ATTRIBUTES) {
        if ((flags & SHGFI_USEFILEATTRIBUTES) && !(flags & SHGFI_PIDL)) {
            /* Win11 26100 (S132-WO-64 & S150-WO-40): map attrs only with SHGFI_ATTR_SPECIFIED; otherwise 0. */
            if (flags & SHGFI_ATTR_SPECIFIED) {
                DWORD a = 0;
                if (it.attrs & FILE_ATTRIBUTE_READONLY_)   a |= 0x00040000u /* SFGAO_READONLY */;
                if (it.attrs & FILE_ATTRIBUTE_HIDDEN_)     a |= 0x00080000u /* SFGAO_HIDDEN */;
                if (it.attrs & FILE_ATTRIBUTE_DIRECTORY_)  a |= 0x20000000u /* SFGAO_FOLDER */;
                if (it.attrs & FILE_ATTRIBUTE_COMPRESSED_) a |= 0x04000000u /* SFGAO_COMPRESSED */;
                if (it.attrs & FILE_ATTRIBUTE_ENCRYPTED_)  a |= 0x00002000u /* SFGAO_ENCRYPTED */;
                local_info.dwAttributes = a & local_info.dwAttributes;
            } else {
                local_info.dwAttributes = 0;
            }
            if (!(flags & (SHGFI_TYPENAME | SHGFI_DISPLAYNAME | SHGFI_ICON | SHGFI_ICONLOCATION | SHGFI_SYSICONINDEX)))
                tt_set_last_error(ERROR_FILE_NOT_FOUND);
            else
                tt_set_last_error(0);
        } else {
            if (!(flags & SHGFI_PIDL)) {
                loc.kind = tt_shell::Ns::Fs;
                loc.path.assign(W(it.path), it.path.size());
                if (loc.path.size() == 2 && it.drive) loc.path += u'\\';
                loc.dir = it.folder;
                loc.file = !it.drive;
            }
            DWORD a = tt_shell::attributes(loc, (flags & SHGFI_ATTR_SPECIFIED) ? local_info.dwAttributes : ~0u);
            local_info.dwAttributes = (flags & SHGFI_ATTR_SPECIFIED) ? a & local_info.dwAttributes : a;
        }
    } else if (flags & SHGFI_USEFILEATTRIBUTES) {
        tt_set_last_error(0);
    }
    if (!tt_probe_poke_copy(info, &local_info, sizeof(local_info))) {
        if (local_info.hIcon) {
            FN("user32", DestroyIcon, BOOL (WINAPI *)(HANDLE));
            if (DestroyIcon_) DestroyIcon_(local_info.hIcon);
        }
        return (flags & SHGFI_SYSICONINDEX) ? ret : 0;
    }
    return ret;
}

/* shell_ext.cpp: the place of a system icon (IDI_*) in the system image lists */
int tt_shfileinfo_stock_index(UINT res)
{
    LoadedMod mod;
    return sys_index(ustr(), 0, &mod, res);
}

/* ExtractIcon(Ex): real icons. ExtractIcon: one large icon; index -1 counts the icons; 1 (as a
 * HICON) when the file is not an icon source */
static UINT icon_count_mod(const ustr &f, LoadedMod *mod)
{
    if (is_ico(f)) return 1u;
    if (mod->open(f)) {
        UINT n = (UINT)mod->groups().size();
        if (n) return n;
    }
    return builtin_stock_icons(f, nullptr);
}
static WINAPI HANDLE tt_ExtractIconW(HINSTANCE inst, const WCHAR *file, UINT index)
{
    (void)inst;
    if (!file) return nullptr;
    size_t flen = 0;
    if (!tt_safe_wcsnlen(file, 32768, &flen) || flen == 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    ustr f;
    if (!tt::try_str_reset_resize(f, flen) || !tt_probe_peek_copy(&f[0], file, flen * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    LoadedMod mod;
    if ((int)index == -1) return (HANDLE)(uintptr_t)icon_count_mod(f, &mod);
    FN("user32", GetSystemMetrics, int (WINAPI *)(int));
    return load_icon_mod(f, (int)index, GetSystemMetrics_(11 /* SM_CXICON */), &mod);
}
static WINAPI HANDLE tt_ExtractIconA(HINSTANCE inst, const char *file, UINT index)
{
    if (!file) return nullptr;
    size_t flen = 0;
    if (!tt_safe_strnlen(file, 1, 32768, &flen) || flen == 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    WCHAR *w = tt_acp2w(file, (int)flen);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    HANDLE r = tt_ExtractIconW(inst, w, index);
    free(w);
    return r;
}
static WINAPI UINT tt_ExtractIconExW(const WCHAR *file, int index, HANDLE *large, HANDLE *small, UINT n)
{
    if (!file) return 0;
    size_t flen = 0;
    if (!tt_safe_wcsnlen(file, 32768, &flen) || flen == 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0xFFFFFFFFu; }
    ustr f;
    if (!tt::try_str_reset_resize(f, flen) || !tt_probe_peek_copy(&f[0], file, flen * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0xFFFFFFFFu;
    }
    LoadedMod mod;
    UINT total = icon_count_mod(f, &mod);
    if (index == -1 && !large && !small) return total;
    if (n > 0) {
        size_t bytes = 0;
        if (!tt::checked_mul<size_t>(n, sizeof(HANDLE), &bytes) ||
            (large && !tt_mem_writable(large, bytes)) ||
            (small && !tt_mem_writable(small, bytes))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return 0xFFFFFFFFu;
        }
    }
    if (total == 0) {
        FN("kernel32", GetFileAttributesW, DWORD (WINAPI *)(const WCHAR *));
        if (GetFileAttributesW_ && GetFileAttributesW_(W(f)) == 0xFFFFFFFFu) return 0xFFFFFFFFu;
    }
    FN("user32", GetSystemMetrics, int (WINAPI *)(int));
    int cl = GetSystemMetrics_(11), cs = GetSystemMetrics_(49 /* SM_CXSMICON */);
    FN("user32", DestroyIcon, BOOL (WINAPI *)(HANDLE));
    UINT got = 0;
    for (UINT i = 0; i < n; i++) {
        int k = index;
        if (index >= 0) {
            if (i > (uint32_t)INT32_MAX || !tt::checked_add<int>(index, (int)i, &k)) break;
        }
        HANDLE l = large ? load_icon_mod(f, k, cl, &mod) : nullptr, s = small ? load_icon_mod(f, k, cs, &mod) : nullptr;
        if ((large && !l) || (small && !s)) {
            if (l) DestroyIcon_(l);
            if (s) DestroyIcon_(s);
            break;
        }
        if ((large && !tt_probe_poke_copy(large + i, &l, sizeof(l))) ||
            (small && !tt_probe_poke_copy(small + i, &s, sizeof(s)))) {
            if (l) DestroyIcon_(l);
            if (s) DestroyIcon_(s);
            break;
        }
        got++;
        if (index < 0) break;
    }
    return got;
}
static WINAPI UINT tt_ExtractIconExA(const char *file, int index, HANDLE *large, HANDLE *small, UINT n)
{
    if (!file) return 0;
    size_t flen = 0;
    if (!tt_safe_strnlen(file, 1, 32768, &flen) || flen == 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0xFFFFFFFFu; }
    WCHAR *w = tt_acp2w(file, (int)flen);
    if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0xFFFFFFFFu; }
    UINT r = tt_ExtractIconExW(w, index, large, small, n);
    free(w);
    return r;
}

static WINAPI UINT tt_SHExtractIconsW(const WCHAR *file, int index, int cx, int cy, HANDLE *icons, UINT *ids, UINT count, UINT flags)
{
    (void)flags;
    size_t flen = 0;
    if (!file || !tt_safe_wcsnlen(file, 32768, &flen)) return 0;
    if (flen == 0) return 0xFFFFFFFFu;
    ustr f;
    if (!tt::try_str_reset_resize(f, flen) || !tt_probe_peek_copy(&f[0], file, flen * sizeof(WCHAR))) return 0;
    LoadedMod mod;
    UINT total = icon_count_mod(f, &mod);
    if (!icons) {
        if (total == 0) {
            FN("kernel32", GetFileAttributesW, DWORD (WINAPI *)(const WCHAR *));
            if (GetFileAttributesW_ && GetFileAttributesW_(W(f)) == 0xFFFFFFFFu) return 0xFFFFFFFFu;
        }
        return total;
    }
    if (count == 0) return 0;
    size_t icon_bytes = 0;
    if (!tt::checked_mul<size_t>(count, sizeof(HANDLE), &icon_bytes) || !tt_mem_writable(icons, icon_bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0xFFFFFFFFu;
    }
    size_t id_bytes = 0;
    if (ids) {
        if (!tt::checked_mul<size_t>(count, sizeof(UINT), &id_bytes) || !tt_mem_writable(ids, id_bytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return 0xFFFFFFFFu;
        }
    }
    if (total == 0) {
        FN("kernel32", GetFileAttributesW, DWORD (WINAPI *)(const WCHAR *));
        if (GetFileAttributesW_ && GetFileAttributesW_(W(f)) == 0xFFFFFFFFu) return 0xFFFFFFFFu;
    }
    memset(icons, 0, icon_bytes);
    if (ids) memset(ids, 0, id_bytes);
    uint32_t cx_lo = (uint32_t)cx & 0xFFFFu, cy_lo = (uint32_t)cy & 0xFFFFu;
    uint32_t cx_hi = ((uint32_t)cx >> 16) & 0xFFFFu, cy_hi = ((uint32_t)cy >> 16) & 0xFFFFu;
    int sz_lo = (int)(cx_lo ? cx_lo : (cy_lo ? cy_lo : 32u));
    int sz_hi = (int)(cx_hi ? cx_hi : (cy_hi ? cy_hi : 0u));
    if (sz_hi > 0 && (count & 1u)) return 0;
    FN("user32", DestroyIcon, BOOL (WINAPI *)(HANDLE));
    UINT got = 0;
    if (sz_hi > 0 && count >= 2) {
        for (UINT i = 0; i + 1 < count; i += 2) {
            int k = index;
            if (index >= 0) {
                uint32_t step = i / 2;
                if (step > (uint32_t)INT32_MAX || !tt::checked_add<int>(index, (int)step, &k)) break;
            }
            HANDLE h1 = load_icon_mod(f, k, sz_lo, &mod);
            if (!h1) break;
            HANDLE h2 = load_icon_mod(f, k, sz_hi, &mod);
            UINT id1 = (UINT)(index < 0 ? (int)i : k);
            if (!tt_probe_poke_copy(icons + i, &h1, sizeof(h1)) || (ids && !tt_probe_poke_copy(ids + i, &id1, sizeof(id1)))) {
                if (DestroyIcon_) { DestroyIcon_(h1); if (h2) DestroyIcon_(h2); }
                break;
            }
            got++;
            if (!h2) break;
            UINT id2 = (UINT)(index < 0 ? (int)(i + 1) : k);
            if (!tt_probe_poke_copy(icons + i + 1, &h2, sizeof(h2)) || (ids && !tt_probe_poke_copy(ids + i + 1, &id2, sizeof(id2)))) {
                if (DestroyIcon_) DestroyIcon_(h2);
                break;
            }
            got++;
            if (index < 0) break;
        }
    } else {
        for (UINT i = 0; i < count; i++) {
            int k = index;
            if (index >= 0) {
                if (i > (uint32_t)INT32_MAX || !tt::checked_add<int>(index, (int)i, &k)) break;
            }
            HANDLE h = load_icon_mod(f, k, sz_lo, &mod);
            if (!h) break;
            UINT id = (UINT)(index < 0 ? (int)i : k);
            if (!tt_probe_poke_copy(icons + i, &h, sizeof(h)) || (ids && !tt_probe_poke_copy(ids + i, &id, sizeof(id)))) {
                if (DestroyIcon_) DestroyIcon_(h);
                break;
            }
            got++;
            if (index < 0) break;
        }
    }
    return got;
}

/* Internal hooks for shell32_ui.cpp (system image lists and icon loader) */
void tt_shfileinfo_get_image_lists(void **large_out, void **small_out)
{
    LoadedMod mod;
    sys_index(ustr{}, 0, &mod, 32512 /* IDI_APPLICATION */);
    tt::ScopedLock l(sys_lock);
    if (large_out) *large_out = sys.large;
    if (small_out) *small_out = sys.small;
}
int tt_shfileinfo_cached_index(const WCHAR *path, int index)
{
    LoadedMod mod;
    ustr f = path ? ustr((const char16_t *)path) : ustr{};
    return sys_index(f, index, &mod);
}
HANDLE tt_shfileinfo_load_icon(const WCHAR *path, int index, int size)
{
    if (!path || !*path) return nullptr;
    LoadedMod mod;
    return load_icon_mod(ustr((const char16_t *)path), index, size, &mod);
}

TT_EXPORTS("shell32", shfileinfo, TT_X(SHGetFileInfoW), TT_X(ExtractIconW), TT_X(ExtractIconA), TT_X(ExtractIconExW), TT_X(ExtractIconExA), TT_X(SHExtractIconsW))
