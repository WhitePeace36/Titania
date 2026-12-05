/*
 * version.dll: version resources.
 *
 * GetFileVersionInfo reads RT_VERSION straight from the PE file on disk. Titania's builtin DLLs
 * have no files: for them a version block is synthesised with the Windows 10 22H2 file version
 * (10.0.19041.x, matching the build GetVersionEx reports), which is what programs that check
 * kernel32.dll's version expect. VerQueryValue walks the VS_VERSIONINFO tree; the ANSI variant
 * converts strings into the spare half of the buffer, as Windows does.
 */
#include "titania.h"
#include "fingerprint.h"
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <wctype.h>
#include <algorithm>
#include <unistd.h>
#include <string>
#include <vector>

extern bool tt_is_builtin_dll(const char *lname);

bool tt_builtin_image_at(const char *unix_path);   /* builtin_programs.cpp */
namespace {
/* ---- reading RT_VERSION from a PE file */
bool read_file(const char *path, std::vector<uint8_t> &out)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) || st.st_size < 64 || st.st_size > (1LL << 31)) { close(fd); return false; }
    out.resize((size_t)st.st_size);
    size_t got = 0;
    while (got < out.size()) { ssize_t r = read(fd, out.data() + got, out.size() - got); if (r <= 0) break; got += (size_t)r; }
    close(fd);
    return got == out.size();
}
/* a file's bytes: read into memory, or mapped */
struct bytes {
    const uint8_t *p; size_t n;
    bytes(const std::vector<uint8_t> &v) : p(v.data()), n(v.size()) {}
    bytes(const uint8_t *p_, size_t n_) : p(p_), n(n_) {}
    size_t size() const { return n; }
    const uint8_t *data() const { return p; }
    uint8_t operator[](size_t i) const { return p[i]; }
};
template <class T> bool rd(const bytes &f, size_t off, T *v) { if (off > f.size() || sizeof(T) > f.size() - off) return false; memcpy(v, f.data() + off, sizeof(T)); return true; }
/* the file offset of an RVA */
bool rva_to_off(const bytes &f, size_t sec_off, int nsec, uint32_t rva, size_t *off)
{
    for (int i = 0; i < nsec; i++) {
        uint32_t vaddr, vsize, raw, rawsize;
        if ((size_t)i * 40 > f.size() || sec_off > f.size() - (size_t)i * 40) return false;
        size_t s = sec_off + (size_t)i * 40;
        if (!rd(f, s + 12, &vaddr) || !rd(f, s + 8, &vsize) || !rd(f, s + 20, &raw) || !rd(f, s + 16, &rawsize)) return false;
        uint32_t size = vsize > rawsize ? vsize : rawsize;
        if (rva >= vaddr && rva - vaddr < size) {
            uint64_t o = (uint64_t)raw + (uint64_t)(rva - vaddr);
            if (o > f.size()) return false;
            *off = (size_t)o;
            return true;
        }
    }
    return false;
}
bool version_resource(const bytes &f, std::vector<uint8_t> &out)
{
    uint32_t pe; uint16_t nsec, optsize, magic;
    if (f.size() < 64 || f[0] != 'M' || f[1] != 'Z' || !rd(f, 0x3C, &pe)) return false;
    size_t pe_s = pe;
    if (pe_s > f.size() || f.size() - pe_s < 26 || !rd(f, pe_s + 6, &nsec) || !rd(f, pe_s + 20, &optsize) || !rd(f, pe_s + 24, &magic)) return false;
    size_t dd_off = 24 + (magic == 0x20B ? 112 : 96);
    if (f.size() - pe_s < dd_off + 24) return false;
    size_t dd = pe_s + dd_off;   /* the data directories */
    uint32_t res_rva, res_size;
    if (!rd(f, dd + 2 * 8, &res_rva) || !rd(f, dd + 2 * 8 + 4, &res_size) || !res_rva) return false;
    if (f.size() - pe_s < (size_t)24 + optsize) return false;
    size_t sec_off = pe_s + 24 + optsize;
    size_t root;
    if (!rva_to_off(f, sec_off, nsec, res_rva, &root)) return false;
    /* type 16 (RT_VERSION) -> first name -> first language */
    auto find = [&](size_t dir, bool by_id, uint32_t id, size_t *child) {
        uint16_t named, ids;
        if (dir > f.size() || f.size() - dir < 16 || !rd(f, dir + 12, &named) || !rd(f, dir + 14, &ids)) return false;
        int total = (int)named + (int)ids;
        for (int i = 0; i < total; i++) {
            uint32_t name, data;
            if ((size_t)i * 8 > f.size() - dir - 16) return false;
            if (!rd(f, dir + 16 + (size_t)i * 8, &name) || !rd(f, dir + 20 + (size_t)i * 8, &data)) return false;
            if (by_id && ((name & 0x80000000) || name != id)) continue;
            uint32_t rel = data & 0x7FFFFFFFu;
            if (rel > f.size() - root) return false;
            *child = root + rel;
            return true;
        }
        return false;
    };
    size_t t, n, l;
    if (!find(root, true, 16, &t) || !find(t, false, 0, &n) || !find(n, false, 0, &l)) return false;
    uint32_t data_rva, data_size;
    size_t data_off;
    if (!rd(f, l, &data_rva) || !rd(f, l + 4, &data_size) || !rva_to_off(f, sec_off, nsec, data_rva, &data_off) || data_off > f.size() || data_size > f.size() - data_off) return false;
    out.assign(f.data() + data_off, f.data() + data_off + data_size);
    return true;
}

/* ---- building a VS_VERSIONINFO */
struct node { std::u16string key; std::vector<uint8_t> value; bool text; std::vector<node> children; };
void align4(std::vector<uint8_t> &o) { while (o.size() % 4) o.push_back(0); }
void emit(const node &n, std::vector<uint8_t> &o)
{
    size_t start = o.size();
    uint16_t hdr[3] = { 0, (uint16_t)(n.text ? n.value.size() / 2 : n.value.size()), (uint16_t)(n.text ? 1 : 0) };
    o.insert(o.end(), (uint8_t *)hdr, (uint8_t *)hdr + 6);
    const uint8_t *k = (const uint8_t *)n.key.c_str();
    o.insert(o.end(), k, k + (n.key.size() + 1) * 2);
    align4(o);
    o.insert(o.end(), n.value.begin(), n.value.end());
    align4(o);
    for (const node &c : n.children) { emit(c, o); align4(o); }
    uint16_t len = (uint16_t)(o.size() - start);
    memcpy(&o[start], &len, 2);
}
node str(const char16_t *k, const std::string &v)
{
    tt::U16 w(v.c_str());
    node n; n.key = k; n.text = true;
    const uint8_t *p = (const uint8_t *)w.c_str();
    n.value.assign(p, p + (tt_wcslen(w.c_str()) + 1) * 2);
    return n;
}
/* FileDescription of the system32 file a builtin stands in for (Windows 10 22H2's strings); others: the
 * upper-case file name, as several Microsoft DLLs have (OLEAUT32.DLL) */
std::string description(const std::string &lfile)
{
    static const char *const known[][2] = {
        { "kernel32.dll", "Windows NT BASE API Client DLL" }, { "kernelbase.dll", "Windows NT BASE API Client DLL" },
        { "ntdll.dll", "NT Layer DLL" }, { "user32.dll", "Multi-User Windows USER API Client DLL" },
        { "gdi32.dll", "GDI Client DLL" }, { "advapi32.dll", "Advanced Windows 32 Base API" },
        { "shell32.dll", "Windows Shell Common Dll" }, { "ole32.dll", "Microsoft OLE for Windows" },
        { "combase.dll", "Microsoft COM for Windows" }, { "comctl32.dll", "User Experience Controls Library" },
        { "comdlg32.dll", "Common Dialogs DLL" }, { "shlwapi.dll", "Shell Light-weight Utility Library" },
        { "ws2_32.dll", "Windows Socket 2.0 32-Bit DLL" }, { "wininet.dll", "Internet Extensions for Win32" },
        { "winhttp.dll", "Windows HTTP Services" }, { "winmm.dll", "MCI API DLL" },
        { "version.dll", "Version Checking and File Installation Libraries" }, { "msvcrt.dll", "Windows NT CRT DLL" },
        { "ucrtbase.dll", "Microsoft\u00AE C Runtime Library" }, { "d3d9.dll", "Direct3D 9 Runtime" },
        { "d3d10.dll", "Direct3D 10 Runtime" }, { "d3d10_1.dll", "Direct3D 10.1 Runtime" },
        { "d3d10core.dll", "Direct3D 10 Runtime" }, { "d3d11.dll", "Direct3D 11 Runtime" },
        { "d3d12.dll", "Direct3D 12 Runtime" }, { "dxgi.dll", "DirectX Graphics Infrastructure" },
        { "ddraw.dll", "Microsoft DirectDraw" }, { "dsound.dll", "DirectSound" },
        { "dinput.dll", "Microsoft DirectInput" }, { "dinput8.dll", "Microsoft DirectInput" },
        { "xinput1_3.dll", "Microsoft Common Controller API" }, { "xinput1_4.dll", "Microsoft Common Controller API" },
        { "xinput9_1_0.dll", "XNA Common Controller" }, { "crypt32.dll", "Crypto API32" },
        { "bcrypt.dll", "Windows Cryptographic Primitives Library" }, { "secur32.dll", "Security Support Provider Interface" },
        { "setupapi.dll", "Windows Setup API" }, { "imm32.dll", "Multi-User Windows IMM32 API Client DLL" },
        { "dbghelp.dll", "Windows Image Helper" }, { "psapi.dll", "Process Status Helper" },
        { "iphlpapi.dll", "IP Helper API" }, { "uxtheme.dll", "Microsoft UxTheme Library" },
        { "dwmapi.dll", "Microsoft Desktop Window Manager API" }, { "mmdevapi.dll", "MMDevice API" },
        { "audioses.dll", "Audio Session" },
        { "xaudio2_9.dll", "XAudio2 Game Audio API" }, { "opengl32.dll", "OpenGL Client DLL" },
        { "wintrust.dll", "Microsoft Trust Verification APIs" }, { "rpcrt4.dll", "Remote Procedure Call Runtime" },
        { "userenv.dll", "Userenv" }, { "powrprof.dll", "Power Profile Helper DLL" }, { "hid.dll", "Hid User Library" },
        { "msi.dll", "Windows Installer" }, { "quartz.dll", "DirectShow Runtime." },
        { "mfplat.dll", "Media Foundation Platform DLL" }, { "rtworkq.dll", "RealTime WorkQueue DLL" },
        { "dnsapi.dll", "DNS Client API DLL" },
        { "netapi32.dll", "Net Win32 API DLL" }, { "gdiplus.dll", "Microsoft GDI+" },
        { "urlmon.dll", "OLE32 Extensions for Win32" }, { "oleaut32.dll", "OLEAUT32.DLL" },
        { "mscoree.dll", "Microsoft .NET Runtime Execution Engine" },
        /* the builtin programs' stubs (builtin_programs.cpp) */
        { "msiexec.exe", "Windows\u00AE installer" }, { "regsvr32.exe", "Microsoft(C) Register Server" },
        { "netsh.exe", "Network Command Shell" }, { "explorer.exe", "Windows Explorer" },
        { "svchost.exe", "Host Process for Windows Services" }, { "schtasks.exe", "Task Scheduler Configuration Tool" },
    };
    for (auto &k : known) if (lfile == k[0]) return k[1];
    std::string u;
    for (char c : lfile) u += (char)toupper((unsigned char)c);
    return u;
}

/* the block a system32 file of the Windows build Titania reports has (bug: CompanyName/ProductName "Titania",
 * FileVersion "... (Titania)", FileDescription "Titania builtin ..." told a program what it runs on) */
/* InternalName and OriginalFilename: the file's own name, lower case. Windows 10's default GetFileVersionInfo returns the
 * .mui's table for many system32 files (OriginalFilename "KERNEL32.DLL.MUI", InternalName "kernel32", casing per file);
 * not taken over without a verified 19045 dump to build a per-file table from (review 170 L2). */
std::vector<uint8_t> synth(const std::string &file)
{
    const uint32_t ms = (TT_WIN_MAJOR << 16) | TT_WIN_MINOR, ls = (19041u << 16) | TT_WIN_UBR;   /* 22H2's files are 10.0.19041.UBR */
    std::string lfile;
    for (char c : file) lfile += (char)tolower((unsigned char)c);
    bool exe = lfile.size() > 4 && lfile.compare(lfile.size() - 4, 4, ".exe") == 0;
    node root; root.key = u"VS_VERSION_INFO"; root.text = false;
    uint32_t fixed[13] = { 0xFEEF04BD, 0x10000, ms, ls, ms, ls, 0x3F, 0, 0x40004 /* VOS_NT_WINDOWS32 */,
                           exe ? 1u /* VFT_APP */ : 2u /* VFT_DLL */, 0, 0, 0 };
    root.value.assign((uint8_t *)fixed, (uint8_t *)fixed + sizeof fixed);
    node sfi; sfi.key = u"StringFileInfo"; sfi.text = true;
    node table; table.key = u"040904B0"; table.text = true;
    const std::string ver = "10.0.19041." TT_FP_STR(TT_WIN_UBR);
    table.children = { str(u"CompanyName", "Microsoft Corporation"), str(u"FileDescription", description(lfile)),
                       str(u"FileVersion", ver + " (WinBuild.160101.0800)"), str(u"InternalName", lfile),
                       str(u"LegalCopyright", "\u00A9 Microsoft Corporation. All rights reserved."), str(u"OriginalFilename", lfile),
                       str(u"ProductName", "Microsoft\u00AE Windows\u00AE Operating System"), str(u"ProductVersion", ver) };
    sfi.children = { table };
    node vfi; vfi.key = u"VarFileInfo"; vfi.text = true;
    node tr; tr.key = u"Translation"; tr.text = false;
    uint16_t lang[2] = { 0x0409, 0x04B0 }; tr.value.assign((uint8_t *)lang, (uint8_t *)lang + 4);
    vfi.children = { tr };
    root.children = { sfi, vfi };
    std::vector<uint8_t> o;
    emit(root, o);
    return o;
}

/* the version block of a file, or false with the error set */
bool block_of(LPCWSTR file, std::vector<uint8_t> &out)
{
    if (!file || !*file) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    tt::U8 name(file);
    std::string n = name.c_str();
    size_t slash = n.find_last_of("\\/");
    std::string base = slash == std::string::npos ? n : n.substr(slash + 1), lbase;
    for (char c : base) lbase += (char)tolower((unsigned char)c);
    std::string stem = lbase.size() > 4 && lbase.compare(lbase.size() - 4, 4, ".dll") == 0 ? lbase.substr(0, lbase.size() - 4) : lbase;
    char *u = tt_win_to_unix(n.c_str());
    /* a builtin's system32 file (review 216 L2: a base DLL's is 2 MB of mostly zeros, read per call): no resources,
     * the synthesised block without reading it */
    if (u && tt_builtin_image_at(u) && tt_is_builtin_dll(stem.c_str())) { free(u); out = synth(base); return true; }
    std::vector<uint8_t> f;
    bool have_file = u && read_file(u, f);
    free(u);
    if (!have_file && slash == std::string::npos) {   /* a bare name: the module search path */
        typedef DWORD (WINAPI *sp_t)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, LPWSTR, LPWSTR *);
        WCHAR full[1024];
        if (((sp_t)tt_builtin_lookup("kernel32", "SearchPathW"))(nullptr, file, nullptr, 1024, full, nullptr)) {
            tt::U8 fu(full); char *uu = tt_win_to_unix(fu.c_str());
            have_file = uu && read_file(uu, f);
            free(uu);
        }
    }
    if (have_file && version_resource(f, out)) return true;
    /* a game's amd_ags DLL the builtin stands in for (src/amd_ags.cpp) is the game's file: without a version
     * resource (AGS 4.0.3, 6.0) it has none, as on Windows (bug: it got Titania's synthesised block) */
    bool ags_file = have_file && (stem == "amd_ags_x64" || stem == "amd_ags_x86");
    if (tt_is_builtin_dll(stem.c_str()) && !ags_file) { out = synth(base); return true; }
    tt_set_last_error(have_file ? 1813 /* ERROR_RESOURCE_TYPE_NOT_FOUND */ : 2);
    return false;
}

/* ---- walking the tree */
struct view { const uint8_t *p; uint16_t len, vlen, type; const uint8_t *key; size_t key_len; const uint8_t *value; size_t vbytes; const uint8_t *children; };
bool parse(const uint8_t *p, const uint8_t *end, view *v)
{
    if (p > end || (size_t)(end - p) < 6) return false;
    memcpy(&v->len, p, 2); memcpy(&v->vlen, p + 2, 2); memcpy(&v->type, p + 4, 2);
    if (v->len < 6 || (size_t)v->len > (size_t)(end - p)) return false;
    const uint8_t *node_end = p + v->len;
    v->p = p; v->key = p + 6;
    const uint8_t *q = p + 6;
    bool nul_found = false;
    while (q + 2 <= node_end) {
        if (!q[0] && !q[1]) { nul_found = true; break; }
        q += 2;
    }
    if (!nul_found) return false;
    v->key_len = (size_t)(q - (p + 6)) / 2;
    q += 2;
    size_t val_off = ((size_t)(q - p) + 3) & ~(size_t)3;
    size_t vbytes = v->type == 1 ? (size_t)v->vlen * 2 : (size_t)v->vlen;
    if (val_off > v->len) {
        if (vbytes) return false;
        val_off = v->len;
    }
    if (vbytes > (size_t)v->len - val_off) return false;
    v->value = p + val_off;
    v->vbytes = vbytes;
    size_t ch_off = (val_off + vbytes + 3) & ~(size_t)3;
    v->children = ch_off <= v->len ? p + ch_off : node_end;
    return true;
}
bool key_eq(const view &v, const std::u16string &want)
{
    if (v.key_len != want.size()) return false;
    for (size_t i = 0; i < v.key_len; i++) {
        char16_t kc;
        memcpy(&kc, v.key + i * 2, 2);
        if (towlower(kc) != towlower(want[i])) return false;
    }
    return true;
}
bool query(const uint8_t *block, const std::u16string &path, const uint8_t **val, UINT *len, bool *text)
{
    view v;
    uint16_t total; memcpy(&total, block, 2);
    if (total < 6) return false;
    const uint8_t *end = block + total;
    if (!parse(block, end, &v)) return false;
    size_t pos = 0;
    while (pos < path.size() && path[pos] == u'\\') pos++;
    while (pos < path.size()) {
        size_t next = path.find(u'\\', pos);
        std::u16string part = path.substr(pos, next == std::u16string::npos ? std::u16string::npos : next - pos);
        pos = next == std::u16string::npos ? path.size() : next + 1;
        if (part.empty()) continue;
        const uint8_t *c = v.children, *cend = v.p + v.len;
        bool found = false;
        while (c <= cend && (size_t)(cend - c) >= 6) {
            view cv;
            if (!parse(c, cend, &cv)) break;
            if (key_eq(cv, part)) { v = cv; found = true; break; }
            size_t step = ((size_t)cv.len + 3) & ~(size_t)3;
            if (step > (size_t)(cend - c)) break;
            c += step;
        }
        if (!found) return false;
    }
    *val = v.value; *len = v.vlen; *text = v.type == 1;
    return true;
}
}

/* anticheat.cpp: a string of the first string table of a PE file's version resource ("ProductName"), as
 * GetFileVersionInfo + VerQueryValue("\\StringFileInfo\\<first translation>\\<key>") give it. The file is
 * mapped, not read: programs can be large. False: no such file, resource or string. */
bool tt_pe_version_string(const char *unix_path, const char16_t *key, std::string &out)
{
    out.clear();
    /* O_NONBLOCK: a FIFO with the name must not block process start; only the headers and the resource section
     * are read (a mapped file truncated by another process meanwhile would be a SIGBUS) (review 88 L5) */
    int fd = unix_path ? open(unix_path, O_RDONLY | O_NONBLOCK | O_CLOEXEC) : -1;
    if (fd < 0) return false;
    struct stat st;
    std::vector<uint8_t> f(4096);
    ssize_t hn = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size >= 64 ? pread(fd, f.data(), f.size(), 0) : -1;
    bool ok = false;
    if (hn >= 64) {
        f.resize((size_t)hn);
        bytes h(f);
        uint32_t pe = 0, res_rva = 0; uint16_t nsec = 0, optsize = 0, magic = 0;
        if (f[0] == 'M' && f[1] == 'Z' && rd(h, 0x3C, &pe) && (size_t)pe <= h.size() && h.size() - pe >= 26 &&
            rd(h, (size_t)pe + 6, &nsec) && rd(h, (size_t)pe + 20, &optsize) && rd(h, (size_t)pe + 24, &magic)) {
            size_t dd_off = 24 + (magic == 0x20B ? 112 : 96);
            if (h.size() - pe >= dd_off + 20 && rd(h, (size_t)pe + dd_off + 16, &res_rva) && res_rva && h.size() - pe >= (size_t)24 + optsize) {
                size_t sec_off = (size_t)pe + 24 + optsize;
                for (int i = 0; i < nsec; i++) {
                    if ((size_t)i * 40 > h.size() || sec_off > h.size() - (size_t)i * 40) break;
                    size_t s = sec_off + (size_t)i * 40;
                    uint32_t vaddr, vsize, raw, rawsize;
                    if (!rd(h, s + 12, &vaddr) || !rd(h, s + 8, &vsize) || !rd(h, s + 20, &raw) || !rd(h, s + 16, &rawsize)) break;
                    if (res_rva < vaddr || res_rva - vaddr >= (vsize > rawsize ? vsize : rawsize)) continue;
                    /* the resource section's bytes appended to the headers; its raw pointer moved there */
                    if (!rawsize || rawsize > (32u << 20)) break;
                    size_t at = f.size();
                    f.resize(at + rawsize);
                    ssize_t r = pread(fd, f.data() + at, rawsize, raw);
                    if (r <= 0) break;
                    f.resize(at + (size_t)r);
                    uint32_t nraw = (uint32_t)at;
                    memcpy(f.data() + s + 20, &nraw, 4);
                    ok = true;
                    break;
                }
            }
        }
    }
    close(fd);
    std::vector<uint8_t> block;
    ok = ok && version_resource(bytes(f), block);
    uint16_t total = 0;
    if (ok && block.size() >= 6) memcpy(&total, block.data(), 2);
    if (!ok || total < 6 || total > block.size()) return false;
    view root, sfi, table, str;
    const uint8_t *end = block.data() + total;
    if (!parse(block.data(), end, &root)) return false;
    auto child = [](const view &parent, const char16_t *want, view *found) {   /* want NULL: the first child */
        const uint8_t *c = parent.children, *cend = parent.p + parent.len;
        while (c <= cend && (size_t)(cend - c) >= 6) {
            view cv;
            if (!parse(c, cend, &cv)) return false;
            if (!want || key_eq(cv, want)) { *found = cv; return true; }
            size_t step = ((size_t)cv.len + 3) & ~(size_t)3;
            if (step > (size_t)(cend - c)) return false;
            c += step;
        }
        return false;
    };
    if (!child(root, u"StringFileInfo", &sfi) || !child(sfi, nullptr, &table) || !child(table, key, &str) || str.type != 1 || str.value > str.p + str.len) return false;
    size_t max = (size_t)(str.p + str.len - str.value) / 2, len = 0;
    std::u16string w;
    while (len < max && len < str.vlen) {
        char16_t ch;
        memcpy(&ch, str.value + len * 2, 2);
        if (!ch) break;
        w.push_back(ch);
        len++;
    }
    tt::U8 u((const WCHAR *)w.c_str());
    out = u.c_str();
    return true;
}

static size_t version_base_len(const std::vector<uint8_t> &b)
{
    uint16_t total = 0;
    if (b.size() >= 6) memcpy(&total, b.data(), 2);
    size_t raw = (total >= 6 && total <= b.size()) ? (size_t)total : b.size();
    return (raw + 3u) & ~(size_t)3u;
}
static WINAPI DWORD tt_GetFileVersionInfoSizeW(LPCWSTR file, DWORD *handle)
{
    if (handle) *handle = 0;
    std::vector<uint8_t> b;
    if (!block_of(file, b)) return 0;
    /* base VS_VERSIONINFO + 8-byte FE2X/capacity header + 2*base scratch tail (up to 4 bytes per UTF-16 unit) */
    size_t base = version_base_len(b);
    return (DWORD)(base * 3 + 8);
}
static WINAPI DWORD tt_GetFileVersionInfoSizeA(LPCSTR file, DWORD *handle) { tt::A16 w(file); return tt_GetFileVersionInfoSizeW(file ? w.c_str() : nullptr, handle); }
static WINAPI BOOL tt_GetFileVersionInfoW(LPCWSTR file, DWORD handle, DWORD n, void *data)
{
    (void)handle;
    std::vector<uint8_t> b;
    if (!data || !block_of(file, b)) return FALSE;
    memset(data, 0, n);
    size_t base = version_base_len(b);
    memcpy(data, b.data(), std::min<size_t>(n, std::min(b.size(), base)));
    if (n < base + 8) return TRUE;
    memcpy((uint8_t *)data + base, "FE2X", 4);   /* marks the scratch tail + records its byte capacity */
    uint32_t avail = (uint32_t)(n - (base + 8));
    memcpy((uint8_t *)data + base + 4, &avail, 4);
    return TRUE;
}
static WINAPI BOOL tt_GetFileVersionInfoA(LPCSTR file, DWORD handle, DWORD n, void *data) { tt::A16 w(file); return tt_GetFileVersionInfoW(file ? w.c_str() : nullptr, handle, n, data); }
static WINAPI DWORD tt_GetFileVersionInfoSizeExW(DWORD fl, LPCWSTR f, DWORD *h) { (void)fl; return tt_GetFileVersionInfoSizeW(f, h); }
static WINAPI BOOL tt_GetFileVersionInfoExW(DWORD fl, LPCWSTR f, DWORD h, DWORD n, void *d) { (void)fl; return tt_GetFileVersionInfoW(f, h, n, d); }
static WINAPI DWORD tt_GetFileVersionInfoSizeExA(DWORD fl, LPCSTR f, DWORD *h) { (void)fl; return tt_GetFileVersionInfoSizeA(f, h); }
static WINAPI BOOL tt_GetFileVersionInfoExA(DWORD fl, LPCSTR f, DWORD h, DWORD n, void *d) { (void)fl; return tt_GetFileVersionInfoA(f, h, n, d); }
/* undocumented (version.dll, kernelbase): GetFileVersionInfo on an open file handle */
static WINAPI BOOL tt_GetFileVersionInfoByHandle(DWORD flags, HANDLE file, DWORD n, void *data)
{
    (void)flags;
    if (!data || !n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    typedef DWORD (WINAPI *gfp_t)(HANDLE, WCHAR *, DWORD, DWORD);
    auto gfp = (gfp_t)tt_builtin_lookup("kernel32", "GetFinalPathNameByHandleW");
    WCHAR path[1024];
    DWORD len = gfp ? gfp(file, path, 1024, 0) : 0;
    if (!len || len >= 1024) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    const WCHAR *p = path;
    if (len > 4 && p[0] == '\\' && p[1] == '\\' && p[2] == '?' && p[3] == '\\') p += 4;   /* \\?\C:\... */
    return tt_GetFileVersionInfoW(p, 0, n, data);
}
static WINAPI BOOL tt_VerQueryValueW(const void *block, LPCWSTR sub, void **out, UINT *len)
{
    if (!block || !sub || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    const uint8_t *v; UINT n; bool text;
    if (!query((const uint8_t *)block, (const char16_t *)sub, &v, &n, &text)) { *out = nullptr; if (len) *len = 0; tt_set_last_error(1813); return FALSE; }
    *out = (void *)v;
    if (len) *len = n;   /* characters for strings, bytes for binary values */
    return TRUE;
}
static WINAPI BOOL tt_VerQueryValueA(const void *block, LPCSTR sub, void **out, UINT *len)
{
    if (!block || !sub || !out) return FALSE;
    tt::A16 w(sub);
    const uint8_t *v; UINT n; bool text;
    if (!query((const uint8_t *)block, (const char16_t *)w.c_str(), &v, &n, &text)) { *out = nullptr; if (len) *len = 0; return FALSE; }
    if (!text) { *out = (void *)v; if (len) *len = n; return TRUE; }
    /* the ANSI copy lives in the FE2X-marked scratch tail after the VS_VERSIONINFO block */
    uint16_t total = 0;
    memcpy(&total, block, 2);
    size_t base = ((size_t)total + 3u) & ~(size_t)3u;
    const uint8_t *hdr = (const uint8_t *)block + base;
    if (!tt_mem_readable(hdr, 8) || memcmp(hdr, "FE2X", 4) != 0) {
        *out = nullptr;
        if (len) *len = 0;
        return FALSE;
    }
    uint32_t scratch_cap = 0;
    memcpy(&scratch_cap, hdr + 4, 4);
    if (!scratch_cap) { *out = nullptr; if (len) *len = 0; return FALSE; }
    if (!n) {
        static const char empty_str[1] = "";
        *out = (void *)empty_str;
        if (len) *len = 0;
        return TRUE;
    }
    size_t off = (size_t)(v - (const uint8_t *)block);
    size_t vbytes = (size_t)n * 2;
    size_t scratch_off, slot_cap;
    if (scratch_cap >= base * 2) { scratch_off = off * 2; slot_cap = vbytes ? vbytes * 2 : 1; }
    else if (scratch_cap >= base) { scratch_off = off; slot_cap = vbytes ? vbytes : 1; }
    else { scratch_off = off / 2; slot_cap = n ? (size_t)n : 1; }
    if (scratch_off >= scratch_cap) { *out = nullptr; if (len) *len = 0; return FALSE; }
    size_t cap = std::min<size_t>(slot_cap, scratch_cap - scratch_off);
    char *dst = (char *)block + base + 8 + scratch_off;
    /* copy UTF-16 value up to NUL or n code units (unaligned-safe) */
    std::vector<WCHAR> wtmp;
    wtmp.reserve(n);
    for (UINT i = 0; i < n; i++) {
        WCHAR ch;
        memcpy(&ch, v + (size_t)i * 2, 2);
        if (!ch) break;
        wtmp.push_back(ch);
    }
    int written = 0;
    if (!wtmp.empty() && cap > 1) {
        int r = tt_utf16_to_acp(wtmp.data(), (int)wtmp.size(), dst, (int)(cap - 1));
        if (r >= 0) {
            written = r;
        } else {
            /* fits partially: convert code units one by one up to cap - 1 without overflowing or leaving unterminated */
            for (size_t i = 0; i < wtmp.size(); ) {
                size_t step = (wtmp[i] >= 0xD800 && wtmp[i] <= 0xDBFF && i + 1 < wtmp.size() && wtmp[i + 1] >= 0xDC00 && wtmp[i + 1] <= 0xDFFF) ? 2 : 1;
                char tmp[8];
                int k = tt_utf16_to_acp(wtmp.data() + i, (int)step, tmp, (int)sizeof tmp);
                if (k <= 0 || (size_t)written + (size_t)k >= cap) break;
                memcpy(dst + written, tmp, (size_t)k);
                written += k;
                i += step;
            }
        }
    }
    dst[written] = '\0';
    *out = dst;
    if (len) *len = (UINT)written + 1;
    return TRUE;
}

TT_EXPORTS("version", version,
    TT_X(GetFileVersionInfoSizeW), TT_X(GetFileVersionInfoSizeA), TT_X(GetFileVersionInfoW), TT_X(GetFileVersionInfoA),
    TT_X(GetFileVersionInfoSizeExW), TT_X(GetFileVersionInfoExW), TT_X(GetFileVersionInfoSizeExA), TT_X(GetFileVersionInfoExA), TT_X(GetFileVersionInfoByHandle),
    TT_X(VerQueryValueW), TT_X(VerQueryValueA))

/* the version block Titania gives a builtin DLL (the stub files of src/builtin_programs.cpp carry it) */
std::vector<uint8_t> tt_version_synth(const char *file) { return synth(file); }

/* amd_ags.cpp: the file version (VS_FIXEDFILEINFO dwFileVersionMS/LS) of a PE file's own version resource,
 * never a synthesised one: false when the file has none */
bool tt_pe_file_version(const char *unix_path, uint32_t *ms, uint32_t *ls)
{
    std::vector<uint8_t> f, block;
    if (!unix_path || !read_file(unix_path, f) || !version_resource(f, block) || block.size() < 6) return false;
    const uint8_t *v; UINT len; bool text;
    if (!query(block.data(), u"\\", &v, &len, &text) || !v || len < 16) return false;
    uint32_t sig; memcpy(&sig, v, 4);
    if (sig != 0xFEEF04BD) return false;
    memcpy(ms, v + 8, 4); memcpy(ls, v + 12, 4);
    return true;
}
