/*
 * version.dll: version resources.
 *
 * GetFileVersionInfo reads RT_VERSION straight from the PE file on disk. Titania's builtin DLLs
 * have no files: for them a version block is synthesised with the Windows 10 22H2 file version
 * (10.0, the version Titania reports), which is what programs that check
 * kernel32.dll's version expect. VerQueryValue walks the VS_VERSIONINFO tree; the ANSI variant
 * converts strings into the spare half of the buffer, as Windows does.
 */
#include "titania.h"
#include "nls.h"
#include "fingerprint.h"
#include "util/fd_io.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/handle_rights.h"
#include "util/open_eintr.h"
#include "util/told_version.h"
#include "util/traced.h"
#include "util/pe_view.h"
#include "util/res_lang.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/readlink_str.h"
#include <fcntl.h>
#include <sys/stat.h>
#include <wctype.h>
#include <algorithm>
#include <unistd.h>
#include <string>
#include <vector>

extern bool tt_is_builtin_dll(const char *lname);

bool tt_builtin_image_at(const char *unix_path);   /* builtin_programs.cpp */
bool tt_builtin_named_file(const char *unix_path);
namespace tt_loader { bool in_system_dir(const char *unix_path); }   /* loader.cpp */
#define VER_K32(name) ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "kernel32", "" name); })
namespace {
/* ---- reading RT_VERSION from a PE file via pread (headers + resource directory + RT_VERSION block only) */
bool pread_all(int fd, void *buf, size_t n, uint64_t off)
{
    return tt_pread_all(fd, buf, n, off);
}

template <typename Fn>
bool ver_query_path_w(Fn &&fn, std::u16string &out)
{
    WCHAR sbuf[1024];
    DWORD n = fn(sbuf, 1024);
    if (!n) return false;
    if (n < 1024) {
        if (!tt::try_str_reset_resize(out, n)) return false;
        memcpy(&out[0], sbuf, (size_t)n * sizeof(WCHAR));
        return true;
    }
    std::vector<WCHAR> dyn;
    DWORD cap = n;
    for (int attempt = 0; attempt < 8; attempt++) {
        if (cap == UINT32_MAX) return false;
        DWORD alloc_cap = cap + 1u;
        if (!tt::try_vec_grow(dyn, alloc_cap)) return false;
        dyn.resize(alloc_cap);
        n = fn(dyn.data(), alloc_cap);
        if (!n) return false;
        if (n < alloc_cap) {
            if (!tt::try_str_reset_resize(out, n)) return false;
            memcpy(&out[0], dyn.data(), (size_t)n * sizeof(WCHAR));
            return true;
        }
        cap = n;
    }
    return false;
}

/* no_type: a resource directory without RT_VERSION (Windows: ERROR_RESOURCE_TYPE_NOT_FOUND, not _DATA_) */
bool read_version_resource(const char *path, tt::TryBuf &out, bool *have_file = nullptr, bool *no_type = nullptr, bool *oom = nullptr)
{
    if (have_file) *have_file = false;
    if (no_type) *no_type = false;
    if (oom) *oom = false;
    out.drop_front(out.size());
    if (!path) return false;
    /* O_NONBLOCK: a FIFO with the name must not block; pread only headers and RT_VERSION (never
     * mapping or loading multi-GiB installers into RAM under -fno-exceptions). */
    int fd = tt_open_eintr(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st)) { close(fd); return false; }
    if (have_file) *have_file = true;   /* a directory too: it exists, without resources (ERROR_RESOURCE_DATA_NOT_FOUND) */
    if (!S_ISREG(st.st_mode)) { close(fd); return false; }
    if (st.st_size < 64) { close(fd); return false; }
    uint64_t fsize = (uint64_t)st.st_size;

    uint32_t res_rva = 0, pe = 0;
    uint16_t nsec = 0, optsize = 0;
    if (!tt_pe_read_dir_at(fsize,
            [&](uint64_t off, void *dst, size_t n) { return pread_all(fd, dst, n, off); },
            2u /* IMAGE_DIRECTORY_ENTRY_RESOURCE */, &res_rva, nullptr, &pe, &nsec, &optsize) ||
        !res_rva) {
        close(fd);
        return false;
    }

    uint64_t sec_off = (uint64_t)pe + 24u + (uint64_t)optsize;
    uint64_t sec_bytes = (uint64_t)nsec * 40u;
    if (!nsec || sec_off > fsize || sec_bytes > fsize - sec_off) { close(fd); return false; }
    tt::Malloc<uint8_t> sec_raw((uint8_t *)malloc((size_t)sec_bytes));
    if (!sec_raw) { close(fd); if (oom) *oom = true; return false; }
    if (!pread_all(fd, sec_raw.get(), (size_t)sec_bytes, sec_off)) { close(fd); return false; }

    uint64_t root = 0;
    if (!tt_pe_rva_to_off_raw_sections(sec_raw.get(), nsec, fsize, res_rva, &root)) { close(fd); return false; }

    /* type 16 (RT_VERSION) -> first name -> the language FindResource takes */
    auto find_entry = [&](uint64_t dir, bool by_id, uint32_t id, uint64_t *child) -> bool {
        if (dir > fsize || fsize - dir < 16) return false;
        uint8_t hdr[16];
        if (!pread_all(fd, hdr, sizeof hdr, dir)) return false;
        uint16_t named = 0, ids = 0;
        memcpy(&named, hdr + 12, 2);
        memcpy(&ids, hdr + 14, 2);
        uint32_t total = (uint32_t)named + (uint32_t)ids;
        if (!total) return false;
        if (!by_id) {
            if (fsize - dir - 16 < 8) return false;
            uint32_t ent[2];
            if (!pread_all(fd, ent, sizeof ent, dir + 16)) return false;
            uint32_t rel = ent[1] & 0x7FFFFFFFu;
            if (rel > fsize - root) return false;
            *child = root + rel;
            return true;
        }
        uint64_t avail = (fsize - dir - 16) / 8;
        if (total > avail) total = (uint32_t)avail;
        uint32_t chunk[128];
        uint32_t idx = 0;
        while (idx < total) {
            uint32_t batch = std::min<uint32_t>(total - idx, 64);
            if (!pread_all(fd, chunk, (size_t)batch * 8, dir + 16 + (uint64_t)idx * 8)) return false;
            for (uint32_t i = 0; i < batch; i++) {
                uint32_t name = chunk[i * 2], data = chunk[i * 2 + 1];
                if ((name & 0x80000000u) || name != id) continue;
                uint32_t rel = data & 0x7FFFFFFFu;
                if (rel > fsize - root) return false;
                *child = root + rel;
                return true;
            }
            idx += batch;
        }
        return false;
    };

    uint64_t t = 0, n = 0, l = 0;
    if (!find_entry(root, true, 16, &t)) {
        if (no_type) *no_type = true;
        close(fd);
        return false;
    }
    if (!find_entry(t, false, 0, &n) || !find_entry(n, false, 0, &l)) {
        close(fd);
        return false;
    }
    uint16_t count[2];   /* names and numbers: more than one language */
    if (pread_all(fd, count, sizeof count, n + 12) && count[0] + count[1] > 1 && (count[0] + count[1]) * 8ull <= fsize - n - 16) {
        struct entry { uint32_t Name, OffsetToData; };
        size_t n_ent = (size_t)count[0] + count[1];
        tt::Malloc<entry> e((entry *)malloc(n_ent * sizeof(entry)));
        if (!e) { close(fd); if (oom) *oom = true; return false; }
        if (pread_all(fd, e.get(), n_ent * sizeof(entry), n + 16)) {
            uint32_t rel = tt::res_pick_language(e.get(), (uint32_t)n_ent, 0)->OffsetToData & 0x7FFFFFFFu;
            if (rel <= fsize - root) l = root + rel;
        }
    }
    if (l > fsize || fsize - l < 8) { close(fd); return false; }
    uint32_t data_hdr[2] = {};
    if (!pread_all(fd, data_hdr, sizeof data_hdr, l)) { close(fd); return false; }
    uint32_t data_rva = data_hdr[0], data_size = data_hdr[1];
    uint64_t data_off = 0;
    if (data_size < 6 || !tt_pe_rva_to_off_raw_sections(sec_raw.get(), nsec, fsize, data_rva, &data_off) ||
        data_off > fsize || data_size > fsize - data_off) {
        close(fd);
        return false;
    }
    const size_t chunk_cap = std::min<size_t>(data_size, 65536u);
    tt::Malloc<uint8_t> chunk((uint8_t *)malloc(chunk_cap));
    if (!chunk) { close(fd); if (oom) *oom = true; return false; }
    uint32_t done = 0;
    while (done < data_size) {
        size_t want = std::min<size_t>(data_size - done, chunk_cap);
        if (!pread_all(fd, chunk.get(), want, data_off + done)) {
            close(fd);
            out.drop_front(out.size());
            return false;
        }
        if (done == 0) {
            /* the tree is walked by its own wLength: never past the resource's data, whatever the file claims */
            uint16_t total;
            memcpy(&total, chunk.get(), 2);
            if (total > data_size) { total = (uint16_t)data_size; memcpy(chunk.get(), &total, 2); }
        }
        if (!out.append(chunk.get(), want)) {
            close(fd);
            out.drop_front(out.size());
            if (oom) *oom = true;
            return false;
        }
        done += (uint32_t)want;
    }
    close(fd);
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
    const WCHAR *wp = w.c_str() ? w.c_str() : (const WCHAR *)u"";
    const uint8_t *p = (const uint8_t *)wp;
    n.value.assign(p, p + (tt_wcslen(wp) + 1) * 2);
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
        { "dbghelp.dll", "Windows Image Helper" }, { "dbgcore.dll", "Windows Core Debugging Helpers" },
        { "dpapi.dll", "Data Protection API" }, { "lpk.dll", "Language Pack" },
        { "clbcatq.dll", "COM+ Configuration Catalog" }, { "twinui.dll", "TWINUI" },
        { "upnp.dll", "UPnP Control Point API" }, { "firewallapi.dll", "Windows Firewall API" },
        { "psapi.dll", "Process Status Helper" },
        { "iphlpapi.dll", "IP Helper API" }, { "uxtheme.dll", "Microsoft UxTheme Library" },
        { "dwmapi.dll", "Microsoft Desktop Window Manager API" }, { "mmdevapi.dll", "MMDevice API" },
        { "audioses.dll", "Audio Session" },
        { "xaudio2_9.dll", "XAudio2 Game Audio API" }, { "opengl32.dll", "OpenGL Client DLL" },
        { "wintrust.dll", "Microsoft Trust Verification APIs" }, { "rpcrt4.dll", "Remote Procedure Call Runtime" },
        { "userenv.dll", "Userenv" }, { "powrprof.dll", "Power Profile Helper DLL" }, { "hid.dll", "Hid User Library" },
        { "msi.dll", "Windows Installer" }, { "quartz.dll", "DirectShow Runtime." },
        { "mfplat.dll", "Media Foundation Platform DLL" }, { "rtworkq.dll", "RealTime WorkQueue DLL" },
        { "dnsapi.dll", "DNS Client API DLL" },
        { "netapi32.dll", "Net Win32 API DLL" }, { "mpr.dll", "Multiple Provider Router DLL" }, { "gdiplus.dll", "Microsoft GDI+" },
        { "urlmon.dll", "OLE32 Extensions for Win32" }, { "oleaut32.dll", "OLEAUT32.DLL" },
        { "mscoree.dll", "Microsoft .NET Runtime Execution Engine" },
        { "wldap32.dll", "Win32 LDAP API DLL" }, { "win32u.dll", "Win32u" },
        { "wtsapi32.dll", "Windows Remote Desktop Session Host Server SDK APIs" }, { "kernel.appcore.dll", "AppModel API Host" },
        { "uiautomationcore.dll", "Microsoft UI Automation Core" }, { "cfgmgr32.dll", "Configuration Manager DLL" },
        { "windows.storage.dll", "Microsoft WinRT Storage API" }, { "shcore.dll", "SHCORE" },
        { "cryptsp.dll", "Cryptographic Service Provider API" }, { "normaliz.dll", "Unicode Normalization DLL" },
        /* the builtin programs' stubs (builtin_programs.cpp) */
        { "msiexec.exe", "Windows\u00AE installer" }, { "regsvr32.exe", "Microsoft(C) Register Server" },
        { "netsh.exe", "Network Command Shell" }, { "explorer.exe", "Windows Explorer" },
        { "svchost.exe", "Host Process for Windows Services" }, { "schtasks.exe", "Task Scheduler Configuration Tool" },
        { "services.exe", "Services and Controller app" }, { "regedit.exe", "Registry Editor" },
        { "reg.exe", "Registry Console Tool" }, { "cmd.exe", "Windows Command Processor" }, { "attrib.exe", "Attribute Utility" },
        /* native kernel OS images (builtin_programs.cpp) */
        { "ntoskrnl.exe", "NT Kernel & System" }, { "hal.dll", "Hardware Abstraction Layer DLL" },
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
/* the file's own name as its neutral version block has it: verified per file (Windows 26100 kernel32.dll: "kernel32",
 * oracle p13.res.ver.query_original_filename), otherwise the file name in lower case */
static std::string own_name(const std::string &lfile) { return lfile == "kernel32.dll" ? "kernel32" : lfile; }
/* the kernel's files as Windows 26100 has them (recorded: titania-patches/win-26100-q1440/run18, q1440.disk.*.version) */
const struct kernel_file { const char *file; uint32_t subtype; const char *description, *internal, *original; } kernel_files[] = {
    { "ci.dll", 7, "Code Integrity Module", "ci.dll", "ci.dll.mui" },
    { "clfs.sys", 7, "Common Log File System Driver", "clfs.sys", "Clfs.Sys" },
    { "cng.sys", 7, "Kernel Cryptography, Next Generation", "cng.sys", "cng.sys" },
    { "dxgkrnl.sys", 7, "DirectX Graphics Kernel", "dxgkrnl.sys", "dxgkrnl.sys" },
    { "fltmgr.sys", 7, "Microsoft Filesystem Filter Manager", "fltMgr.sys", "fltMgr.sys.mui" },
    { "kd.dll", 10, "Local Kernel Debugger", "kd.dll", "kd.dll" },
    { "ksecdd.sys", 7, "Kernel Security Support Provider Interface", "ksecdd.sys", "ksecdd.sys" },
    { "ndis.sys", 6, "Network Driver Interface Specification (NDIS)", "NDIS.SYS", "NDIS.SYS.MUI" },
    { "ntfs.sys", 7, "NT File System Driver", "ntfs.sys", "ntfs.sys.mui" },
    { "tcpip.sys", 6, "TCP/IP Driver", "tcpip.sys", "tcpip.sys.mui" },
    { "wdf01000.sys", 7, "Kernel Mode Driver Framework Runtime", "wdf01000.sys", "wdf01000.sys.mui" },
    { "win32k.sys", 7, "Multi-User Win32 Driver", "win32k.sys", "win32k.sys" },
    { "win32kbase.sys", 7, "Base Win32k Kernel Driver", "win32kbase.sys", "win32kbase.sys.mui" },
    { "win32kfull.sys", 7, "Full/Desktop Win32k Kernel Driver", "win32kfull.sys", "win32kfull.sys" },
};
std::vector<uint8_t> synth(const std::string &file)
{
    uint32_t ms = (TT_WIN_MAJOR << 16) | TT_WIN_MINOR, product_ms = ms;
    const uint32_t ls = ((uint32_t)TT_WIN_BUILD << 16) | TT_WIN_UBR;
    std::string lfile;
    for (char c : file) lfile += (char)tolower((unsigned char)c);
    std::string ver = "10.0." TT_WIN_BUILD_STR "." TT_FP_STR(TT_WIN_UBR), product = ver;
    /* files with a version of their own (recorded: run21 q1440.files, run22 p42_versions.tsv; comctl32_v6.dll: comctl32.dll below WinSxS; bug: an installer that wants Internet Explorer 11 or msvcrt.dll 7
     * was told 6.2 when it had no manifest) */
    static const struct { const char *name; uint32_t file, product; const char *text; } own[] = {
        { "msvcrt.dll", 7 << 16, 10 << 16, "7.0." TT_WIN_BUILD_STR "." TT_FP_STR(TT_WIN_UBR) }, { "comctl32.dll", 5 << 16 | 82, 10 << 16, "5.82" },
        { "msxml3.dll", 8 << 16 | 110, 8 << 16 | 110, "8.110." TT_WIN_BUILD_STR "." TT_FP_STR(TT_WIN_UBR) },
        { "mshtml.dll", 11 << 16, 11 << 16, "11.00." TT_WIN_BUILD_STR "." TT_FP_STR(TT_WIN_UBR) },
        { "ieframe.dll", 11 << 16, 11 << 16, "11.00." TT_WIN_BUILD_STR "." TT_FP_STR(TT_WIN_UBR) },
        { "iexplore.exe", 11 << 16, 11 << 16, "11.00." TT_WIN_BUILD_STR "." TT_FP_STR(TT_WIN_UBR) }, { "wininet.dll", 11 << 16, 11 << 16, "11.00." TT_WIN_BUILD_STR "." TT_FP_STR(TT_WIN_UBR) },
        { "urlmon.dll", 11 << 16, 11 << 16, "11.00." TT_WIN_BUILD_STR "." TT_FP_STR(TT_WIN_UBR) }, { "iertutil.dll", 11 << 16, 11 << 16, "11.00." TT_WIN_BUILD_STR "." TT_FP_STR(TT_WIN_UBR) },
        { "jscript9.dll", 11 << 16, 11 << 16, "11.00." TT_WIN_BUILD_STR "." TT_FP_STR(TT_WIN_UBR) }, { "wmp.dll", 12 << 16, 12 << 16, "12.0." TT_WIN_BUILD_STR "." TT_FP_STR(TT_WIN_UBR) },
        { "wmvcore.dll", 12 << 16, 12 << 16, "12.0." TT_WIN_BUILD_STR "." TT_FP_STR(TT_WIN_UBR) }, { "wmasf.dll", 12 << 16, 12 << 16, "12.0." TT_WIN_BUILD_STR "." TT_FP_STR(TT_WIN_UBR) },
        { "msi.dll", 5 << 16, 5 << 16, "5.0." TT_WIN_BUILD_STR "." TT_FP_STR(TT_WIN_UBR) },
        { "msxml6.dll", 6 << 16 | 30, 6 << 16 | 30, "6.30." TT_WIN_BUILD_STR "." TT_FP_STR(TT_WIN_UBR) },
        { "comctl32_v6.dll", 6 << 16 | 10, 10 << 16, "6.10" },
    };
    for (auto &o : own)
        if (lfile == o.name) {
            ms = o.file; product_ms = o.product; ver = o.text;
            if (o.product >> 16 != 10) product = ver;
        }
    if (lfile == "comctl32_v6.dll") lfile = "comctl32.dll";
    const std::string ext = lfile.size() > 4 ? lfile.substr(lfile.size() - 4) : "";
    const kernel_file *kf = nullptr;
    for (const kernel_file &k : kernel_files) if (lfile == k.file) kf = &k;
    const bool drv = kf || ext == ".sys";
    node root; root.key = u"VS_VERSION_INFO"; root.text = false;
    uint32_t fixed[13] = { 0xFEEF04BD, 0x10000, ms, ls, product_ms, ls, 0x3F, 0, 0x40004 /* VOS_NT_WINDOWS32 */,
                           ext == ".exe" ? 1u /* VFT_APP */ : drv ? 3u /* VFT_DRV */ : 2u /* VFT_DLL */,
                           kf ? kf->subtype : drv ? 7u /* VFT2_DRV_SYSTEM */ : 0, 0, 0 };
    root.value.assign((uint8_t *)fixed, (uint8_t *)fixed + sizeof fixed);
    node sfi; sfi.key = u"StringFileInfo"; sfi.text = true;
    node table; table.key = u"040904B0"; table.text = true;
    table.children = { str(u"CompanyName", "Microsoft Corporation"), str(u"FileDescription", kf ? kf->description : description(lfile)),
                       str(u"FileVersion", ver + " (WinBuild.160101.0800)"), str(u"InternalName", kf ? kf->internal : own_name(lfile)),
                       str(u"LegalCopyright", "\u00A9 Microsoft Corporation. All rights reserved."), str(u"OriginalFilename", kf ? kf->original : own_name(lfile)),
                       str(u"ProductName", "Microsoft\u00AE Windows\u00AE Operating System"), str(u"ProductVersion", product) };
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
bool block_of(LPCWSTR file, tt::TryBuf &out, bool allow_loaded = true)
{
    out.drop_front(out.size());
    if (!file || !*file) { tt_set_last_error(1812 /* ERROR_RESOURCE_DATA_NOT_FOUND */); return false; }
    tt::U8 name(file);
    if (!name.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    std::string n = name.c_str();
    size_t slash = n.find_last_of("\\/");
    std::string base = slash == std::string::npos ? n : n.substr(slash + 1), lbase;
    for (char c : base) lbase += (char)tolower((unsigned char)c);
    std::string stem = lbase.size() > 4 && lbase.compare(lbase.size() - 4, 4, ".dll") == 0 ? lbase.substr(0, lbase.size() - 4) : lbase;
    if (lbase == "comctl32.dll" && strcasestr(n.c_str(), "winsxs")) base = "comctl32_v6.dll";   /* the loader's rule for version 6 */
#if !TT_64
    /* Win11 WoW64 (version:info test_wow64_redirection): GetFileVersionInfo resolves an already-loaded
     * 32-bit module (whose LDR path is system32 via FS redirection) before opening the unredirected disk file. */
    if (allow_loaded && tt_wow64_fsredir_off && slash != std::string::npos) {
        typedef BOOL (WINAPI *gmhex_t)(DWORD, LPCWSTR, HMODULE *);
        typedef HANDLE (WINAPI *frex_t)(HMODULE, LPCWSTR, LPCWSTR, WORD);
        typedef HANDLE (WINAPI *lr_t)(HMODULE, HANDLE);
        typedef void *(WINAPI *lkr_t)(HANDLE);
        typedef DWORD (WINAPI *sr_t)(HMODULE, HANDLE);
        typedef BOOL (WINAPI *fl_t)(HMODULE);
        auto gmhex = (gmhex_t)VER_K32("GetModuleHandleExW");
        HMODULE hm = nullptr;
        DWORD saved_redir = tt_wow64_fsredir_off;
        tt_wow64_fsredir_off = 0;
        BOOL found = gmhex && gmhex(0, file, &hm);
        tt_wow64_fsredir_off = saved_redir;
        if (found && hm) {
            auto frex = (frex_t)VER_K32("FindResourceExW");
            auto lr = (lr_t)VER_K32("LoadResource");
            auto lkr = (lkr_t)VER_K32("LockResource");
            auto sr = (sr_t)VER_K32("SizeofResource");
            auto fl = (fl_t)VER_K32("FreeLibrary");
            HANDLE hr = frex ? frex(hm, (LPCWSTR)(uintptr_t)16 /* RT_VERSION */, (LPCWSTR)(uintptr_t)1, 0) : nullptr;
            HANDLE hg = hr && lr ? lr(hm, hr) : nullptr;
            const void *ptr = hg && lkr ? lkr(hg) : nullptr;
            DWORD rsz = hr && sr ? sr(hm, hr) : 0;
            bool ok = false, oom = false;
            if (ptr && rsz >= 6 && tt_mem_readable(ptr, rsz)) {
                if (out.append(ptr, rsz)) {
                    uint16_t total = 0;
                    memcpy(&total, out.data(), 2);
                    if (total > out.size()) { total = (uint16_t)out.size(); memcpy(const_cast<char *>(out.data()), &total, 2); }
                    ok = true;
                } else {
                    oom = true;
                }
            }
            if (fl) fl(hm);
            if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
            if (ok) { tt_set_last_error(0); return true; }
        }
    }
#endif
    (void)allow_loaded;
    char *u = tt_win_to_unix(n.c_str());
    /* a builtin's system32 file (review 216 L2: a base DLL's is 2 MB of mostly zeros, read per call): no resources,
     * the synthesised block without reading it */
    auto set_synth = [&]() {
        std::vector<uint8_t> s = synth(base);
        out.drop_front(out.size());
        if (!out.append(s.data(), s.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
        tt_set_last_error(0);
        return true;
    };
    if (u && tt_builtin_image_at(u) && tt_is_builtin_dll(stem.c_str())) { free(u); return set_synth(); }
    bool have_file = false, no_type = false, oom = false;
    bool have_res = u && read_version_resource(u, out, &have_file, &no_type, &oom);
    free(u);
    if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    if (!have_file && slash == std::string::npos) {   /* a bare name: the module search path */
        typedef DWORD (WINAPI *sp_t)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, LPWSTR, LPWSTR *);
        auto sp = (sp_t)VER_K32("SearchPathW");
        std::u16string full;
        if (sp && ver_query_path_w([&](WCHAR *b, DWORD cap) { return sp(nullptr, file, nullptr, cap, b, nullptr); }, full)) {
            std::string fu = tt_u16_to_utf8(full);
            char *uu = tt_win_to_unix(fu.c_str());
            have_res = uu && read_version_resource(uu, out, &have_file, &no_type, &oom);
            free(uu);
            if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
        }
    }
    if (have_res) { tt_set_last_error(0); return true; }
    /* a game's amd_ags DLL the builtin stands in for (src/amd_ags.cpp) is the game's file: without a version
     * resource (AGS 4.0.3, 6.0) it has none, as on Windows (bug: it got Titania's synthesised block) */
    bool ags_file = have_file && (stem == "amd_ags_x64" || stem == "amd_ags_x86");
    if (tt_is_builtin_dll(stem.c_str()) && !ags_file) return set_synth();
    tt_set_last_error(!have_file ? 2 : no_type ? 1813 /* ERROR_RESOURCE_TYPE_NOT_FOUND */ : 1812 /* ERROR_RESOURCE_DATA_NOT_FOUND */);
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
    v->value = (v->type == 1 && v->vlen == 0) ? (q - 2) : (p + val_off);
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
        if (tt_upcase16(kc) != tt_upcase16(want[i])) return false;
    }
    return true;
}
bool parse_ansi16(const uint8_t *p, const uint8_t *end, view *v)
{
    if (p > end || (size_t)(end - p) < 4) return false;
    memcpy(&v->len, p, 2); memcpy(&v->vlen, p + 2, 2); v->type = 0;
    if (v->len < 4 || (size_t)v->len > (size_t)(end - p)) return false;
    const uint8_t *node_end = p + v->len;
    v->p = p; v->key = p + 4;
    const uint8_t *q = p + 4;
    while (q < node_end && *q) q++;
    if (q >= node_end) return false;
    v->key_len = (size_t)(q - (p + 4));
    q++;
    size_t val_off = ((size_t)(q - p) + 3) & ~(size_t)3;
    size_t vbytes = (size_t)v->vlen;
    if (val_off > v->len) {
        if (vbytes) return false;
        val_off = v->len;
    }
    if (vbytes > (size_t)v->len - val_off) return false;
    v->value = v->vlen == 0 ? (q - 1) : (p + val_off);
    v->vbytes = vbytes;
    size_t ch_off = (val_off + vbytes + 3) & ~(size_t)3;
    v->children = ch_off <= v->len ? p + ch_off : node_end;
    return true;
}
bool key_eq_ansi(const view &v, const std::string &want)
{
    if (v.key_len != want.size()) return false;
    for (size_t i = 0; i < v.key_len; i++) {
        if (tolower((unsigned char)v.key[i]) != tolower((unsigned char)want[i])) return false;
    }
    return true;
}
bool is_ansi16_block(const uint8_t *block, uint16_t total)
{
    if (total < 6 || !tt_mem_readable(block, 6)) return false;
    uint16_t wtype = 0;
    memcpy(&wtype, block + 4, 2);
    return wtype != 0 && wtype != 1;
}
bool query_ansi16(const uint8_t *block, const std::string &path, const uint8_t **val, UINT *len)
{
    view v;
    uint16_t total; memcpy(&total, block, 2);
    if (total < 4 || !tt_mem_readable(block, total)) return false;
    const uint8_t *end = block + total;
    if (!parse_ansi16(block, end, &v)) return false;
    size_t pos = 0;
    while (pos < path.size() && path[pos] == '\\') pos++;
    while (pos < path.size()) {
        size_t next = path.find('\\', pos);
        std::string part = path.substr(pos, next == std::string::npos ? std::string::npos : next - pos);
        pos = next == std::string::npos ? path.size() : next + 1;
        if (part.empty()) continue;
        const uint8_t *c = v.children, *cend = v.p + v.len;
        bool found = false;
        while (c <= cend && (size_t)(cend - c) >= 4) {
            view cv;
            if (!parse_ansi16(c, cend, &cv)) break;
            if (key_eq_ansi(cv, part)) { v = cv; found = true; break; }
            size_t step = ((size_t)cv.len + 3) & ~(size_t)3;
            if (step > (size_t)(cend - c)) break;
            c += step;
        }
        if (!found) return false;
    }
    *val = v.value; *len = v.vlen;
    return true;
}
bool query(const uint8_t *block, const std::u16string &path, const uint8_t **val, UINT *len, bool *text)
{
    view v;
    uint16_t total; memcpy(&total, block, 2);
    if (total < 6 || !tt_mem_readable(block, total)) return false;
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
    tt::TryBuf block;
    bool ok = read_version_resource(unix_path, block);
    uint16_t total = 0;
    if (ok && block.size() >= 6) memcpy(&total, block.data(), 2);
    if (!ok || total < 6 || total > block.size()) return false;
    view root, sfi, table, str;
    const uint8_t *bp = (const uint8_t *)block.data();
    const uint8_t *end = bp + total;
    if (!parse(bp, end, &root)) return false;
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
    if (!u.c_str()) return false;
    out = u.c_str();
    return true;
}

/* msi_package.cpp: fixed file version (MS << 32 | LS) straight from the on-disk file, without
 * matching 32-bit modules loaded in the caller process (the Windows Installer service runs out-of-process). */
uint64_t tt_version_disk_fixed(LPCWSTR file)
{
    tt::TryBuf b;
    if (!block_of(file, b, /*allow_loaded=*/false) || b.size() < 6) return 0;
    const uint8_t *val = nullptr;
    UINT len = 0;
    bool text = false;
    if (!query((const uint8_t *)b.data(), u"\\", &val, &len, &text) || text || !val || len < 16) return 0;
    DWORD ms = 0, ls = 0;
    memcpy(&ms, val + 8, 4);
    memcpy(&ls, val + 12, 4);
    return ((uint64_t)ms << 32) | ls;
}

static size_t version_raw_len(const tt::TryBuf &b)
{
    uint16_t total = 0;
    if (b.size() >= 6) memcpy(&total, b.data(), 2);
    return (total >= 6 && total <= b.size()) ? (size_t)total : b.size();
}
static __attribute__((noinline, cold)) void trace_version(const char *fn, LPCWSTR file, DWORD result)
{
    if (!tt_debug) return;
    const DWORD err = tt_get_last_error();
    std::u16string ws;
    char *name = file && tt_peek_guest_wstr(file, ws) ? tt_w2u((const WCHAR *)ws.c_str(), -1) : nullptr;
    TT_TRACE("%s(%s) -> %u, error %u\n", fn, name ? name : "(null)", (unsigned)result, result ? 0u : (unsigned)err);
    free(name);
    tt_set_last_error(err);
}
static __attribute__((noinline, cold)) void trace_version_size(DWORD r, const void *, LPCWSTR file, DWORD *) { trace_version("GetFileVersionInfoSize", file, r); }
static __attribute__((noinline, cold)) void trace_version_info(BOOL r, const void *, LPCWSTR file, DWORD, void *, const tt_version3 *) { trace_version("GetFileVersionInfo", file, (DWORD)r); }
static DWORD version_info_size(LPCWSTR file, DWORD *handle)
{
    if (handle) {
        if (!tt_mem_writable(handle, sizeof(*handle)) || !tt_poke_zero(handle, sizeof(*handle))) {
            tt_set_last_error(ERROR_NOACCESS);
            return 0;
        }
    }
    std::u16string wf;
    bool oom = false;
    if (!file || !tt_peek_guest_wstr(file, wf, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : (file ? (DWORD)ERROR_NOACCESS : 1812u /* ERROR_RESOURCE_DATA_NOT_FOUND */));
        return 0;
    }
    tt::TryBuf b;
    if (!block_of((LPCWSTR)wf.c_str(), b)) return 0;
    /* Windows Win2k+: (wLength * 2) + 4 (raw VS_VERSIONINFO + 4-byte "FE2X" tag + wLength ANSI scratch tail) */
    size_t raw = version_raw_len(b);
    if (raw > (UINT32_MAX - 4u) / 2u) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    return (DWORD)(raw * 2 + 4);
}
static WINAPI DWORD tt_GetFileVersionInfoSizeW(LPCWSTR file, DWORD *handle) { return TT_TRACED(version_info_size, trace_version_size, file, handle); }
static WINAPI DWORD tt_GetFileVersionInfoSizeA(LPCSTR file, DWORD *handle)
{
    std::string af;
    bool oom = false;
    if (file && !tt_peek_guest_astr(file, af, false, &oom)) {
        if (handle && tt_mem_writable(handle, sizeof(*handle))) tt_poke_zero(handle, sizeof(*handle));
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
        return 0;
    }
    tt::A16 w(file ? af.c_str() : nullptr);
    if (file && !w.c_str()) {
        if (handle && tt_mem_writable(handle, sizeof(*handle))) tt_poke_zero(handle, sizeof(*handle));
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    return tt_GetFileVersionInfoSizeW(file ? w.c_str() : nullptr, handle);
}
/* one of Windows' own files of version 10.0, however its path is written: not a copy under another name or in another folder, nor a
 * name without its .dll (recorded: q1440vers, run21 q1440.files) */
static bool file_of_windows(LPCWSTR file)
{
    /* these tell every program the same on Windows (run22 p42_versions.tsv): DirectPlay's 10.0, and files with a version of another kind (atl.dll
     * 3.5.2284), for which Titania has 10.0 */
    static const char *const same[] = {
        "dplayx.dll", "dpnet.dll", "dpnaddr.dll", "dpnhpast.dll", "dpnhupnp.dll", "dpnlobby.dll", "dpwsockx.dll", "advpack.dll", "atl.dll", "atmlib.dll",
        "cabinet.dll", "chakra.dll", "comsvcs.dll", "crtdll.dll", "difxapi.dll", "dxtrans.dll", "iccvid.dll", "icu.dll", "icuin.dll", "icuuc.dll", "ieproxy.dll",
        "inetcpl.cpl", "inseng.dll", "jsproxy.dll", "l3codeca.acm", "lz32.dll", "mapi32.dll", "mapistub.dll", "msdelta.dll", "msiexec.exe", "msisip.dll",
        "msls31.dll", "mspatcha.dll", "msscript.ocx", "msvcirt.dll", "msvcrt20.dll", "mtxdm.dll", "newdev.dll", "oleacc.dll", "opencl.dll", "propsys.dll",
        "qasf.dll", "qmgr.dll", "riched20.dll", "rometadata.dll", "searchindexer.exe", "uiautomationcore.dll", "url.dll", "vulkan-1.dll",
        "winsqlite3.dll", "wuapi.dll", "wuaueng.dll", "xolehlp.dll",
    };
    typedef DWORD (WINAPI *gfp_t)(LPCWSTR, DWORD, LPWSTR, LPWSTR *);
    auto gfp = (gfp_t)VER_K32("GetFullPathNameW");
    std::u16string full;
    if (!gfp || !ver_query_path_w([&](WCHAR *b, DWORD cap) { return gfp(file, cap, b, nullptr); }, full))
        return false;
    char *u = tt_win_to_unix(tt_u16_to_utf8(full).c_str());
    const std::string win = std::string(tt_prefix) + "/drive_c/windows/";   /* explorer.exe, regedit.exe, ... */
    const char *const base = u && strrchr(u, '/') ? strrchr(u, '/') + 1 : "";
    const bool yes = u && std::none_of(std::begin(same), std::end(same), [&](const char *o) { return !strcasecmp(base, o); }) &&
                     (tt_loader::in_system_dir(u) || (!strncasecmp(u, win.c_str(), win.size()) && !strchr(u + win.size(), '/'))) &&
                     tt_builtin_named_file(u);
    free(u);
    return yes;
}
/* 10.0 as the file version becomes the told one; build, product version and strings stay (RUN18 CE b6, RUN16, q1440vers) */
static void told_file_version(LPCWSTR file, tt::TryBuf &b, const tt_version3 *told)
{
    const uint8_t *val = nullptr;
    UINT len = 0;
    bool text = false;
    const uint8_t *bp = (const uint8_t *)b.data();
    if (b.size() < 6 || !query(bp, u"\\", &val, &len, &text) || text || !val || len < 16) return;
    const size_t at = (size_t)(val - bp) + 8;   /* dwFileVersionMS */
    uint32_t ms;
    if (at + sizeof ms > b.size()) return;
    memcpy(&ms, bp + at, sizeof ms);
    if (ms != (TT_WIN_MAJOR << 16 | TT_WIN_MINOR) || !file_of_windows(file)) return;
    ms = told->major << 16 | told->minor;
    memcpy(const_cast<char *>(b.data()) + at, &ms, sizeof ms);
}
static BOOL version_info(LPCWSTR file, DWORD n, void *data, const tt_version3 *told)
{
    if (n < 92 /* sizeof(VERHEAD) */ || !data) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(data, n)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    std::u16string wf;
    bool oom = false;
    if (!file || !tt_peek_guest_wstr(file, wf, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : (file ? (DWORD)ERROR_NOACCESS : 1812u /* ERROR_RESOURCE_DATA_NOT_FOUND */));
        return FALSE;
    }
    tt::TryBuf b;
    if (!block_of((LPCWSTR)wf.c_str(), b)) return FALSE;
    if (told) told_file_version((LPCWSTR)wf.c_str(), b, told);
    memset(data, 0, n);
    size_t raw = version_raw_len(b);
    size_t copied = std::min<size_t>(n, std::min(b.size(), raw));
    memcpy(data, b.data(), copied);
    /* VerQueryValue walks wLength bytes of the caller's buffer: a buffer smaller than the block (truncated, as
     * Windows does) must not send it past what was copied. Rewriting wLength is Titania's own choice: whether
     * Windows does it for a truncated buffer is unverified (Wine leaves it), so a program reading the WORD to
     * learn the needed size sees the clamped value */
    uint16_t total = 0;
    if (n >= 2) memcpy(&total, data, 2);
    if (total > copied) { total = (uint16_t)copied; memcpy(data, &total, 2); }
    /* Windows 26100 (sweep123 NFP-49): n < 92 -> ERROR_INSUFFICIENT_BUFFER (122, above); 92 <= n < raw -> ERROR_INVALID_DATA (13) */
    if (n < raw) { tt_set_last_error(13 /* ERROR_INVALID_DATA */); return FALSE; }
    if (n < raw * 2 + 4) return TRUE;
    memcpy((uint8_t *)data + raw, "FE2X", 4);
    return TRUE;
}
static BOOL info_told(LPCWSTR file, DWORD n, void *data, const tt_version3 *told) { return TT_TRACED(version_info, trace_version_info, file, n, data, told); }
static WINAPI BOOL tt_GetFileVersionInfoW(LPCWSTR file, DWORD, DWORD n, void *data) { return info_told(file, n, data, tt_version_told_to(__builtin_return_address(0))); }
static WINAPI BOOL tt_GetFileVersionInfoA(LPCSTR file, DWORD, DWORD n, void *data)
{
    std::string af;
    bool oom = false;
    if (file && !tt_peek_guest_astr(file, af, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS); return FALSE; }
    tt::A16 w(file ? af.c_str() : nullptr);
    if (file && !w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return info_told(file ? w.c_str() : nullptr, n, data, tt_version_told_to(__builtin_return_address(0)));
}
static WINAPI DWORD tt_GetFileVersionInfoSizeExW(DWORD fl, LPCWSTR f, DWORD *h) { (void)fl; return tt_GetFileVersionInfoSizeW(f, h); }
static WINAPI BOOL tt_GetFileVersionInfoExW(DWORD, LPCWSTR f, DWORD, DWORD n, void *d) { return info_told(f, n, d, tt_version_told_to(__builtin_return_address(0))); }
static WINAPI DWORD tt_GetFileVersionInfoSizeExA(DWORD fl, LPCSTR f, DWORD *h) { (void)fl; return tt_GetFileVersionInfoSizeA(f, h); }
static WINAPI BOOL tt_GetFileVersionInfoExA(DWORD, LPCSTR f, DWORD, DWORD n, void *d)
{
    std::string af;
    bool oom = false;
    if (f && !tt_peek_guest_astr(f, af, false, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS); return FALSE; }
    tt::A16 w(f ? af.c_str() : nullptr);
    if (f && !w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return info_told(f ? w.c_str() : nullptr, n, d, tt_version_told_to(__builtin_return_address(0)));
}
/* undocumented (version.dll, kernelbase): GetFileVersionInfo on an open file handle, in a block it allocates. Every program is told the
 * real version; every failure is 1812 (recorded: run22 q1440.byhandle) */
static WINAPI BOOL tt_GetFileVersionInfoByHandle(DWORD, HANDLE file, void **block, DWORD *length)
{
    if (!tt_mem_writable(block, sizeof *block) || !tt_mem_writable(length, sizeof *length)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *block = nullptr;
    *length = 0;
    DWORD rights = 0;
    tt::Ref f = tt_ref_rights(file, TT_OBJ_FILE, &rights);
    if (!f || !tt_rights_any(rights, 1 /* FILE_READ_DATA */) || f->u.file.fd < 0 ||
        f->u.file.pipe || f->u.file.sock || f->u.file.hid || f->u.file.comm) {
        tt_set_last_error(1812 /* ERROR_RESOURCE_DATA_NOT_FOUND */);
        return FALSE;
    }
    char fdlink[48];
    snprintf(fdlink, sizeof fdlink, "/proc/self/fd/%d", f->u.file.fd);
    std::string unix_path, target;
    if (tt_readlink_str(fdlink, target) && target[0] == '/') unix_path = std::move(target);
    if (unix_path.empty()) { tt::Malloc<char> fp(tt_file_path_dup(f.get())); if (fp) unix_path = fp.get(); }
    tt::Malloc<char> win_u8(!unix_path.empty() ? tt_unix_to_win(unix_path.c_str()) : nullptr);
    tt::Malloc<WCHAR> win_w(win_u8 ? tt_u2w(win_u8.get(), -1) : nullptr);
    if (!win_w || !win_w[0]) {
        tt_set_last_error(1812 /* ERROR_RESOURCE_DATA_NOT_FOUND */);
        return FALSE;
    }
    const WCHAR *p = win_w.get();
    const DWORD n = version_info_size(p, nullptr);
    void *b = n ? ((void *(WINAPI *)(UINT, SIZE_T))VER_K32("LocalAlloc"))(0, n) : nullptr;
    if (!b || !info_told(p, n, b, nullptr)) {
        if (b) ((void *(WINAPI *)(void *))VER_K32("LocalFree"))(b);
        tt_set_last_error(1812);
        return FALSE;
    }
    *block = b;
    *length = n;
    return TRUE;
}
static WINAPI BOOL tt_VerQueryValueW(const void *block, LPCWSTR sub, void **out, UINT *len)
{
    std::u16string path;
    bool oom = false;
    if (!block || !out || (sub && !tt_peek_guest_wstr(sub, path, false, &oom)) ||
        !tt_mem_writable(out, sizeof *out) || (len && !tt_mem_writable(len, sizeof *len))) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_readable(block, 2)) {
        if (len) *len = 0;
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    uint16_t wlen = 0;
    memcpy(&wlen, block, 2);
    if (wlen < 6 || !tt_mem_readable(block, 6)) {
        if (len) *len = 0;
        tt_set_last_error(13 /* ERROR_INVALID_DATA */);
        return FALSE;
    }
    const uint8_t *v; UINT n; bool text;
    if (!query((const uint8_t *)block, path, &v, &n, &text)) {
        /* Windows leaves *out untouched and zeroes *len on failure */
        if (len) *len = 0;
        tt_set_last_error(1813 /* ERROR_RESOURCE_TYPE_NOT_FOUND */);
        return FALSE;
    }
    tt_set_last_error(0);   /* Windows 26100 clears LastError on success (oracle p13.res.ver.query_*) */
    *out = (void *)v;
    if (len) *len = n;   /* characters for strings, bytes for binary values */
    return TRUE;
}
struct VerTlsA {
    char *slots[8];
    size_t caps[8];
    unsigned idx;
    bool armed;
};
static thread_local VerTlsA g_tls_ver_a = {};
static pthread_once_t g_ver_tls_once = PTHREAD_ONCE_INIT;
static pthread_key_t g_ver_tls_key;
static bool g_ver_tls_key_ok = false;

static void ver_tls_dtor(void *arg)
{
    auto *t = static_cast<VerTlsA *>(arg);
    for (size_t i = 0; i < 8; i++) {
        if (t->slots[i]) { tt_heap_free(t->slots[i]); t->slots[i] = nullptr; }
        t->caps[i] = 0;
    }
    t->armed = false;
}
static void ver_tls_key_init(void)
{
    g_ver_tls_key_ok = (pthread_key_create(&g_ver_tls_key, ver_tls_dtor) == 0);
}
static char *ver_tls_alloc(size_t need)
{
    if (!g_tls_ver_a.armed) {
        pthread_once(&g_ver_tls_once, ver_tls_key_init);
        if (g_ver_tls_key_ok && pthread_setspecific(g_ver_tls_key, &g_tls_ver_a) == 0)
            g_tls_ver_a.armed = true;
    }
    unsigned i = g_tls_ver_a.idx++ & 7u;
    if (!g_tls_ver_a.slots[i] || g_tls_ver_a.caps[i] < need) {
        char *p = static_cast<char *>(tt_heap_alloc(need ? need : 1u, false));
        if (!p) return nullptr;
        if (g_tls_ver_a.slots[i]) tt_heap_free(g_tls_ver_a.slots[i]);
        g_tls_ver_a.slots[i] = p;
        g_tls_ver_a.caps[i] = need ? need : 1u;
    }
    return g_tls_ver_a.slots[i];
}

static const char *ver_empty_str_a(void)
{
    static char *p = nullptr;
    char *cur = __atomic_load_n(&p, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    char *buf = static_cast<char *>(tt_heap_alloc(1, true));
    if (!buf) return nullptr;
    char *expected = nullptr;
    if (!__atomic_compare_exchange_n(&p, &expected, buf, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        tt_heap_free(buf);
        return expected;
    }
    return buf;
}

static WINAPI BOOL tt_VerQueryValueA(const void *block, LPCSTR sub, void **out, UINT *len)
{
    std::string apath;
    bool oom = false;
    if (!block || !out || (sub && !tt_peek_guest_astr(sub, apath, false, &oom)) ||
        !tt_mem_writable(out, sizeof *out) || (len && !tt_mem_writable(len, sizeof *len))) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_readable(block, 2)) {
        if (len) *len = 0;
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    uint16_t wlen = 0;
    memcpy(&wlen, block, 2);
    if (wlen < 6 || !tt_mem_readable(block, 6)) {
        if (len) *len = 0;
        tt_set_last_error(13 /* ERROR_INVALID_DATA */);
        return FALSE;
    }
    const uint8_t *v; UINT n; bool text;
    if (is_ansi16_block((const uint8_t *)block, wlen)) {
        if (!query_ansi16((const uint8_t *)block, apath, &v, &n)) {
            if (len) *len = 0;
            tt_set_last_error(1813 /* ERROR_RESOURCE_TYPE_NOT_FOUND */);
            return FALSE;
        }
        tt_set_last_error(0);
        *out = (void *)v;
        if (len) *len = n;
        return TRUE;
    }
    tt::A16 w(sub ? apath.c_str() : "");
    if (!w.c_str()) {
        if (len) *len = 0;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (!query((const uint8_t *)block, (const char16_t *)w.c_str(), &v, &n, &text)) {
        if (len) *len = 0;
        tt_set_last_error(1813 /* ERROR_RESOURCE_TYPE_NOT_FOUND */);
        return FALSE;
    }
    tt_set_last_error(0);   /* Windows 26100 clears LastError on success (oracle p13.res.ver.query_*) */
    if (!text) { *out = (void *)v; if (len) *len = n; return TRUE; }
    if (!n) {
        const char *empty = ver_empty_str_a();
        if (!empty) {
            if (len) *len = 0;
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        *out = (void *)empty;
        if (len) *len = 0;
        return TRUE;
    }
    /* copy UTF-16 value up to NUL or n code units (unaligned-safe) */
    std::vector<WCHAR> wtmp;
    if (!tt::try_vec_grow(wtmp, n)) {
        if (len) *len = 0;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    for (UINT i = 0; i < n; i++) {
        WCHAR ch;
        memcpy(&ch, v + (size_t)i * 2, 2);
        if (!ch) break;
        wtmp.push_back(ch);
    }
    /* the ANSI copy lives in the FE2X-marked scratch tail after the VS_VERSIONINFO block when present. */
    uint16_t total = 0;
    memcpy(&total, block, 2);
    size_t raw = (size_t)total;
    const uint8_t *hdr = (const uint8_t *)block + raw;
    if (tt_mem_readable(hdr, 4) && memcmp(hdr, "FE2X", 4) == 0) {
        size_t off = (size_t)(v - (const uint8_t *)block);
        size_t vbytes = (size_t)n * 2;
        if (off < raw) {
            size_t cap = std::min<size_t>(vbytes ? vbytes : 1, raw - off);
            char *dst = (char *)block + raw + 4 + off;
            if (cap > 0 && tt_mem_writable(dst, cap)) {
                int written = 0;
                if (!wtmp.empty() && cap > 1) {
                    int r = tt_utf16_to_acp(wtmp.data(), (int)wtmp.size(), dst, (int)(cap - 1));
                    if (r >= 0) {
                        written = r;
                    } else {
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
        }
    }
    /* Forged/synthetic/truncated VS_VERSIONINFO without an FE2X scratch tail: convert into a <2 GiB guest-heap TLS slot. */
    int need = wtmp.empty() ? 0 : tt_utf16_to_acp(wtmp.data(), (int)wtmp.size(), nullptr, 0);
    if (need < 0) need = 0;
    char *dst = ver_tls_alloc((size_t)need + 1u);
    if (!dst) {
        if (len) *len = 0;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    int got = (need > 0) ? tt_utf16_to_acp(wtmp.data(), (int)wtmp.size(), dst, need) : 0;
    if (got < 0) got = 0;
    dst[got] = '\0';
    *out = dst;
    if (len) *len = (UINT)got + 1u;
    return TRUE;
}

/* ------------------------------------------------------------------ VerLanguageName / VerFindFile / VerInstallFile */

static std::u16string ver_lang_lookup(DWORD lang)
{
    const WORD id = (WORD)lang;
    /* names that are not those of the locale data: the first five as recorded (win26100 sweep212 q1440.lang.*;
     * four cut at 30 characters, their ends inferred from the length), the others not recorded yet */
    static const struct { WORD id; const char16_t *name; } exact[] = {
        { 0x0400, u"Process Default Language" }, { 0x040A, u"Spanish (Spain, Traditional Sort)" }, { 0x0C0A, u"Spanish (Spain, International Sort)" },
        { 0x081A, u"Serbian (Latin, Serbia and Montenegro (Former))" }, { 0x0C1A, u"Serbian (Cyrillic, Serbia and Montenegro (Former))" },
        { 0x0403, u"Catalan (Catalan)" }, { 0x0405, u"Czech (Czech Republic)" }, { 0x0412, u"Korean (Korea)" }, { 0x0414, u"Norwegian, Bokmal (Norway)" },
        { 0x041F, u"Turkish (Turkey)" }, { 0x0804, u"Chinese (Simplified, PRC)" },
    };
    if (id == 0x0400) tt_set_last_error(0);
    for (const auto &e : exact) if (e.id == id) return e.name;
    const DWORD sub = id >> 10, type = sub == 0 || sub == 0x1F ? 0x1001 /* LOCALE_SENGLISHLANGUAGENAME */ : 2 /* LOCALE_SLANGUAGE */;
    typedef int (WINAPI *gli_t)(DWORD, DWORD, LPWSTR, int);
    gli_t gli = (gli_t)VER_K32("GetLocaleInfoW");
    const DWORD kept = tt_get_last_error();
    WCHAR b[128];
    int n = id & 0x3FF || id == 0x0800 || id == 0x0C00 /* the user's */ ? gli(id, type, b, 128) : 0;
    tt_set_last_error(kept);
    return n > 1 ? std::u16string((const char16_t *)b, (size_t)n - 1) : u"Language Neutral";
}

static WINAPI DWORD tt_VerLanguageNameW(DWORD wLang, LPWSTR szLang, DWORD cchLang)
{
    if (!szLang || cchLang <= 1) return 0;
    const std::u16string name = ver_lang_lookup(wLang);
    size_t copy = std::min<size_t>(name.size(), cchLang - 1);
    WCHAR nul = 0;
    if (!tt_mem_writable(szLang, (copy + 1) * sizeof(WCHAR)) ||
        (copy && !tt_poke_copy(szLang, name.c_str(), copy * sizeof(WCHAR))) ||
        !tt_poke_copy(szLang + copy, &nul, sizeof(nul)))
        return 0;
    return (DWORD)copy;
}

static WINAPI DWORD tt_VerLanguageNameA(DWORD wLang, LPSTR szLang, DWORD cchLang)
{
    if (!szLang || !cchLang || !tt_mem_writable(szLang, cchLang)) return 0;
    const std::string name = tt_u16_to_acp(ver_lang_lookup(wLang));
    size_t copy = std::min<size_t>(name.size(), cchLang - 1);
    char nul = 0;
    if ((copy && !tt_poke_copy(szLang, name.data(), copy)) || !tt_poke_copy(szLang + copy, &nul, 1))
        return 0;
    return (DWORD)copy;
}

static bool ver_file_exists_win(const std::string &dir, const std::string &file)
{
    std::string full = dir;
    if (!full.empty() && full.back() != '\\' && full.back() != '/') full.push_back('\\');
    full += file;
    char *up = tt_win_to_unix(full.c_str());
    if (!up) return false;
    struct stat st;
    bool ok = (stat(up, &st) == 0 && S_ISREG(st.st_mode));
    free(up);
    return ok;
}

static std::string ver_lower(std::string s)
{
    for (char &c : s) {
        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
        if (c == '/') c = '\\';
    }
    while (s.size() > 3 && s.back() == '\\') s.pop_back();
    return s;
}

static bool ver_is_safe_filename(const WCHAR *s)
{
    if (!s || !s[0]) return false;
    size_t len = 0;
    for (; s[len]; len++) {
        WCHAR c = s[len];
        if (c <= 0x1Fu || c == '\\' || c == '/' || c == ':') return false;
    }
    if ((len == 1 && s[0] == '.') || (len == 2 && s[0] == '.' && s[1] == '.'))
        return false;
    return true;
}

static WINAPI DWORD tt_VerFindFileW(DWORD uFlags, LPCWSTR szFileName, LPCWSTR szWinDir, LPCWSTR szAppDir,
                                    LPWSTR szCurDir, UINT *puCurDirLen, LPWSTR szDestDir, UINT *puDestDirLen)
{
    if (!szFileName || !puCurDirLen || !puDestDirLen ||
        !tt_mem_writable(puCurDirLen, sizeof(*puCurDirLen)) ||
        !tt_mem_writable(puDestDirLen, sizeof(*puDestDirLen)))
        return 0;
    std::u16string wfn, wwin, wapp;
    if (!tt_peek_guest_wstr(szFileName, wfn, false) ||
        !tt_peek_guest_wstr(szWinDir, wwin, true) ||
        !tt_peek_guest_wstr(szAppDir, wapp, true))
        return 0;
    std::string fn = tt_u16_to_utf8(wfn);
    typedef UINT (WINAPI *gd_t)(LPWSTR, UINT);
    auto get_dir = [](gd_t p, const char *fallback) -> std::string {
        std::u16string dir;
        if (p && ver_query_path_w([&](WCHAR *b, DWORD cap) -> DWORD { return p(b, (UINT)cap); }, dir))
            return tt_u16_to_utf8(dir);
        return fallback;
    };
    std::string win_dir = !wwin.empty() ? tt_u16_to_utf8(wwin) : get_dir((gd_t)VER_K32("GetWindowsDirectoryW"), "C:\\windows");
    std::string sys_dir = get_dir((gd_t)VER_K32("GetSystemDirectoryW"), "C:\\windows\\system32");
    std::string app_dir = !wapp.empty() ? tt_u16_to_utf8(wapp) : "";
    bool shared = (uFlags & 1u /* VFFF_ISSHAREDFILE */) != 0;
    std::string dest = shared ? sys_dir : app_dir;

    /* Search order for existing file: app_dir, current dir, win_dir, sys_dir */
    std::string cur;
    std::vector<std::string> search;
    if (!app_dir.empty()) search.push_back(app_dir);
    {
        typedef DWORD (WINAPI *gcd_t)(DWORD, LPWSTR);
        auto p = (gcd_t)VER_K32("GetCurrentDirectoryW");
        std::u16string cwd;
        if (p && ver_query_path_w([&](WCHAR *b, DWORD cap) { return p(cap, b); }, cwd))
            search.push_back(tt_u16_to_utf8(cwd));
    }
    search.push_back(win_dir);
    search.push_back(sys_dir);
    for (const auto &d : search) {
        if (ver_file_exists_win(d, fn)) { cur = d; break; }
    }

    DWORD ret = 0;
    if (cur.empty())
        tt_set_last_error(3 /* ERROR_PATH_NOT_FOUND */);
    if (ver_lower(cur) != ver_lower(dest))
        ret |= 1u /* VFF_CURNEDEST */;

    auto copy_out = [&](const std::string &src, LPWSTR dst, UINT *plen) {
        UINT in_len = 0;
        if (!tt_peek_copy(&in_len, plen, sizeof(in_len))) { ret |= 4u; return; }
        WCHAR *w = tt_a2w(src.c_str(), -1, 65001);
        UINT need = (UINT)(w ? tt_wcslen(w) + 1 : 1);
        size_t need_bytes = 0, plen_bytes = 0;
        WCHAR nul = 0;
        if (!dst || in_len < need || !tt::checked_mul((size_t)need, sizeof(WCHAR), &need_bytes) ||
            !tt_mem_writable(dst, need_bytes)) {
            ret |= 4u /* VFF_BUFFTOOSMALL */;
            if (dst && in_len > 0 && in_len < need && w &&
                tt::checked_mul((size_t)in_len, sizeof(WCHAR), &plen_bytes) &&
                tt_mem_writable(dst, plen_bytes)) {
                if (in_len > 1) tt_poke_copy(dst, w, (in_len - 1) * sizeof(WCHAR));
                tt_poke_copy(dst + (in_len - 1), &nul, sizeof(nul));
            }
            tt_poke_copy(plen, &need, sizeof(need));
        } else {
            if (!(w ? tt_poke_copy(dst, w, need_bytes) : tt_poke_copy(dst, &nul, sizeof(nul))))
                ret |= 4u;
            tt_poke_copy(plen, &need, sizeof(need));
        }
        free(w);
    };
    copy_out(cur, szCurDir, puCurDirLen);
    copy_out(dest, szDestDir, puDestDirLen);
    if (ret & 4u) ret = 4u;
    return ret;
}

static WINAPI DWORD tt_VerFindFileA(DWORD uFlags, LPCSTR szFileName, LPCSTR szWinDir, LPCSTR szAppDir,
                                    LPSTR szCurDir, UINT *puCurDirLen, LPSTR szDestDir, UINT *puDestDirLen)
{
    if (!szFileName || !puCurDirLen || !puDestDirLen ||
        !tt_mem_writable(puCurDirLen, sizeof(*puCurDirLen)) ||
        !tt_mem_writable(puDestDirLen, sizeof(*puDestDirLen)))
        return 0;
    std::string afn, awin, aapp;
    bool oom = false;
    if (!tt_peek_guest_astr(szFileName, afn, false, &oom) ||
        !tt_peek_guest_astr(szWinDir, awin, true, &oom) ||
        !tt_peek_guest_astr(szAppDir, aapp, true, &oom)) {
        if (oom) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    tt::A16 wfn(afn.c_str()), wwin(szWinDir ? awin.c_str() : nullptr), wapp(szAppDir ? aapp.c_str() : nullptr);
    if (!wfn.c_str() || (szWinDir && !wwin.c_str()) || (szAppDir && !wapp.c_str())) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    std::vector<WCHAR> wcur, wdest;
    if (!tt::try_vec_grow(wcur, MAX_PATH) || !tt::try_vec_grow(wdest, MAX_PATH)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    wcur.assign(MAX_PATH, 0);
    wdest.assign(MAX_PATH, 0);
    UINT wclen = (UINT)wcur.size(), wdlen = (UINT)wdest.size();
    DWORD ret = tt_VerFindFileW(uFlags, wfn.c_str(), szWinDir ? wwin.c_str() : nullptr,
                                szAppDir ? wapp.c_str() : nullptr, wcur.data(), &wclen, wdest.data(), &wdlen);
    if (ret & 4u /* VFF_BUFFTOOSMALL */) {
        if (wclen > wcur.size()) {
            if (!tt::try_vec_grow(wcur, wclen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
            wcur.assign(wclen, 0);
        }
        if (wdlen > wdest.size()) {
            if (!tt::try_vec_grow(wdest, wdlen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
            wdest.assign(wdlen, 0);
        }
        wclen = (UINT)wcur.size();
        wdlen = (UINT)wdest.size();
        ret = tt_VerFindFileW(uFlags, wfn.c_str(), szWinDir ? wwin.c_str() : nullptr,
                              szAppDir ? wapp.c_str() : nullptr, wcur.data(), &wclen, wdest.data(), &wdlen);
    }
    ret &= ~4u;
    auto copy_a = [&](const WCHAR *wsrc, LPSTR dst, UINT *plen) {
        UINT in_len = 0;
        if (!tt_peek_copy(&in_len, plen, sizeof(in_len))) { ret |= 4u; return; }
        int need = tt_utf16_to_acp(wsrc, -1, nullptr, 0);
        if (need <= 0) need = 1;
        UINT uneed = (UINT)need;
        if (!dst || in_len < uneed || !tt_mem_writable(dst, (size_t)need)) {
            ret |= 4u /* VFF_BUFFTOOSMALL */;
            tt_poke_copy(plen, &uneed, sizeof(uneed));
        } else {
            std::string acp;
            if (!tt::try_str_reset_resize(acp, (size_t)need)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                ret |= 4u;
                tt_poke_copy(plen, &uneed, sizeof(uneed));
                return;
            }
            int got = tt_utf16_to_acp(wsrc, -1, &acp[0], need);
            if (got <= 0) acp[0] = '\0';
            if (!tt_poke_copy(dst, acp.data(), (size_t)need)) ret |= 4u;
            tt_poke_copy(plen, &uneed, sizeof(uneed));
        }
    };
    copy_a(wcur.data(), szCurDir, puCurDirLen);
    copy_a(wdest.data(), szDestDir, puDestDirLen);
    if (ret & 4u) ret = 4u;
    return ret;
}

bool tt_pe_file_version(const char *unix_path, uint32_t *ms, uint32_t *ls);

struct VerInstallMeta {
    uint32_t ms = 0, ls = 0, os = 0, type = 0, subtype = 0;
    std::vector<uint32_t> langs;
};
static bool read_ver_install_meta(const char *unix_path, VerInstallMeta &out)
{
    tt::TryBuf block;
    if (!unix_path || !read_version_resource(unix_path, block) || block.size() < 6) return false;
    const uint8_t *bp = (const uint8_t *)block.data();
    const uint8_t *v = nullptr; UINT len = 0; bool text = false;
    if (!query(bp, u"\\", &v, &len, &text) || !v || len < 44) return false;
    uint32_t sig = 0; memcpy(&sig, v, 4);
    if (sig != 0xFEEF04BDu) return false;
    memcpy(&out.ms,      v + 8,  4);
    memcpy(&out.ls,      v + 12, 4);
    memcpy(&out.os,      v + 32, 4);
    memcpy(&out.type,    v + 36, 4);
    memcpy(&out.subtype, v + 40, 4);
    const uint8_t *tr = nullptr; UINT tr_len = 0; bool tr_text = false;
    if (query(bp, u"\\VarFileInfo\\Translation", &tr, &tr_len, &tr_text) && tr && tr_len >= 4) {
        size_t cnt = tr_len / 4;
        if (tt::try_vec_grow(out.langs, cnt)) {
            out.langs.resize(cnt);
            memcpy(out.langs.data(), tr, cnt * 4);
        }
    }
    return true;
}

static WINAPI DWORD tt_VerInstallFileW(DWORD uFlags, LPCWSTR szSrcFileName, LPCWSTR szDestFileName,
                                       LPCWSTR szSrcDir, LPCWSTR szDestDir, LPCWSTR szCurDir,
                                       LPWSTR szTmpFile, UINT *puTmpFileLen)
{
    constexpr DWORD VIF_TEMPFILE_        = 0x00000001u;
    constexpr DWORD VIF_MISMATCH_        = 0x00000002u;
    constexpr DWORD VIF_SRCOLD_          = 0x00000004u;
    constexpr DWORD VIF_DIFFLANG_        = 0x00000008u;
    constexpr DWORD VIF_DIFFTYPE_        = 0x00000020u;
    constexpr DWORD VIF_WRITEPROT_       = 0x00000040u;
    constexpr DWORD VIF_FILEINUSE_       = 0x00000080u;
    constexpr DWORD VIF_CANNOTCREATE_    = 0x00000800u;
    constexpr DWORD VIF_CANNOTRENAME_    = 0x00002000u;
    constexpr DWORD VIF_CANNOTDELETECUR_ = 0x00004000u;
    constexpr DWORD VIF_CANNOTREADSRC_   = 0x00010000u;
    constexpr DWORD VIF_BUFFTOOSMALL_    = 0x00040000u;
    constexpr DWORD VIFF_FORCEINSTALL_   = 0x00000001u;
    constexpr DWORD VIFF_DONTDELETEOLD_  = 0x00000002u;

    if (!szSrcFileName || !szDestFileName || !szSrcDir || !szDestDir) {
        tt_set_last_error(0);
        return VIF_CANNOTREADSRC_;
    }
    if (puTmpFileLen && !tt_mem_writable(puTmpFileLen, sizeof(*puTmpFileLen)))
        return VIF_BUFFTOOSMALL_;
    std::u16string wsrc_fn, wdst_fn, wsrc_dir, wdst_dir, wcur_dir;
    if (!tt_peek_guest_wstr(szSrcFileName, wsrc_fn, false) ||
        !tt_peek_guest_wstr(szDestFileName, wdst_fn, false) ||
        !tt_peek_guest_wstr(szSrcDir, wsrc_dir, false) ||
        !tt_peek_guest_wstr(szDestDir, wdst_dir, false) ||
        !tt_peek_guest_wstr(szCurDir, wcur_dir, true)) {
        tt_set_last_error(0);
        return VIF_CANNOTREADSRC_;
    }
    if (!ver_is_safe_filename((LPCWSTR)wsrc_fn.c_str())) {
        tt_set_last_error(0);
        return VIF_CANNOTREADSRC_;
    }
    if (!ver_is_safe_filename((LPCWSTR)wdst_fn.c_str()))
        return VIF_CANNOTCREATE_;
    auto join_utf8 = [](const std::string &dir, const std::string &file) {
        std::string s = dir;
        if (!s.empty() && s.back() != '\\' && s.back() != '/') s.push_back('\\');
        s += file;
        return s;
    };
    std::string src_dir_u8 = tt_u16_to_utf8(wsrc_dir);
    std::string dst_dir_u8 = tt_u16_to_utf8(wdst_dir);
    std::string src_fn_u8  = tt_u16_to_utf8(wsrc_fn);
    std::string dst_fn_u8  = tt_u16_to_utf8(wdst_fn);
    std::string src_win = join_utf8(src_dir_u8, src_fn_u8);
    std::string dst_win = join_utf8(dst_dir_u8, dst_fn_u8);
    char *src_u = tt_win_to_unix(src_win.c_str());
    char *dst_u = tt_win_to_unix(dst_win.c_str());
    if (!src_u || !dst_u) { free(src_u); free(dst_u); tt_set_last_error(0); return VIF_CANNOTREADSRC_; }

    int sfd = tt_open_regular_ro(src_u);
    if (sfd < 0) { free(src_u); free(dst_u); tt_set_last_error(0); return VIF_CANNOTREADSRC_; }

    const DWORD kept = tt_get_last_error();   /* from here on it stays as it was (win26100 sweep208 q1440.verinst.*, as all below) */
    /* no temporary file is left: an empty name */
    auto no_temp = [&](DWORD r) {
        UINT in_len = 0;
        if (szTmpFile && puTmpFileLen && tt_peek_copy(&in_len, puTmpFileLen, sizeof(in_len)) &&
            in_len > 0 && tt_poke_zero(szTmpFile, sizeof(WCHAR))) {
            UINT one = 1;
            tt_poke_copy(puTmpFileLen, &one, sizeof(one));
        }
        return r;
    };
    typedef DWORD (WINAPI *attr_t)(LPCWSTR);
    const tt::U16 dst_w(dst_win.c_str());
    if (!dst_w.c_str()) { close(sfd); free(src_u); free(dst_u); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return no_temp(VIF_CANNOTCREATE_); }
    DWORD attr = ((attr_t)VER_K32("GetFileAttributesW"))(dst_w.c_str());
    tt_set_last_error(kept);
    if (attr != ~0u && (attr & 0x11 /* a file, FILE_ATTRIBUTE_READONLY */) == 1) { close(sfd); free(src_u); free(dst_u); return no_temp(VIF_WRITEPROT_); }

    static uint32_t ver_tmp_seq = 0;
    std::string tmp_name;
    char *tmp_u = nullptr;
    int tfd = -1;
    for (int attempt = 0; attempt < 32; attempt++) {
        uint32_t seq = __atomic_add_fetch(&ver_tmp_seq, 1, __ATOMIC_RELAXED);
        tmp_name = dst_fn_u8 + "." + std::to_string((unsigned)getpid()) + "." + std::to_string(seq) + ".tmp";
        std::string tmp_win = join_utf8(dst_dir_u8, tmp_name);
        tmp_u = tt_win_to_unix(tmp_win.c_str());
        if (!tmp_u) break;
        tfd = tt_open_eintr(tmp_u, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0666);
        if (tfd >= 0) break;
        int e = errno;
        free(tmp_u); tmp_u = nullptr;
        if (e != EEXIST) break;
    }
    if (tfd < 0 || !tmp_u) {
        if (tfd >= 0) close(tfd);
        close(sfd); free(src_u); free(dst_u); free(tmp_u); return VIF_CANNOTCREATE_;
    }
    BYTE buf[2048];
    bool write_ok = true;
    for (;;) {
        ssize_t n = tt_read_some_fd(sfd, buf, sizeof(buf));
        if (n < 0) { write_ok = false; break; }
        if (n == 0) break;
        if (!tt_write_all_fd(tfd, buf, (size_t)n)) { write_ok = false; break; }
    }
    close(sfd);
    if (close(tfd) != 0) write_ok = false;
    if (!write_ok) {
        unlink(tmp_u);
        free(src_u); free(dst_u); free(tmp_u);
        return VIF_CANNOTCREATE_;
    }

    DWORD ret = 0;
    struct stat st;
    if (!(uFlags & VIFF_FORCEINSTALL_) && stat(dst_u, &st) == 0) {
        typedef HANDLE (WINAPI *create_t)(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
        typedef BOOL (WINAPI *close_t)(HANDLE);
        auto opens = [&](DWORD access, DWORD share) {
            HANDLE h = ((create_t)VER_K32("CreateFileW"))(dst_w.c_str(), access, share, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
            return h != INVALID_HANDLE_VALUE && ((close_t)VER_K32("CloseHandle"))(h);
        };
        VerInstallMeta sm, dm;
        /* (the version of a file held without sharing cannot be read) */
        if (opens(0x80000000u /* GENERIC_READ */, 7) && read_ver_install_meta(dst_u, dm)) {
            if (!read_ver_install_meta(tmp_u, sm)) {
                ret |= VIF_SRCOLD_ | VIF_MISMATCH_;
            } else {
                uint64_t sv = ((uint64_t)sm.ms << 32) | sm.ls;
                uint64_t dv = ((uint64_t)dm.ms << 32) | dm.ls;
                if (sv < dv) ret |= VIF_SRCOLD_ | VIF_MISMATCH_;
                if (sm.os != dm.os || sm.type != dm.type || sm.subtype != dm.subtype) ret |= VIF_DIFFTYPE_ | VIF_MISMATCH_;
                if (!dm.langs.empty()) {
                    bool lang_ok = false;
                    for (uint32_t dl : dm.langs) {
                        for (uint32_t sl : sm.langs) if (sl == dl) { lang_ok = true; break; }
                        if (lang_ok) break;
                    }
                    if (!lang_ok) ret |= VIF_DIFFLANG_ | VIF_MISMATCH_;
                }
            }
            if (ret && !opens(0xC0000000u /* GENERIC_READ|GENERIC_WRITE */, 0) && tt_get_last_error() == 32 /* ERROR_SHARING_VIOLATION */)
                ret |= VIF_FILEINUSE_;
        }
        tt_set_last_error(kept);
    }

    if (!ret) {
        bool other = lstat(dst_u, &st) == 0 && !S_ISREG(st.st_mode);
        /* by kernel32's own rules, in one step: the old file is there until the new one is */
        typedef BOOL (WINAPI *move_t)(LPCWSTR, LPCWSTR, DWORD);
        const tt::U16 tmp_w(join_utf8(dst_dir_u8, tmp_name).c_str());
        if (!tmp_w.c_str()) {
            unlink(tmp_u);
            ret = VIF_CANNOTRENAME_;
        } else if (other || !((move_t)VER_K32("MoveFileExW"))(tmp_w.c_str(), dst_w.c_str(), 1 /* MOVEFILE_REPLACE_EXISTING */)) {
            DWORD e = other ? 0 : tt_get_last_error();
            /* (5: a loaded program file; the folder itself can be written) */
            if (e == ERROR_ACCESS_DENIED || e == 32 /* ERROR_SHARING_VIOLATION */ || e == 1224 /* ERROR_USER_MAPPED_FILE */) ret = VIF_FILEINUSE_;
            else { unlink(tmp_u); ret = VIF_CANNOTRENAME_; }
        }
        if (!ret && !wcur_dir.empty() && !(uFlags & VIFF_DONTDELETEOLD_)) {
            std::string cur_win = join_utf8(tt_u16_to_utf8(wcur_dir), dst_fn_u8);
            char *cur_u = tt_win_to_unix(cur_win.c_str());
            struct stat cst, dst_st;
            if (cur_u && stat(cur_u, &cst) == 0 && S_ISREG(cst.st_mode) &&
                (stat(dst_u, &dst_st) != 0 || cst.st_dev != dst_st.st_dev || cst.st_ino != dst_st.st_ino)) {
                const tt::U16 cur_w(cur_win.c_str());
                typedef BOOL (WINAPI *del_t)(LPCWSTR);
                if (!cur_w.c_str() || !((del_t)VER_K32("DeleteFileW"))(cur_w.c_str()))
                    ret = VIF_CANNOTDELETECUR_;
            }
            free(cur_u);
        }
        tt_set_last_error(kept);
        if (!ret || ret == VIF_CANNOTRENAME_ || ret == VIF_CANNOTDELETECUR_) { free(src_u); free(dst_u); free(tmp_u); return no_temp(ret); }
    }
    /* the new file stays under a temporary name, so that an installer can put it in place at the next start of Windows */
    ret |= VIF_TEMPFILE_;
    if (puTmpFileLen) {
        UINT in_len = 0;
        if (!tt_peek_copy(&in_len, puTmpFileLen, sizeof(in_len))) {
            ret |= VIF_BUFFTOOSMALL_;
        } else {
            WCHAR *wt = tt_a2w(tmp_name.c_str(), -1, 65001);
            UINT need = (UINT)(wt ? tt_wcslen(wt) + 1 : 1);
            size_t need_bytes = 0;
            if (!szTmpFile || in_len < need || !tt::checked_mul((size_t)need, sizeof(WCHAR), &need_bytes) ||
                !tt_mem_writable(szTmpFile, need_bytes)) {
                ret |= VIF_BUFFTOOSMALL_;
            } else if (wt && !tt_poke_copy(szTmpFile, wt, need_bytes)) {
                ret |= VIF_BUFFTOOSMALL_;
            }
            tt_poke_copy(puTmpFileLen, &need, sizeof(need));
            free(wt);
        }
    }
    free(src_u); free(dst_u); free(tmp_u);
    return ret;
}

static WINAPI DWORD tt_VerInstallFileA(DWORD uFlags, LPCSTR szSrcFileName, LPCSTR szDestFileName,
                                       LPCSTR szSrcDir, LPCSTR szDestDir, LPCSTR szCurDir,
                                       LPSTR szTmpFile, UINT *puTmpFileLen)
{
    if (!szSrcFileName || !szDestFileName || !szSrcDir || !szDestDir) return 0x00010000u;
    if (puTmpFileLen && !tt_mem_writable(puTmpFileLen, sizeof(*puTmpFileLen)))
        return 0x00040000u /* VIF_BUFFTOOSMALL */;
    std::string as, ad, asd, add, acd;
    if (!tt_peek_guest_astr(szSrcFileName, as, false) ||
        !tt_peek_guest_astr(szDestFileName, ad, false) ||
        !tt_peek_guest_astr(szSrcDir, asd, false) ||
        !tt_peek_guest_astr(szDestDir, add, false) ||
        !tt_peek_guest_astr(szCurDir, acd, true))
        return 0x00010000u;
    tt::A16 ws(as.c_str()), wd(ad.c_str()), wsd(asd.c_str()), wdd(add.c_str()), wcd(szCurDir ? acd.c_str() : nullptr);
    if (!ws.c_str() || !wd.c_str() || !wsd.c_str() || !wdd.c_str() || (szCurDir && !wcd.c_str())) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0x00010000u;
    }
    size_t init_cap = std::max<size_t>(MAX_PATH, (wd.c_str() ? tt_wcslen(wd.c_str()) : 0) + 64);
    std::vector<WCHAR> wtmp;
    if (!tt::try_vec_grow(wtmp, init_cap)) return 0x00040000u /* VIF_BUFFTOOSMALL */;
    wtmp.assign(init_cap, 0);
    UINT wlen = (UINT)wtmp.size();
    DWORD r = tt_VerInstallFileW(uFlags, ws.c_str(), wd.c_str(), wsd.c_str(), wdd.c_str(),
                                 szCurDir ? wcd.c_str() : nullptr, wtmp.data(), &wlen);
    if (puTmpFileLen) {
        UINT in_len = 0;
        if (!tt_peek_copy(&in_len, puTmpFileLen, sizeof(in_len))) {
            if (r & 1u /* VIF_TEMPFILE */) r |= 0x00040000u /* VIF_BUFFTOOSMALL */;
        } else {
            int need = tt_utf16_to_acp(wtmp.data(), -1, nullptr, 0);
            if (need <= 0) need = 1;
            UINT uneed = (UINT)need;
            if (!szTmpFile || in_len < uneed || !tt_mem_writable(szTmpFile, (size_t)need)) {
                if (r & 1u /* VIF_TEMPFILE */) r |= 0x00040000u /* VIF_BUFFTOOSMALL */;
            } else {
                std::string acp;
                if (!tt::try_str_reset_resize(acp, (size_t)need)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    if (r & 1u /* VIF_TEMPFILE */) r |= 0x00040000u /* VIF_BUFFTOOSMALL */;
                } else {
                    int got = tt_utf16_to_acp(wtmp.data(), -1, &acp[0], need);
                    if (got <= 0) acp[0] = '\0';
                    if (!tt_poke_copy(szTmpFile, acp.data(), (size_t)need) && (r & 1u))
                        r |= 0x00040000u /* VIF_BUFFTOOSMALL */;
                }
            }
            tt_poke_copy(puTmpFileLen, &uneed, sizeof(uneed));
        }
    }
    return r;
}

TT_EXPORTS("version", version,
    TT_X(GetFileVersionInfoSizeW), TT_X(GetFileVersionInfoSizeA), TT_X(GetFileVersionInfoW), TT_X(GetFileVersionInfoA),
    TT_X(GetFileVersionInfoSizeExW), TT_X(GetFileVersionInfoExW), TT_X(GetFileVersionInfoSizeExA), TT_X(GetFileVersionInfoExA), TT_X(GetFileVersionInfoByHandle),
    TT_X(VerQueryValueW), TT_X(VerQueryValueA),
    TT_X(VerLanguageNameW), TT_X(VerLanguageNameA),
    TT_X(VerFindFileW), TT_X(VerFindFileA),
    TT_X(VerInstallFileW), TT_X(VerInstallFileA))

/* version!VerLanguageNameA/W forward to kernel32 in Windows/Wine */
TT_EXPORTS("kernel32", version_lang,
    TT_X(VerLanguageNameW), TT_X(VerLanguageNameA))

/* the version block Titania gives a builtin DLL (the stub files of src/builtin_programs.cpp carry it) */
std::vector<uint8_t> tt_version_synth(const char *file) { return synth(file); }

/* amd_ags.cpp: the file version (VS_FIXEDFILEINFO dwFileVersionMS/LS) of a PE file's own version resource,
 * never a synthesised one: false when the file has none */
bool tt_pe_file_version(const char *unix_path, uint32_t *ms, uint32_t *ls)
{
    tt::TryBuf block;
    if (!unix_path || !read_version_resource(unix_path, block) || block.size() < 6) return false;
    const uint8_t *v; UINT len; bool text;
    if (!query((const uint8_t *)block.data(), u"\\", &v, &len, &text) || !v || len < 16) return false;
    uint32_t sig; memcpy(&sig, v, 4);
    if (sig != 0xFEEF04BD) return false;
    memcpy(ms, v + 8, 4); memcpy(ls, v + 12, 4);
    return true;
}
