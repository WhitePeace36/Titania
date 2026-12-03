/*
 * Builtin programs: Windows system programs Titania implements itself (msiexec.exe, netsh.exe, hostopen.exe, regsvr32.exe, belauncher.exe, explorer.exe, svchost.exe, schtasks.exe, regedit.exe, reg.exe, cmd.exe), and titaniasetup.exe (the window of runtime installs). Each
 * prefix gets a small stub PE file under its system name (system32: PE32+, SysWOW64: PE32) so that
 * CreateProcess, ShellExecute and file-existence checks find it; the stub has no code and no marker (stub_of
 * recognises it by its bytes), and the loader runs the builtin entry point in its place.
 *
 * Builtin DLLs that are OS files programs look at on disk get a stub DLL file the same way: today
 * mscoree.dll (the CLR shim; the .NET Framework installer's NGEN step checks the version of
 * system32\mscoree.dll) and taskschd.dll (its TYPELIB resource is the Task Scheduler type library, which
 * scripts reach through LoadRegTypeLib). The stub carries the builtin's version resource (and that type library)
 * and nothing else; the loader never maps it as code (tt_builtin_stub_file) but serves the builtin, or treats the DLL
 * as missing while the builtin is not available.
 *
 * OS data files: stdole2.tlb, the OLE Automation type library ({00020430-0000-0000-C000-000000000046} 2.0:
 * OLE_COLOR, IFontDisp, IPictureDisp, StdFont, ...) that type libraries import, as Windows has it in system32
 * (SYS_WIN64) and SysWOW64 (SYS_WIN32); src/registry.cpp registers it. Made at build time by widl from Titania's
 * src/typelib/stdole2.idl and built into the runtime. Written only where no file of that name is.
 */
#include "titania.h"
#include <errno.h>
#include <stdio.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string.h>
#include <string>
#include <vector>
#include <algorithm>
#include <ctype.h>

std::vector<uint8_t> tt_version_synth(const char *file);   /* version.cpp */

asm(".pushsection .rodata\n.balign 16\n"
    ".type tt_stdole2_w32, @object\ntt_stdole2_w32:\n.incbin \"" TT_TYPELIB_DIR "/stdole2_win32.tlb\"\ntt_stdole2_w32_end:\n.balign 16\n"
    ".type tt_stdole2_w64, @object\ntt_stdole2_w64:\n.incbin \"" TT_TYPELIB_DIR "/stdole2_win64.tlb\"\ntt_stdole2_w64_end:\n.balign 16\n"
    ".type tt_taskschd_w32, @object\ntt_taskschd_w32:\n.incbin \"" TT_TYPELIB_DIR "/taskschd_win32.tlb\"\ntt_taskschd_w32_end:\n.balign 16\n"
    ".type tt_taskschd_w64, @object\ntt_taskschd_w64:\n.incbin \"" TT_TYPELIB_DIR "/taskschd_win64.tlb\"\ntt_taskschd_w64_end:\n"
    ".popsection");
extern "C" const uint8_t tt_stdole2_w32[], tt_stdole2_w32_end[], tt_stdole2_w64[], tt_stdole2_w64_end[];
extern "C" const uint8_t tt_taskschd_w32[], tt_taskschd_w32_end[], tt_taskschd_w64[], tt_taskschd_w64_end[];

extern int tt_msiexec_main(void);   /* msi_product.cpp */
extern int tt_netsh_main(void);     /* netsh.cpp */
extern int tt_regsvr32_main(void);  /* regsvr32.cpp */
extern int tt_hostopen_main(void);  /* shell_ext.cpp: opens documents and URLs in the Linux desktop's handler */
extern int tt_belauncher_main(void);   /* anticheat.cpp: stands in for a game's BattlEye launcher (BattlEye on, the default) */
extern int tt_redist_ui_main(void);   /* redist_ui.cpp: titaniasetup.exe, the window of runtime installs (titania --redist-ui) */
extern int tt_svchost_main(void);    /* taskschd_engine.cpp: the host of the services Titania runs as processes (Schedule) */
extern int tt_schtasks_main(void);   /* taskschd_engine.cpp */
extern int tt_explorer_main(void);    /* explorer.cpp: Explorer's COM classes (ShellWindows) */
extern int tt_regedit_main(void);     /* regedit.cpp: .reg import and export */
extern int tt_reg_main(void);         /* reg_exe.cpp */
extern int tt_cmd_main(void);         /* cmd_exe.cpp */

namespace {
/* A stub carries no marker: it is recognised by its bytes (stub_of), which nothing but Titania writes: the headers
 * stub_pe makes, one .rsrc section with the three-level version resource tree, nothing else (no code). The name
 * comes from the file name. Stubs written before carried a marker: the tag C7 5B 1E A0/A1 and the name in the DOS
 * header's e_res2 (0x28), before that the text "Titania builtin program: <name>" at 0x40 (bug: both are a signature a
 * program can scan system32 for); still recognised, and rewritten (write_file). */
const uint8_t OLD_TAG[4] = { 0xC7, 0x5B, 0x1E, 0xA0 }, OLD_DLL_TAG[4] = { 0xC7, 0x5B, 0x1E, 0xA1 };
const char OLD_MARKER[] = "Titania builtin program: ";
const char OLD_DLL_MARKER[] = "Titania builtin DLL: ";
const uint8_t DOS_STUB[] = { 0x0E, 0x1F, 0xBA, 0x0E, 0x00, 0xB4, 0x09, 0xCD, 0x21, 0xB8, 0x01, 0x4C, 0xCD, 0x21,
                             'T', 'h', 'i', 's', ' ', 'p', 'r', 'o', 'g', 'r', 'a', 'm', ' ', 'c', 'a', 'n', 'n', 'o', 't', ' ',
                             'b', 'e', ' ', 'r', 'u', 'n', ' ', 'i', 'n', ' ', 'D', 'O', 'S', ' ', 'm', 'o', 'd', 'e', '.',
                             '\r', '\r', '\n', '$' };
const size_t HDR = 0x400;   /* the headers' size in the file; .rsrc follows */
const char *const stub_dlls[] = { "mscoree", "taskschd" };
struct Program { const char *name; int (*entry)(void); };
const Program programs[] = { { "msiexec", tt_msiexec_main }, { "netsh", tt_netsh_main }, { "hostopen", tt_hostopen_main }, { "regsvr32", tt_regsvr32_main },
                             { "belauncher", tt_belauncher_main }, { "explorer", tt_explorer_main }, { "titaniasetup", tt_redist_ui_main },
                             { "svchost", tt_svchost_main }, { "schtasks", tt_schtasks_main }, { "regedit", tt_regedit_main },
                             { "reg", tt_reg_main }, { "cmd", tt_cmd_main } };

/* a resource of a stub: a named type ("TYPELIB") or an id one (16, RT_VERSION), always name id 1, language 0x409 */
struct Res { const char *type; uint16_t type_id; const uint8_t *data; size_t size; };

/* the .rsrc section at rva of the resources res: root -> type -> id 1 -> language 0x409 -> data entry for each, then
 * the type names, then the data (16-aligned). entries gets the offset of each data entry, tree the size of everything
 * before the data (what stub_of compares) */
std::vector<uint8_t> rsrc_section(std::vector<Res> res, uint32_t rva, std::vector<uint32_t> *entries, uint32_t *tree)
{
    auto upper = [](const char *t) { std::string u(t); for (char &c : u) c = (char)toupper((unsigned char)c); return u; };
    std::sort(res.begin(), res.end(), [&](const Res &x, const Res &y) {   /* named types first, by name, then by id */
        if (!x.type != !y.type) return x.type != nullptr;
        return x.type ? upper(x.type) < upper(y.type) : x.type_id < y.type_id;
    });
    const uint32_t nt = (uint32_t)res.size();
    uint32_t at = 16 + 8 * nt;   /* past the root */
    std::vector<uint32_t> type_dir(nt), name_dir(nt), entry(nt), str(nt), data(nt);
    for (uint32_t i = 0; i < nt; i++) { type_dir[i] = at; at += 24; name_dir[i] = at; at += 24; }
    for (uint32_t i = 0; i < nt; i++) { entry[i] = at; at += 16; }
    for (uint32_t i = 0; i < nt; i++) if (res[i].type) { str[i] = at; at += 2 + 2 * (uint32_t)strlen(res[i].type); }
    *tree = at;
    for (uint32_t i = 0; i < nt; i++) { at = (at + 15) & ~15u; data[i] = at; at += (uint32_t)res[i].size; }
    std::vector<uint8_t> rs(at);
    auto dir = [&](uint32_t d, uint32_t id, uint32_t next, bool leaf) {
        rs[d + 14] = 1;                                           /* NumberOfIdEntries */
        *(uint32_t *)&rs[d + 16] = id;
        *(uint32_t *)&rs[d + 20] = leaf ? next : (next | 0x80000000u);
    };
    for (uint32_t i = 0; i < nt; i++) {
        uint8_t *e = &rs[16 + 8 * i];
        if (res[i].type) {
            rs[12]++;                                             /* NumberOfNamedEntries */
            *(uint32_t *)e = str[i] | 0x80000000u;
            *(uint16_t *)&rs[str[i]] = (uint16_t)strlen(res[i].type);
            for (size_t c = 0; res[i].type[c]; c++) *(uint16_t *)&rs[str[i] + 2 + 2 * c] = (uint8_t)res[i].type[c];
        } else {
            rs[14]++;                                             /* NumberOfIdEntries */
            *(uint32_t *)e = res[i].type_id;
        }
        *(uint32_t *)(e + 4) = type_dir[i] | 0x80000000u;
        dir(type_dir[i], 1, name_dir[i], false);
        dir(name_dir[i], 0x409, entry[i], true);
        *(uint32_t *)&rs[entry[i]] = rva + data[i];               /* OffsetToData (an RVA) */
        *(uint32_t *)&rs[entry[i] + 4] = (uint32_t)res[i].size;
        memcpy(&rs[data[i]], res[i].data, res[i].size);
    }
    if (entries) *entries = entry;
    return rs;
}

/* the stub of a program (msiexec.exe) or DLL (mscoree.dll): headers as MSVC's link writes them, one .rsrc section with
 * the version resource of the system32 file (review 170 L3: programs had none) and the file's other resources:
 * taskschd.dll's TYPELIB 1 (the Task Scheduler type library, src/typelib/taskschd.idl), so that LoadTypeLib and
 * LoadRegTypeLib find it where Windows has it. entries/tree: as rsrc_section (for stub_of) */
std::vector<uint8_t> stub_pe(bool pe64, const char *file, bool dll, std::vector<uint32_t> *entries = nullptr, uint32_t *tree = nullptr)
{
    std::vector<uint8_t> ver = tt_version_synth(file);
    std::vector<Res> res = { { nullptr, 16, ver.data(), ver.size() } };   /* RT_VERSION */
    if (dll && !strcasecmp(file, "taskschd.dll"))
        res.push_back({ "TYPELIB", 0, pe64 ? tt_taskschd_w64 : tt_taskschd_w32,
                        (size_t)(pe64 ? tt_taskschd_w64_end - tt_taskschd_w64 : tt_taskschd_w32_end - tt_taskschd_w32) });
    const uint32_t rsrc_rva = 0x1000;
    uint32_t tree_size;
    std::vector<uint8_t> rs = rsrc_section(res, rsrc_rva, entries, &tree_size);
    if (tree) *tree = tree_size;
    uint32_t raw = ((uint32_t)rs.size() + 0x1FF) & ~0x1FFu;

    std::vector<uint8_t> v(HDR + raw);
    uint8_t *b = v.data();
    static const uint16_t dos_hdr[] = { 0x5A4D, 0x90, 3, 0, 4, 0, 0xFFFF, 0, 0xB8, 0, 0, 0, 0x40 };   /* as MSVC's link writes it */
    memcpy(b, dos_hdr, sizeof dos_hdr);
    *(uint32_t *)(b + 0x3C) = 0x80;
    memcpy(b + 0x40, DOS_STUB, sizeof DOS_STUB);
    uint8_t *pe = b + 0x80;
    memcpy(pe, "PE\0\0", 4);
    uint8_t *fh = pe + 4;
    *(uint16_t *)fh = pe64 ? 0x8664 : 0x14C;                       /* Machine */
    *(uint16_t *)(fh + 2) = 1;                                     /* NumberOfSections */
    *(uint16_t *)(fh + 16) = pe64 ? 0xF0 : 0xE0;                   /* SizeOfOptionalHeader */
    /* EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE / 32BIT_MACHINE (+ DLL) */
    *(uint16_t *)(fh + 18) = (uint16_t)((pe64 ? 0x22 : 0x102) | (dll ? 0x2000 : 0));
    uint8_t *oh = fh + 20;
    *(uint16_t *)oh = pe64 ? 0x20B : 0x10B;
    if (pe64) *(uint64_t *)(oh + 24) = dll ? 0x180000000ull : 0x140000000ull;   /* ImageBase */
    else *(uint32_t *)(oh + 28) = dll ? 0x10000000 : 0x400000;
    *(uint32_t *)(oh + 32) = 0x1000;                               /* SectionAlignment */
    *(uint32_t *)(oh + 36) = 0x200;                                /* FileAlignment */
    *(uint16_t *)(oh + 40) = 6;                                    /* OS version */
    *(uint16_t *)(oh + 48) = 6;                                    /* subsystem version */
    *(uint32_t *)(oh + 56) = rsrc_rva + ((raw + 0xFFF) & ~0xFFFu); /* SizeOfImage */
    *(uint32_t *)(oh + 60) = HDR;                                  /* SizeOfHeaders */
    *(uint16_t *)(oh + 68) = dll ? 3 : 2;                          /* Subsystem: console (no UI) / GUI, as msiexec.exe */
    *(uint16_t *)(oh + 70) = 0x8140;                               /* DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE */
    *(uint32_t *)(oh + (pe64 ? 108 : 92)) = 16;                    /* NumberOfRvaAndSizes */
    uint8_t *dd = oh + (pe64 ? 112 : 96);
    *(uint32_t *)(dd + 2 * 8) = rsrc_rva;                          /* DataDirectory[RESOURCE] */
    *(uint32_t *)(dd + 2 * 8 + 4) = (uint32_t)rs.size();
    uint8_t *sh = oh + (pe64 ? 0xF0 : 0xE0);
    memcpy(sh, ".rsrc", 5);
    *(uint32_t *)(sh + 8) = (uint32_t)rs.size();                   /* VirtualSize */
    *(uint32_t *)(sh + 12) = rsrc_rva;
    *(uint32_t *)(sh + 16) = raw;                                  /* SizeOfRawData */
    *(uint32_t *)(sh + 20) = HDR;                                  /* PointerToRawData */
    *(uint32_t *)(sh + 36) = 0x40000040;                           /* INITIALIZED_DATA | MEM_READ */
    memcpy(b + HDR, rs.data(), rs.size());
    return v;
}
/* the stub file name of a builtin: "msiexec.exe", "mscoree.dll" */
std::string stub_file(const char *name, bool dll) { return std::string(name) + (dll ? ".dll" : ".exe"); }

/* whether b (the first n bytes of the file named file, the whole file when it is a stub) is our stub: what stub_pe
 * makes for that name, apart from the resources' sizes (a runtime of another build reports another version, or has
 * another type library) and so the RVAs of all data but the first; or a stub with a marker from before. The headers and
 * the whole resource tree (types, type names, ids, languages) are compared: a file a program installed under that name
 * never matches. */
bool stub_of(const uint8_t *b, size_t n, const char *file, bool dll)
{
    if (n < 0x80 || b[0] != 'M' || b[1] != 'Z') return false;
    const char *old = dll ? OLD_DLL_MARKER : OLD_MARKER;
    if (!memcmp(b + 0x40, old, strlen(old))) return true;
    if (!memcmp(b + 0x28, dll ? OLD_DLL_TAG : OLD_TAG, 4) && !memcmp(b + 0x40, DOS_STUB, sizeof DOS_STUB)) return true;
    if (n < HDR + 0x50 || *(const uint32_t *)(b + 0x3C) != 0x80) return false;
    bool pe64 = *(const uint16_t *)(b + 0x84) == 0x8664;
    std::vector<uint32_t> entries;
    uint32_t tree;
    std::vector<uint8_t> want = stub_pe(pe64, file, dll, &entries, &tree);
    const size_t oh = 0x98, dd = oh + (pe64 ? 112 : 96), sh = oh + (pe64 ? 0xF0 : 0xE0);
    std::vector<size_t> vary = { oh + 56, dd + 2 * 8 + 4, sh + 8, sh + 16 };   /* sizes that follow the resources' */
    for (size_t i = 0; i < entries.size(); i++) {
        if (i) vary.push_back(HDR + entries[i]);              /* OffsetToData: after data of another size */
        vary.push_back(HDR + entries[i] + 4);                 /* Size */
    }
    std::sort(vary.begin(), vary.end());
    uint32_t raw = *(const uint32_t *)(b + sh + 16);
    if (n != HDR + raw || n < HDR + tree) return false;
    for (size_t i = 0, k = 0; i < HDR + tree; i++) {   /* the headers and the resource tree */
        if (k < vary.size() && i == vary[k]) { i += 3; k++; continue; }
        if (b[i] != want[i]) return false;
    }
    for (size_t i = 0; i < entries.size(); i++) {      /* every data within the section */
        uint32_t rva = *(const uint32_t *)(b + HDR + entries[i]), size = *(const uint32_t *)(b + HDR + entries[i] + 4);
        if (rva < 0x1000 + tree || (uint64_t)rva - 0x1000 + size > raw) return false;
    }
    return true;
}

/* whether the file at path is our stub of file */
bool file_is_stub(const char *path, const char *file, bool dll)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    std::vector<uint8_t> b(0x10000);
    ssize_t r = pread(fd, b.data(), b.size(), 0);
    close(fd);
    return r > 0 && stub_of(b.data(), (size_t)r, file, dll);
}

/* write want to path unless it is there already or a real file (installed by something else) has that name */
bool write_file(const char *path, const std::vector<uint8_t> &want, const char *file, bool dll)
{
    std::vector<uint8_t> have(want.size() + 0x10000);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t r = read(fd, have.data(), have.size());
        close(fd);
        if (r == (ssize_t)want.size() && !memcmp(have.data(), want.data(), want.size())) return true;
        if (r >= 0 && !stub_of(have.data(), (size_t)r, file, dll)) return true;
    }
    char tmp[4200];
    snprintf(tmp, sizeof tmp, "%s.tt-%d", path, (int)getpid());
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
    if (fd < 0) return false;
    bool ok = write(fd, want.data(), want.size()) == (ssize_t)want.size();
    close(fd);
    if (!ok || rename(tmp, path)) { unlink(tmp); return false; }
    return true;
}

/* a data file of the OS, written when there is no file of that name (an installed one, or one the user replaced, stays) */
bool write_missing(const char *path, const uint8_t *b, size_t n)
{
    struct stat st;
    if (!lstat(path, &st)) return true;
    char tmp[4200];
    snprintf(tmp, sizeof tmp, "%s.tt-%d", path, (int)getpid());
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    bool ok = write(fd, b, n) == (ssize_t)n;
    close(fd);
    /* never over a file another process made meanwhile; a filesystem without hard links (vfat, exFAT, some FUSE):
     * renameat2(RENAME_NOREPLACE), else a plain rename (review 110 R7: the file was never written there, and the
     * stub installation reran at every start) */
    if (ok && link(tmp, path) && errno != EEXIST) {
        ok = !renameat2(AT_FDCWD, tmp, AT_FDCWD, path, RENAME_NOREPLACE) || errno == EEXIST;
        if (!ok && (errno == EINVAL || errno == ENOSYS)) ok = !rename(tmp, path);
    }
    unlink(tmp);
    return ok;
}

bool write_stub(const char *path, bool pe64, const char *name, bool dll)
{
    std::string f = stub_file(name, dll);
    return write_file(path, stub_pe(pe64, f.c_str(), dll), f.c_str(), dll);
}
} // namespace

/* the stubs of every builtin program in a prefix. Review 75 F6: a stamp in the prefix (this runtime's binary and
 * options) makes this one small read per process start; the stubs are built and compared only when the runtime
 * changed (an update brings new stubs) or the stamp is missing. A stub deleted meanwhile stays deleted until then. */
void tt_builtin_programs_install(const char *prefix)
{
    char p[4096], key[160] = "", have[160] = "";
    struct stat st;
    if (!stat("/proc/self/exe", &st))
        snprintf(key, sizeof key, "%llx:%llx:%llx:%lld.%09ld", (unsigned long long)st.st_dev, (unsigned long long)st.st_ino,
                 (unsigned long long)st.st_size, (long long)st.st_mtim.tv_sec, st.st_mtim.tv_nsec);
    char stamp[4200];
    snprintf(stamp, sizeof stamp, "%s/.titania-stubs-%d", prefix, TT_64 ? 64 : 32);
    if (key[0]) {
        int fd = open(stamp, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            ssize_t r = read(fd, have, sizeof have - 1);
            close(fd);
            if (r > 0) { have[r] = 0; if (!strcmp(have, key)) return; }
        }
    }
    bool all = true;
    for (const Program &pr : programs) {
        if (pr.entry == tt_belauncher_main) continue;   /* tt_belauncher_install: only for a BattlEye launcher */
        if (pr.entry == tt_explorer_main || pr.entry == tt_regedit_main) {   /* C:\windows\explorer.exe, regedit.exe, and the 32-bit ones in SysWOW64 */
            snprintf(p, sizeof p, "%s/drive_c/windows/%s.exe", prefix, pr.name);
            all &= write_stub(p, true, pr.name, false);
        } else {
            snprintf(p, sizeof p, "%s/drive_c/windows/system32/%s.exe", prefix, pr.name);
            all &= write_stub(p, true, pr.name, false);
        }
        snprintf(p, sizeof p, "%s/drive_c/windows/SysWOW64/%s.exe", prefix, pr.name);
        all &= write_stub(p, false, pr.name, false);
    }
    for (const char *d : stub_dlls) {
        snprintf(p, sizeof p, "%s/drive_c/windows/system32/%s.dll", prefix, d);
        all &= write_stub(p, true, d, true);
        snprintf(p, sizeof p, "%s/drive_c/windows/SysWOW64/%s.dll", prefix, d);
        all &= write_stub(p, false, d, true);
    }
    snprintf(p, sizeof p, "%s/drive_c/windows/system32/stdole2.tlb", prefix);
    all &= write_missing(p, tt_stdole2_w64, (size_t)(tt_stdole2_w64_end - tt_stdole2_w64));
    snprintf(p, sizeof p, "%s/drive_c/windows/SysWOW64/stdole2.tlb", prefix);
    all &= write_missing(p, tt_stdole2_w32, (size_t)(tt_stdole2_w32_end - tt_stdole2_w32));
    if (!key[0] || !all) return;   /* a stub that could not be written: tried again at the next start */
    snprintf(p, sizeof p, "%s.tt-%d", stamp, (int)getpid());
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return;
    bool ok = write(fd, key, strlen(key)) == (ssize_t)strlen(key);
    close(fd);
    if (!ok || rename(p, stamp)) unlink(p);
}

/* titania --builtin NAME (Wine's command line, the Steam tool's files/bin/wine): the stub of the builtin program NAME
 * ("msiexec", "MSIEXEC.EXE") under prefix, for this runtime's architecture, in buf; false for any other name. The
 * launcher, setup and service programs are started by Titania itself and are not named here. restore: write the stub
 * when it is missing (deleted while the stamp of tt_builtin_programs_install stayed current). */
bool tt_builtin_program_stub(const char *prefix, const char *name, char *buf, size_t n, bool restore)
{
    size_t l = strlen(name);
    if (l > 4 && !strcasecmp(name + l - 4, ".exe")) l -= 4;
    for (const Program &pr : programs) {
        if (pr.entry == tt_belauncher_main || pr.entry == tt_redist_ui_main || pr.entry == tt_svchost_main) continue;
        if (strlen(pr.name) != l || strncasecmp(name, pr.name, l)) continue;
        if ((pr.entry == tt_explorer_main || pr.entry == tt_regedit_main) && TT_64) snprintf(buf, n, "%s/drive_c/windows/%s.exe", prefix, pr.name);
        else snprintf(buf, n, "%s/drive_c/windows/%s/%s.exe", prefix, TT_64 ? "system32" : "SysWOW64", pr.name);
        if (restore && access(buf, F_OK)) write_stub(buf, TT_64, pr.name, false);
        return true;
    }
    return false;
}

/* belauncher.exe (system32 and SysWOW64) only in a prefix where a game's BattlEye launcher is about to be replaced
 * (tt_anticheat_launcher 3: BattlEye on, a runtime installed): other prefixes never get it. True when it is there. */
bool tt_belauncher_install(const char *prefix)
{
    char p[4096];
    snprintf(p, sizeof p, "%s/drive_c/windows/SysWOW64/belauncher.exe", prefix);
    write_stub(p, false, "belauncher", false);
    snprintf(p, sizeof p, "%s/drive_c/windows/system32/belauncher.exe", prefix);
    return write_stub(p, true, "belauncher", false);
}

/* a stub DLL file of a builtin (never mapped as code: the loader serves the builtin) */
bool tt_builtin_stub_file(const char *unix_path)
{
    /* review 75 F6: only a file named as one of the stub DLLs is read (no open per native DLL load) */
    const char *base = strrchr(unix_path, '/');
    base = base ? base + 1 : unix_path;
    const char *named = nullptr;
    for (const char *d : stub_dlls) {
        size_t n = strlen(d);
        if (!strncasecmp(base, d, n) && !strcasecmp(base + n, ".dll")) named = d;
    }
    if (!named) return false;
    return file_is_stub(unix_path, stub_file(named, true).c_str(), true);
}

/* the builtin entry point of a mapped program image (its file: unix_exe), or null when it is a real program */
int (*tt_builtin_program_entry(const void *base, const char *unix_exe))(void)
{
    /* a stub has one section and no entry point: a real program is told apart without reading its file */
    const uint8_t *b = (const uint8_t *)base;
    if (b[0] != 'M' || b[1] != 'Z') return nullptr;
    uint32_t lf = *(const uint32_t *)(b + 0x3C);
    if (lf != 0x80) return nullptr;
    const uint8_t *oh = b + 0x98;
    bool old = !*(const uint16_t *)(b + 0x86);   /* stubs from before: no section at all */
    if (!old && (*(const uint16_t *)(b + 0x86) != 1 || *(const uint32_t *)(oh + 16) /* AddressOfEntryPoint */)) return nullptr;
    const char *base_name = unix_exe ? strrchr(unix_exe, '/') : nullptr;
    base_name = base_name ? base_name + 1 : unix_exe;
    if (!base_name) return nullptr;
    size_t l = strlen(base_name);
    if (l < 5 || strcasecmp(base_name + l - 4, ".exe")) return nullptr;
    for (const Program &pr : programs)
        if (strlen(pr.name) == l - 4 && !strncasecmp(base_name, pr.name, l - 4))
            return file_is_stub(unix_exe, stub_file(pr.name, false).c_str(), false) ? pr.entry : nullptr;
    return nullptr;
}
