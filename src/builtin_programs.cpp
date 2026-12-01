/*
 * Builtin programs: Windows system programs Titania implements itself (msiexec.exe, netsh.exe, hostopen.exe, regsvr32.exe, belauncher.exe). Each
 * prefix gets a small stub PE file under its system name (system32: PE32+, SysWOW64: PE32) so that
 * CreateProcess, ShellExecute and file-existence checks find it; the stub has no code, only a marker
 * in its DOS stub, and the loader runs the builtin entry point in its place.
 */
#include "titania.h"
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

extern int tt_msiexec_main(void);   /* msi_product.cpp */
extern int tt_netsh_main(void);     /* netsh.cpp */
extern int tt_regsvr32_main(void);  /* regsvr32.cpp */
extern int tt_hostopen_main(void);  /* shell_ext.cpp: opens documents and URLs in the Linux desktop's handler */
extern int tt_belauncher_main(void);   /* anticheat.cpp: stands in for a game's BattlEye launcher (TITANIA_ANTICHEAT=1) */

namespace {
const char MARKER[] = "Titania builtin program: ";
struct Program { const char *name; int (*entry)(void); };
const Program programs[] = { { "msiexec", tt_msiexec_main }, { "netsh", tt_netsh_main }, { "hostopen", tt_hostopen_main }, { "regsvr32", tt_regsvr32_main },
                             { "belauncher", tt_belauncher_main } };

void stub_image(bool pe64, const char *name, uint8_t *b, size_t n)
{
    memset(b, 0, n);
    b[0] = 'M'; b[1] = 'Z';
    *(uint32_t *)(b + 0x3C) = 0x80;
    snprintf((char *)b + 0x40, 0x40, "%s%s", MARKER, name);
    uint8_t *pe = b + 0x80;
    memcpy(pe, "PE\0\0", 4);
    uint8_t *fh = pe + 4;
    *(uint16_t *)fh = pe64 ? 0x8664 : 0x14C;          /* Machine */
    *(uint16_t *)(fh + 2) = 0;                          /* NumberOfSections */
    *(uint16_t *)(fh + 16) = pe64 ? 0xF0 : 0xE0;        /* SizeOfOptionalHeader */
    *(uint16_t *)(fh + 18) = pe64 ? 0x22 : 0x102;       /* EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE / 32BIT_MACHINE */
    uint8_t *oh = fh + 20;
    *(uint16_t *)oh = pe64 ? 0x20B : 0x10B;
    if (pe64) *(uint64_t *)(oh + 24) = 0x140000000ull;  /* ImageBase */
    else *(uint32_t *)(oh + 28) = 0x400000;
    *(uint32_t *)(oh + 32) = 0x1000;                    /* SectionAlignment */
    *(uint32_t *)(oh + 36) = 0x200;                     /* FileAlignment */
    *(uint16_t *)(oh + 40) = 6;                         /* OS version */
    *(uint16_t *)(oh + 48) = 6;                         /* subsystem version */
    *(uint32_t *)(oh + 56) = 0x1000;                    /* SizeOfImage */
    *(uint32_t *)(oh + 60) = 0x200;                     /* SizeOfHeaders */
    *(uint16_t *)(oh + 68) = 2;                         /* Subsystem: GUI, as msiexec.exe */
    *(uint16_t *)(oh + 70) = 0x8140;                    /* DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE */
    *(uint32_t *)(oh + (pe64 ? 108 : 92)) = 16;         /* NumberOfRvaAndSizes */
}

void write_stub(const char *path, bool pe64, const char *name)
{
    uint8_t want[0x400], have[0x400];
    stub_image(pe64, name, want, sizeof want);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t r = read(fd, have, sizeof have);
        close(fd);
        if (r == (ssize_t)sizeof have && !memcmp(have, want, sizeof want)) return;
        /* a real file of that name (installed by something else) stays */
        if (r >= 0x80 && memcmp(have + 0x40, MARKER, sizeof MARKER - 1)) return;
    }
    char tmp[4200];
    snprintf(tmp, sizeof tmp, "%s.tt-%d", path, (int)getpid());
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
    if (fd < 0) return;
    bool ok = write(fd, want, sizeof want) == (ssize_t)sizeof want;
    close(fd);
    if (!ok || rename(tmp, path)) unlink(tmp);
}
} // namespace

/* the stubs of every builtin program in a prefix (cheap when they are there) */
void tt_builtin_programs_install(const char *prefix)
{
    extern bool tt_anticheat_enabled(void);
    char p[4096];
    for (const Program &pr : programs) {
        if (pr.entry == tt_belauncher_main && !tt_anticheat_enabled()) continue;   /* only with the anti-cheat support on */
        snprintf(p, sizeof p, "%s/drive_c/windows/system32/%s.exe", prefix, pr.name);
        write_stub(p, true, pr.name);
        snprintf(p, sizeof p, "%s/drive_c/windows/SysWOW64/%s.exe", prefix, pr.name);
        write_stub(p, false, pr.name);
    }
}

/* the builtin entry point of a mapped stub image, or null when it is a real program */
int (*tt_builtin_program_entry(const void *base))(void)
{
    const char *m = (const char *)base + 0x40;
    if (memcmp(m, MARKER, sizeof MARKER - 1)) return nullptr;
    for (const Program &pr : programs)
        if (!strncmp(m + sizeof MARKER - 1, pr.name, 0x40 - (sizeof MARKER - 1))) return pr.entry;
    return nullptr;
}
