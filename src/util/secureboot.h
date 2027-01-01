#pragma once
#include "titania.h"
#include "fd_io.h"
#include "flock_ns.h"
#include "guid.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string>
#include <vector>

/* Host UEFI / Secure Boot / efivarfs inspection shared by NtQuerySystemInformation(cls=90,145),
 * Get/SetFirmwareEnvironmentVariable, NtQuerySystemEnvironmentValueEx, boot entry syscalls,
 * GetFirmwareType, and registry seeding. */
const char *tt_rt_dir(void);   /* hbroker.cpp: the user's private runtime directory, "" when there is none */
/* TITANIA_TEST_EFI_ROOT (with TITANIA_TEST_HOOKS=1) stands in for /sys/firmware/efi; its file "reads" then grows by a byte
 * with each read of the SecureBoot variable (tests/secureboot_once.sh) */
inline WINAPI __attribute__((noinline, cold)) const char *tt_efi_test_root(void)
{
    static uintptr_t cached = 0;   /* 0: uninit, 1: none, else const char * */
    uintptr_t v = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!v, 0)) {
        const char *h = getenv("TITANIA_TEST_HOOKS"), *r = getenv("TITANIA_TEST_EFI_ROOT");
        v = (h && !strcmp(h, "1") && r && *r == '/') ? (uintptr_t)r : (uintptr_t)1u;
        __atomic_store_n(&cached, v, __ATOMIC_RELEASE);
    }
    return v == 1u ? nullptr : (const char *)v;
}
inline const char *tt_efi_root(void) { const char *t = tt_efi_test_root(); return t ? t : "/sys/firmware/efi"; }

inline WINAPI __attribute__((noinline, cold)) uint8_t tt_efi_is_uefi_slow(uint8_t *state)
{
    uint8_t s = (access(tt_efi_root(), F_OK) == 0) ? 2u : 1u;
    __atomic_store_n(state, s, __ATOMIC_RELEASE);
    return s;
}
inline bool tt_efi_is_uefi(void)
{
    static uint8_t state = 0;   /* 0: uninit, 1: no, 2: yes */
    uint8_t s = __atomic_load_n(&state, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!s, 0)) s = tt_efi_is_uefi_slow(&state);
    return s == 2u;
}

inline WINAPI __attribute__((noinline, cold)) uint8_t tt_efi_has_efivars_slow(uint8_t *state)
{
    char p[512];
    int n = snprintf(p, sizeof p, "%s/efivars", tt_efi_root());
    uint8_t s = (n > 0 && (size_t)n < sizeof p && access(p, F_OK) == 0) ? 2u : 1u;
    __atomic_store_n(state, s, __ATOMIC_RELEASE);
    return s;
}
inline bool tt_efi_has_efivars(void)
{
    static uint8_t state = 0;   /* 0: uninit, 1: no, 2: yes */
    uint8_t s = __atomic_load_n(&state, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!s, 0)) s = tt_efi_has_efivars_slow(&state);
    return s == 2u;
}

static inline bool tt_efi_read_var(const char *name, const void *guid16, std::vector<uint8_t> &data_out,
                                   uint32_t *attrs_out = nullptr, size_t max_bytes = 65536, int *errno_out = nullptr)
{
    data_out.clear();
    if (attrs_out) *attrs_out = 0;
    if (errno_out) *errno_out = 0;
    if (!name || !*name || !guid16) {
        if (errno_out) *errno_out = EINVAL;
        return false;
    }
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        if (errno_out) *errno_out = EINVAL;
        return false;
    }
    size_t nlen = 0;
    for (; name[nlen]; nlen++) {
        char c = name[nlen];
        if (c == '/' || c == '\\' || (c == '.' && name[nlen + 1] == '.') || nlen >= 1024) {
            if (errno_out) *errno_out = EINVAL;
            return false;
        }
    }
    struct G16_ { uint8_t b[16]; } g16;
    memcpy(&g16, guid16, 16);
    std::string path = std::string(tt_efi_root()) + "/efivars/" + name + "-" + tt_guid_format_a(g16, false, false);
    int fd;
    do { fd = open(path.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        if (errno_out) *errno_out = errno;
        return false;
    }
    struct stat fst = {};
    bool st_ok = (fstat(fd, &fst) == 0);
    if (!st_ok || !S_ISREG(fst.st_mode)) {
        int e = st_ok ? EINVAL : errno;
        close(fd);
        if (errno_out) *errno_out = e;
        return false;
    }
    const size_t limit = max_bytes <= SIZE_MAX - 5u ? max_bytes + 4u : SIZE_MAX - 1u;
    std::vector<uint8_t> raw;
    const size_t hint = (fst.st_size > 0 && (uint64_t)fst.st_size <= (uint64_t)limit) ? (size_t)fst.st_size : 64u;
    if (!tt::try_vec_grow(raw, hint)) {
        close(fd);
        if (errno_out) *errno_out = ENOMEM;
        return false;
    }
    uint8_t chunk[1024];
    int rd_err = 0;
    for (;;) {
        size_t want = sizeof chunk;
        if (raw.size() >= limit + 1) break;
        if (limit + 1 - raw.size() < want) want = limit + 1 - raw.size();
        ssize_t r = read(fd, chunk, want);
        if (r < 0) {
            if (errno == EINTR) continue;
            rd_err = errno;
            break;
        }
        if (r == 0) break;
        size_t need = 0;
        if (__builtin_add_overflow(raw.size(), (size_t)r, &need) || !tt::try_vec_grow(raw, need)) {
            rd_err = ENOMEM;
            break;
        }
        raw.insert(raw.end(), chunk, chunk + r);
    }
    close(fd);
    if (rd_err || raw.size() < 4 || raw.size() > limit) {
        if (errno_out) *errno_out = rd_err ? rd_err : (raw.size() > limit ? EFBIG : EIO);
        return false;
    }
    uint32_t attr = 0;
    memcpy(&attr, raw.data(), 4);
    if (attrs_out) *attrs_out = attr;
    if (raw.size() > 4 && !tt::try_vec_grow(data_out, raw.size() - 4)) {
        if (errno_out) *errno_out = ENOMEM;
        return false;
    }
    data_out.assign(raw.begin() + 4, raw.end());
    return true;
}

/* the variable itself; *known: it was really read. A missing one says nothing about the machine: a sandbox may hide it (bug:
 * its 0 was stored for every process until the next boot) */
inline uint32_t tt_efi_secureboot_read(bool *known)
{
    static const uint8_t k_efi_global_guid[16] = {
        0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11,
        0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c
    };
    if (const char *t = tt_efi_test_root()) {
        int fd;
        do { fd = open((std::string(t) + "/reads").c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600); } while (fd < 0 && errno == EINTR);
        if (fd >= 0) {
            (void)tt_write_all_fd(fd, "r", 1); /* the test sees it */
            close(fd);
        }
    }
    std::vector<uint8_t> val;
    *known = tt_efi_read_var("SecureBoot", k_efi_global_guid, val, nullptr, 16) && !val.empty();
    return *known && val[0] != 0 ? 1u : 0u;
}
/* Fixed until the next boot, but the kernel limits a user's reads of EFI variables: when many processes start,
 * each read waits, up to a second. So one process of the user reads it once per boot, the others (32- and 64-bit, every prefix) take
 * it from <runtime dir>/titania/secureboot: "<boot id> <0|1>\n". Without that directory each process reads the variable. */
inline uint32_t tt_efi_secureboot_shared(void)
{
    bool known;
    char boot[40] = "", line[64];
    int bfd;
    do { bfd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC); } while (bfd < 0 && errno == EINTR);
    if (bfd >= 0) {
        if (!tt_read_all_fd(bfd, boot, 36)) boot[0] = 0;
        close(bfd);
    }
    const char *dir = tt_rt_dir();
    if (!boot[0] || !dir[0]) return tt_efi_secureboot_read(&known);
    std::string path = std::string(dir) + (tt_efi_test_root() ? "/secureboot-test" : "/secureboot");
    /* a file cut short or of an earlier boot does not match */
    auto stored = [&](int fd) {
        ssize_t n;
        do n = pread(fd, line, sizeof line, 0); while (n < 0 && errno == EINTR);
        return n == 39 && !memcmp(line, boot, 36) && line[36] == ' ' && (line[37] == '0' || line[37] == '1') && line[38] == '\n' ? line[37] - '0' : -1;
    };
    /* O_NONBLOCK: a FIFO there must not stop the start */
    auto open_file = [&](int flags) {
        int fd;
        do { fd = open(path.c_str(), flags | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600); } while (fd < 0 && errno == EINTR);
        struct stat st;
        if (fd >= 0 && (fstat(fd, &st) || !S_ISREG(st.st_mode))) { close(fd); fd = -1; }
        return fd;
    };
    int fd = open_file(O_RDONLY), v = -1;
    if (fd >= 0) { v = stored(fd); close(fd); }
    if (v >= 0) return (uint32_t)v;
    fd = open_file(O_RDWR | O_CREAT);
    if (fd < 0) return tt_efi_secureboot_read(&known);
    /* the first of many that start at once reads, the others wait for it, but not for ever: it may be stopped */
    uint64_t end = tt_monotonic_100ns() + 20000000;   /* 2 s: a read the kernel holds back takes up to one */
    while (tt_flock_lock_ns(fd, LOCK_EX | LOCK_NB)) {
        bool busy = errno == EWOULDBLOCK;
        if ((v = stored(fd)) < 0 && busy && tt_monotonic_100ns() < end) { usleep(2000); continue; }
        close(fd);
        return v >= 0 ? (uint32_t)v : tt_efi_secureboot_read(&known);
    }
    v = stored(fd);
    if (v < 0) {
        v = (int)tt_efi_secureboot_read(&known);
        snprintf(line, sizeof line, "%s %d\n", boot, v);
        /* emptied first: a reader sees nothing, zeros or the whole line (tt_fd_fill: a write alone may take a huge page) */
        auto trunc0 = [&]() { int r; do { r = ftruncate(fd, 0); } while (r < 0 && errno == EINTR); return r; };
        if (known && (trunc0() || !tt_fd_fill(fd, 39) || !tt_pwrite_all(fd, line, 39, 0)) && trunc0()) { /* read again next time */ }
    }
    tt_flock_close_ns(fd);
    return (uint32_t)v;
}
inline WINAPI __attribute__((noinline, cold)) uint32_t tt_efi_secureboot_enabled(void)
{
    static const uint32_t on = tt_efi_is_uefi() ? tt_efi_secureboot_shared() : 0u;
    return on;
}
