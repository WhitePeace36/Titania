#pragma once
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
static inline bool tt_efi_is_uefi(void)
{
    return access("/sys/firmware/efi", F_OK) == 0;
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
    std::string path = std::string("/sys/firmware/efi/efivars/") + name + "-" + tt_guid_format_a(g16, false, false);
    int fd = open(path.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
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
    const size_t limit = max_bytes + 4;
    std::vector<uint8_t> raw;
    raw.reserve(fst.st_size > 0 && (size_t)fst.st_size <= limit ? (size_t)fst.st_size : 64);
    uint8_t chunk[4096];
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
    data_out.assign(raw.begin() + 4, raw.end());
    return true;
}

static inline uint32_t tt_efi_secureboot_enabled(void)
{
    if (!tt_efi_is_uefi()) return 0u;
    static const uint8_t k_efi_global_guid[16] = {
        0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11,
        0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c
    };
    std::vector<uint8_t> val;
    return (tt_efi_read_var("SecureBoot", k_efi_global_guid, val, nullptr, 16) && !val.empty() && val[0] != 0) ? 1u : 0u;
}
