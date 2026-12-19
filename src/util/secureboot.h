#pragma once
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

/* Host UEFI / Secure Boot inspection shared by NtQuerySystemInformation(cls=145) and registry seeding. */
static inline bool tt_efi_is_uefi(void)
{
    return access("/sys/firmware/efi", F_OK) == 0;
}

static inline uint32_t tt_efi_secureboot_enabled(void)
{
    if (!tt_efi_is_uefi()) return 0u;
    FILE *f = fopen("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c", "rbe");
    if (!f) return 0u;
    uint8_t v[5];
    uint32_t enabled = (fread(v, 1, 5, f) == 5 && v[4] != 0) ? 1u : 0u;   /* 4 attribute bytes + value byte */
    fclose(f);
    return enabled;
}
