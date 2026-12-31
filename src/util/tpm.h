#pragma once
#include "../fingerprint.h"
#include "readlink_str.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <string>
#include <new>

/* Shared /sys/class/tpm/tpm0 inspection used by WMI Win32_Tpm and tbs.dll so TPM presence/version always agree. */
struct tt_tpm_info {
    bool present = false;
    int version_major = 0;      /* 1 or 2 when present */
    bool enabled = true;
    bool activated = true;
    bool owned = true;
    unsigned long manufacturer_id = 0;
    std::string manufacturer_version;
    std::string ppi_version;
};

static inline tt_tpm_info tt_probe_host_tpm(void)
{
    tt_tpm_info r;
    struct stat st = {};
    if (stat(tt_fp::host_path("/sys/class/tpm/tpm0").c_str(), &st) != 0 || !S_ISDIR(st.st_mode))
        return r;
    std::string ver_maj = tt_fp::read_line("/sys/class/tpm/tpm0/tpm_version_major");
    int major = atoi(ver_maj.c_str());
    std::string mfg_ver, mfg_id_str;
    if (FILE *f = fopen(tt_fp::host_path("/sys/class/tpm/tpm0/caps").c_str(), "re")) {
        std::string line;
        while (tt_getline_str(f, line)) {
            const char *ls = line.c_str();
            if (major != 1 && major != 2 && strstr(ls, "TCG version:") && strstr(ls, "1.2"))
                major = 1;
            if (const char *p = strstr(ls, "Firmware version:")) {
                p += 17;
                while (*p == ' ' || *p == '\t') p++;
                std::string v(p);
                while (!v.empty() && (v.back() == '\n' || v.back() == '\r' || v.back() == ' ')) v.pop_back();
                if (!v.empty()) mfg_ver = v;
            } else if (const char *p = strstr(ls, "Manufacturer:")) {
                p += 13;
                while (*p == ' ' || *p == '\t') p++;
                std::string v(p);
                while (!v.empty() && (v.back() == '\n' || v.back() == '\r' || v.back() == ' ')) v.pop_back();
                if (!v.empty()) mfg_id_str = v;
            }
        }
        fclose(f);
    }
    if (major != 1 && major != 2) return r;
    auto sysfs_bool = [](const char *p, bool def) {
        std::string v = tt_fp::read_line(p);
        return v.empty() ? def : v != "0";
    };
    r.present = true;
    r.version_major = major;
    r.enabled = sysfs_bool("/sys/class/tpm/tpm0/enabled", true);
    r.activated = sysfs_bool("/sys/class/tpm/tpm0/active", true);
    r.owned = sysfs_bool("/sys/class/tpm/tpm0/owned", true);
    r.ppi_version = tt_fp::read_line("/sys/class/tpm/tpm0/ppi/version");
    if (r.ppi_version.empty()) r.ppi_version = (major == 2) ? "1.3" : "1.2";
    r.manufacturer_version = mfg_ver.empty() ? ((major == 2) ? "2.0" : "1.2") : std::move(mfg_ver);
    r.manufacturer_id = mfg_id_str.empty() ? 0ul : strtoul(mfg_id_str.c_str(), nullptr, 0);
    return r;
}

struct tt_tpm_cache {
    static inline const tt_tpm_info *ptr = nullptr;
    static WINAPI __attribute__((noinline, cold)) const tt_tpm_info *init_slow()
    {
        alignas(tt_tpm_info) static unsigned char storage[sizeof(tt_tpm_info)];
        static const tt_tpm_info *s = new (storage) tt_tpm_info(tt_probe_host_tpm());
        __atomic_store_n(&ptr, s, __ATOMIC_RELEASE);
        return s;
    }
};

inline const tt_tpm_info &tt_host_tpm(void)
{
    const tt_tpm_info *p = __atomic_load_n(&tt_tpm_cache::ptr, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *tt_tpm_cache::init_slow();
}
