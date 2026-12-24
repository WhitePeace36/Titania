/*
 * Machine identity: the values a program can read to tell one machine (and one Windows install) from
 * another, from one place (src/fingerprint.cpp). The rules are in docs/arch/identity.md: hardware values
 * follow the host's hardware only, install values are the prefix's own and persisted there, and no value
 * may depend on Titania's version, the process, the start or the kernel's device enumeration order.
 */
#pragma once
#include "util/fnv1a.h"
#include <stdint.h>
#include <sys/types.h>
#include <string>
#include <vector>

/* The real Windows version (RtlGetVersion, KUSER_SHARED_DATA, PEB, the registry, WMI, minidumps; GetVersionEx and msvcrt
 * tell a program not made for Windows 10 6.2 or 6.3: util/told_version.h). Anti-tamper hashes it: change it only deliberately, all at once
 * (docs/arch/identity.md), never as a side effect of a release. A feature-release bump changes the strings too. */
#define TT_WIN_MAJOR 10
#define TT_WIN_MINOR 0
#define TT_WIN_BUILD 26100
#define TT_WIN_UBR 3775
#define TT_WIN_DISPLAY_VERSION "24H2"      /* CurrentVersion DisplayVersion */
#define TT_WIN_RELEASE_ID "2009"           /* CurrentVersion ReleaseId */
#define TT_WIN_BUILD_BRANCH "ge_release"   /* CurrentVersion BuildBranch */
#define TT_WIN_BUILDLAB "26100.ge_release.240331-1435"
#define TT_WIN_BUILDLABEX "26100.1.amd64fre.ge_release.240331-1435"
#define TT_FP_STR_(x) #x
#define TT_FP_STR(x) TT_FP_STR_(x)
#define TT_FP_U16_(x) u##x
#define TT_FP_U16(x) TT_FP_U16_(x)
#define TT_WIN_BUILD_STR TT_FP_STR(TT_WIN_BUILD)
#define TT_WIN_BUILD_U16 TT_FP_U16(TT_WIN_BUILD_STR)
/* (registry.cpp seed_identity migrates every one of these when it changes) */

/* registry.cpp: Titania's own per-prefix values (HKLM\SECURITY\Runtime\<sub>, which programs cannot open);
 * get: a REG_DWORD into dword, else a string into sz */
bool tt_reg_private_get(const char16_t *sub, const char16_t *name, uint32_t *dword, std::string *sz);
uint32_t tt_reg_private_dword_once(const char16_t *sub, const char16_t *name, uint32_t v);   /* set unless there; the stored one */

namespace tt_fp {

/* a host path as the identity code reads it: TITANIA_FP_ROOT (tests: a fake /etc and /sys) in front */
std::string host_path(const char *abs);
std::string read_line(const std::string &abs);       /* first line, trimmed; "" when unreadable */
uint64_t fnv(const std::string &s, uint64_t h = TT_FNV1A_64_LEGACY_OFFSET);   /* persisted prefix identity hash; keep legacy offset */
std::string hex(uint64_t v, int digits);             /* upper-case, zero-padded, cut to `digits` */

std::string machine_id();                            /* /etc/machine-id (else D-Bus's, else "titania") */
uint64_t machine_hash(const char *salt);             /* FNV-1a over salt then the machine id */
std::string dmi(const char *field);                  /* /sys/class/dmi/id/<field> */
std::string serial_or(const char *field, const char *salt);   /* a DMI serial, or machine_hash's when root-only/empty */
std::string system_uuid();                           /* SMBIOS system UUID, upper-case 8-4-4-4-12 */
std::string disk_serial(const std::string &block);   /* serial of /sys/block/<block> */
std::string system_disk();                           /* the disk (kernel name) drive_c is on; "" unknown */
bool disk_removable(const std::string &block);       /* removable or on USB */
std::string disk_instance(const std::string &block); /* the PnP instance part of the disk's device id */
void adapter_guid(const std::string &ifname, void *guid16);   /* a network adapter's GUID (iphlpapi, WMI) */
std::string guid_string(const void *guid16);         /* {XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX} */
uint32_t sid_part(int i);                            /* the machine part of the user SID: S-1-5-21-a-b-c */
void user_sid_bytes(uint8_t out[28]);                /* binary S-1-5-21-a-b-c-1000 (28 bytes) */
std::string user_sid_string();                       /* "S-1-5-21-a-b-c-1000" */
std::string product_id();                            /* Windows ProductId, 00330-80000-NNNNN-AANNN */
std::string host_computer_name();                    /* NetBIOS form of the host name: seeds the prefix's name */
std::string host_dns_name();                         /* the host's DNS label: seeds the prefix's DNS host name */
bool permanent_mac(const std::string &ifname, unsigned char out[8], unsigned *len);   /* burned-in MAC (ETHTOOL_GPERMADDR) */
std::string cpu_identifier();                        /* "AMD64 Family 23 Model 113 Stepping 0" from CPUID 1 */
std::string cpu_brand();                             /* CPUID's brand string, trimmed ("" without one) */
unsigned cpu_mhz_host();                             /* the nominal (base) clock in MHz as the host shows it now */
unsigned cpu_mhz();                                  /* the reported one: cpu_mhz_host() persisted per CPU brand (identity.md) */

/* The physical disks by PHYSICALDRIVE number (WMI Win32_DiskDrive, \\.\PhysicalDriveN and its IOCTLs), the same in
 * every process of the prefix this boot. The first call numbers them in order: the disk drive_c is on, then fixed disks,
 * then removable/USB ones, each by serial. Later, as on Windows, a number stays with its disk until the disk is removed
 * and a new disk gets the lowest free number, so the list can have gaps */
struct disk {
    std::string name;                                /* the kernel name (sda, nvme0n1) */
    std::string model, serial, firmware, vendor;     /* vendor: SCSI vendor ("" for ATA), "NVMe" */
    unsigned long long size;                         /* bytes */
    unsigned sector;                                 /* logical sector size */
    bool removable, nvme;
    int bus;                                         /* STORAGE_BUS_TYPE */
    int number;                                      /* PHYSICALDRIVE number */
    unsigned arrival;                                /* unique per arrival this boot (a disk handle names it) */
};
std::vector<disk> physical_disks();
/* the session's PHYSICALDRIVE table (src/registry.cpp): the numbers and arrivals of the present disks `keys` (a token per
 * disk instance, in first-call order; `inst` their device instance paths). false: no registry */
bool sync_disk_table(const std::vector<std::string> &keys, const std::vector<std::string> &inst, std::vector<int> &num,
                     std::vector<unsigned> &arr);
/* the disk and partition the volume at `unix_path` is on: its PHYSICALDRIVE number (-1: none, e.g. tmpfs or a
 * network file system), the partition's start and length in bytes and its number (0 unknown) */
int volume_extent(const std::string &unix_path, unsigned long long *start, unsigned long long *len, unsigned *partno);

/* the prefix's own values (persisted in its registry on first use) */
std::string computer_name();                         /* HKLM\...\ComputerName\ComputerName */
std::string dns_host_name();                         /* HKLM\...\Tcpip\Parameters Hostname (DNS forms, gethostname) */
std::string dns_domain();                            /* HKLM\...\Tcpip\Parameters Domain ("": a workgroup) */
std::string machine_guid();                          /* HKLM\Software\Microsoft\Cryptography MachineGuid */
uint32_t volume_serial(dev_t dev, int fd, const char *path);   /* serial of the volume a file is on */
/* The volume GUID of drive `letter` ("{xxxxxxxx-...}", lower case): random when the drive is first seen, kept in
 * HKLM\SYSTEM\MountedDevices (\DosDevices\X: and \??\Volume{guid}, Windows' format); "" if it cannot be stored */
std::string volume_guid(char letter);
/* the NT device of drive `d`, "\\Device\\HarddiskVolumeN": C: 1, Z: 2, any other its own number (3 + letter index). Every
 * API that names a volume uses it (QueryDosDevice, GetFinalPathNameByHandle, NtQueryObject, process image names,
 * GetMappedFileName), so an NT name maps back to its drive through QueryDosDevice */
std::string nt_volume(char d);
/* inverse of nt_volume: digits after "\Device\HarddiskVolume" -> 'A'..'Z', or 0 on invalid (leading '0', 5, 28, non-digits) */
char nt_volume_letter(const char *digits, size_t len);
char nt_volume_letter(const char16_t *digits, size_t len);
std::u16string nt_path(const std::u16string &win);   /* "D:\x" -> nt_volume('D') + "\x"; anything else unchanged */
/* the drive whose volume GUID is `guid` (with or without braces, any case), 0 for none */
char volume_letter(const std::string &guid);
/* MountedDevices' data for a new volume: "DMIO:ID:" and 16 random bytes (the GUID) */
std::string new_mounted_device();
/* drive `letter`'s MountedDevices data: `data` (new_mounted_device()) stored if the drive has none yet, atomically across
 * processes (src/registry.cpp) */
std::string claim_mounted_device(char letter, const std::string &data);

}
