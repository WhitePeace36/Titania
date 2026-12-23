# Machine identity

Anti-tamper DRM (Denuvo and others) hashes the values that identify a machine and counts a changed
hash as a new activation, with a limit per day; under Proton every Proton update is such a change.
Titania reports one stable, truthful identity: the same values for one machine and prefix across
Titania versions, restarts and prefix updates, and values that look like a real Windows 11 24H2 (`10.0.26100`) PC.
Nothing here targets, detects or patches any DRM or anti-cheat code: it is plain identity reporting.

Code: `src/fingerprint.h` / `src/fingerprint.cpp` (derivations), `registry.cpp` `seed_identity`
(the prefix's values) and `seed_volatile` (HKLM\HARDWARE), `diskdev.cpp` (`\\.\PhysicalDriveN`, `\\.\C:`), the APIs
in `wmi.cpp`, `kernel32_sysinfo.cpp`, `kernel32_more.cpp`, `file.cpp`, `file_path.cpp`, `ntdll.cpp`, `security.cpp`, `iphlpapi.cpp`, `ws2_32.cpp`. Test: `tests/fingerprint.sh` + `tests/fingerprint.c` + `tests/fingerprint.golden`.

## Where each value comes from

| Value | Source | Scope |
|---|---|---|
| CPUID (vendor, brand, signature, features, hypervisor bit) | the real CPU; Titania never intercepts CPUID | hardware |
| WMI `Win32_Processor` ProcessorId, SMBIOS type 4 | CPUID 1 EDX:EAX | hardware |
| CPU identifier (registry `CentralProcessor\N` Identifier = WMI Caption, "AMD64 Family 23 Model 113 Stepping 0") | CPUID 1 family/model/stepping | hardware |
| CPU clock (registry `~MHz`, WMI Max/CurrentClockSpeed, SMBIOS type 4 speeds) | the nominal clock: cpufreq `base_frequency`, ACPI CPPC `nominal_freq`, CPUID 0x16, the brand string's "@ x.xxGHz", `cpuinfo_max_freq`; no cpufreq (VM): `/proc/cpuinfo` to 10 MHz. Never the current clock. Measured at the prefix's first start on this CPU and persisted with CPUID's brand string in `HKLM\Software\Titania\Cpu` (Brand, MHz): a cTDP/Intel SST level, a cpufreq driver switch or a BIOS CPPC toggle never moves it; a new brand string (another CPU) measures again (review 136 X5; chosen over preferring CPUID 0x16, which covers only Intel and not VMs) | hardware, persisted per CPU |
| `HKLM\HARDWARE\DESCRIPTION\System\BIOS` (System*, BaseBoard*, BIOS*), `SystemBiosVersion` (= WMI `Win32_BIOS` Version), `SystemBiosDate` | the same world-readable DMI fields as WMI | hardware |
| `SYSTEM\HardwareConfig` (LastConfig = `{system uuid}`, a subkey per UUID with the firmware strings) | system UUID and DMI; a new UUID (moved prefix) adds its subkey, as Windows does | hardware + prefix history |
| SMBIOS / `Win32_BIOS`, `Win32_BaseBoard`, `Win32_ComputerSystemProduct` vendor/name/version | `/sys/class/dmi/id`, a field only if it is world-readable (mode `o+r`) | hardware |
| System UUID, board/product/chassis serials | the DMI value if world-readable, else `machine_hash(salt)` (FNV-1a over salt + `/etc/machine-id`). Decided by the file mode, so root gets the user's values. `Win32_BIOS.SerialNumber` is `Win32_ComputerSystemProduct.IdentifyingNumber` (SMBIOS type 1), as on Windows (before 2026-12-20 it had a salt of its own) | hardware |
| Disk serials (`Win32_DiskDrive`, `Win32_PhysicalMedia`) | `device/serial` (NVMe), `serial` (virtio), `device/vpd_pg80` (SCSI/SATA), udev `ID_SERIAL_SHORT`; none: machine id + model + size | hardware |
| `PHYSICALDRIVE` order (WMI and `\\.\PhysicalDriveN`) | the disk drive_c is on (mountinfo, through partitions and device-mapper), then fixed disks, then removable/USB ones, each by serial (`tt_fp::physical_disks`); while a process runs a number stays with its disk until removal, a new disk gets the lowest free number, a removed disk's handle fails with ERROR_DEV_NOT_EXIST; one table per prefix and boot (volatile `HKLM\SYSTEM\CurrentControlSet\Services\disk\Enum`, disks by diskseq, removable ones by device path) | hardware |
| `\\.\PhysicalDriveN` IOCTLs: `IOCTL_STORAGE_QUERY_PROPERTY` (device: vendor = SCSI vendor, "" for ATA, "NVMe"; product = WMI Model; revision; serial = WMI SerialNumber, NVMe's raw SN; bus type; adapter; device ids = VPD page 0x83, NVMe NGUID else EUI-64), `GET_DEVICE_NUMBER`, `GET_DRIVE_GEOMETRY(_EX)` (255/63 CHS over the size, logical sector size; _EX as disk.c's 112-byte internal form, its partition and detection information a raw disk's: PARTITION_STYLE_RAW, DetectNone); `\\.\C:` and `\\?\Volume{G}` (no trailing backslash): `VOLUME_GET_VOLUME_DISK_EXTENTS` (drive_c's disk = 0, partition start/length from sysfs). `QueryDosDevice` lists every drive (`\Device\HarddiskVolumeN`: C: 1, Z: 2, others 3 + letter index), `PhysicalDriveN` (`\Device\HarddiskN\DRN`) and `Volume{G}` | sysfs | hardware |
| Disk / GPU PnP instance ids | hash of the disk serial / the GPU's PCI address; a disk's `SCSI\DISK&VEN_<vendor>&PROD_<model>\<hash>` (WMI PNPDeviceID = SetupDi instance id, `tt_devenum_disk_id`) has vendor and model upper case, blanks, controls, `,` and `\` as `_`, as Windows' (`Fake SAS` → `FAKE_SAS`) | hardware |
| MAC addresses | GetAdaptersAddresses: the current address; `PermanentPhysicalAddress` and WMI `MACAddress` of a physical adapter: the burned-in one (`ETHTOOL_GPERMADDR`), else the current | hardware |
| Adapter GUIDs (`GetAdaptersAddresses` AdapterName = WMI GUID) | SHA-256 of the machine id and the interface name | machine |
| WMI adapter order, `Index`/`InterfaceIndex` | physical adapters by bus path, then virtual ones by name; the index is the Linux ifindex (= `IfIndex`) | host config |
| User SID `S-1-5-21-a-b-c-1000` | FNV-1a rounds over the machine id | machine |
| `MachineGuid` | random at prefix creation, in the registry (64-bit view only, as on Windows) | prefix |
| `ProductId` (= WMI OS SerialNumber) | `machine_hash("os"/"os2")`, seeded once into the registry | prefix (seeded) |
| `InstallDate` / `InstallTime` (= WMI InstallDate) | time of the first start with this code, seeded once | prefix |
| `DigitalProductId` (0xA4 bytes) / `DigitalProductId4` (0x4F8) | Windows' layouts: ProductId at 8 (DPID4: the extended PID with the install day), the encoded generic Windows 10 Pro key (VK7JG-NPHTM-C97JM-9MPGT-3V66T) at 0x34 / 0x328, editions "Professional"/"Retail"; seeded once from ProductId | prefix (seeded) |
| Volume GUIDs (`GetVolumeNameForVolumeMountPoint`, `FindFirst/NextVolume`, `GetVolumePathNamesForVolumeName`, `\\?\Volume{}` paths, `GetFinalPathNameByHandle` VOLUME_NAME_GUID) | random per drive at its first use, in `HKLM\SYSTEM\MountedDevices` (`\DosDevices\X:` and `\??\Volume{guid}`, data "DMIO:ID:" + the GUID's 16 bytes) | prefix |
| Computer name (`GetComputerName*` NetBIOS forms, WMI Name, `LookupAccountSid`, `GetUserNameEx`) | host name in NetBIOS form (up to the first dot, upper case, `[A-Z0-9-]`, 15 chars; none/`localhost`: `DESKTOP-` + 7 hex from the machine id), seeded once into `HKLM\System\CurrentControlSet\Control\ComputerName` | prefix (seeded) |
| DNS host name (`GetComputerNameEx` DNS forms, WMI DNSHostName, `gethostname`, `GetHostNameW`, `GetNetworkParams`) | the host's label in its case (`[A-Za-z0-9-]`, 63 chars; none: the NetBIOS name), seeded once into `Tcpip\Parameters` Hostname. The computer's own names resolve as the host whatever the host is called now; when the host's name does not resolve, to the up non-loopback adapter addresses (loopback only without any) | prefix (seeded) |
| DNS domain (`GetNetworkParams` DomainName, `GetComputerNameEx` domain forms) | `Tcpip\Parameters` Domain, seeded "" (a workgroup machine) | prefix (seeded) |
| Volume serial of C: | FNV-1a of the prefix's MachineGuid, persisted in `HKLM\Software\Titania\Volumes` "C:" on first use | prefix |
| Volume serial of other drives | ext2/3/4, btrfs, ntfs3, ZFS, bcachefs, erofs with a UUID: `f_fsid` (built from the fs UUID/serial/persisted id; ntfs3's is the NTFS serial); a file system that answers `FS_IOC_GETFSUUID` (FAT: its 4 bytes are the serial; f2fs, xfs, ...) or `FAT_IOCTL_GET_VOLUME_ID`: that; anything else (exfat, tmpfs, overlay, network, FUSE): persisted per drive in `Software\Titania\Volumes` on first use, keyed by letter, type and, on a block device, its sysfs identity (a partition: its disk's serial and start; dm: `dm/uuid`, else `dm/name`; md: `md/uuid`; loop: `loop/backing_file` and `loop/offset`; a whole disk: its serial; none of these: the file system's size from the drive's root), without a block device the mount source; the value from the fs UUID where visible (by-uuid or udev `ID_FS_UUID`), else random. An FS_IOC_GETFSUUID volume asked through a handle that cannot take the ioctl uses its drive's root, so the first API to ask does not matter. Never from what the sandbox shows of /dev, never from the file that asks (an ext4/xfs project quota changes its f_blocks) | host volume / prefix |
| Windows version 10.0.26100 (Windows 11 24H2), UBR 3775, DisplayVersion ("24H2"), ReleaseId ("2009"), BuildBranch ("ge_release"), BuildLab(Ex) (`CurrentVersion\ProductName` stays `"Windows 10 Pro"` as on real Win11 24H2) | `TT_WIN_*` in `src/fingerprint.h` (the build string derived from the number), used by every API and seeded/migrated into the registry | Titania constant |
| `KUSER_SHARED_DATA` Cookie | hash of the host boot id (per boot, as on Windows) | boot |
| Boot time (WMI LastBootUpTime) | `/proc/stat` btime | boot |

The volume serial is one value in `GetVolumeInformation`, `GetFileInformationByHandle(Ex)` (FileIdInfo),
`NtQueryVolumeInformationFile` (FileFsVolumeInformation, label empty), `NtQueryInformationFile`
(FileIdInformation) and WMI `Win32_LogicalDisk`. It is the serial of the file system a file is really on:
a file that is a symlink to the host (`C:\windows\Fonts` links the host's fonts, gdi_text.cpp) reports its
target's volume, and Z: (`/`) reports C:'s serial when the prefix lives on the same file system as `/`.

`TITANIA_FP_ROOT` (a fake `/etc`, `/sys`, `/proc/self/mountinfo`, `/dev/disk`, `/run/udev` for the tests) is
honoured only with `TITANIA_TEST_HOOKS=1`; a normal run reads the real host.

## The one-time change (G10)
Prefixes from before G10 see these values change once, at the first start with it, and never again:
GetComputerName (was "TITANIA"), the DNS host name forms and `gethostname` (were the live host name), every
volume serial (C: was 0x48434C4E, files reported st_dev), FileFsVolumeInformation's label (was "Titania"),
SATA/virtio disk serials (were machine-id hashes), disk and GPU PnP instance ids, PHYSICALDRIVE order,
WMI adapter GUIDs, AdapterName and the adapter order/Index, `PermanentPhysicalAddress` and WMI MACAddress
where a burned-in MAC differs, WMI InstallDate (was 2020-01-01), HypervisorPresent (was always false),
the Win32_Processor caption on AMD, the KUSER Cookie (was random per process), the volume GUIDs (were
`Volume{7174616e-6961-40xx-...}` on every machine; FindFirstVolume now lists every drive, not only C: and Z:),
the CentralProcessor Identifier (was "Intel64 Family 6 Model 0 Stepping 0") and `~MHz` (was the current clock),
WMI MaxClockSpeed/CurrentClockSpeed and the SMBIOS type 4 speeds (were `cpuinfo_max_freq`, which moves with
the boost switch), WMI FirmwareRevision (SCSI/SATA: the device's `rev`), InterfaceType (USB disks: "USB") and
BytesPerSector (the logical sector size), GetNetworkParams DomainName (was the live host's suffix), the own
name's resolution without a resolvable host name (was 127.0.0.1), `\\.\PhysicalDriveN` and `\\.\C:` (could not
be opened; now also `\\?\Volume{G}`), QueryDosDevice's list (was C:, Z: and 4 devices) and the NT name of drives other than C:
(`\Device\HarddiskVolumeN` from one function, `tt_fp::nt_volume`, in QueryDosDevice, `GetFinalPathNameByHandle`
VOLUME_NAME_NT, NtQueryObject, ProcessImageFileName, GetProcessImageFileName (was the DOS name) and GetMappedFileName;
was HarddiskVolume1 or 2 for every drive, so an NT name did not map back to its drive), and new registry values (ProductId, InstallDate/InstallTime, DigitalProductId/DigitalProductId4,
ComputerName, Tcpip Hostname, BuildLab/BuildLabEx, HARDWARE\DESCRIPTION\System\BIOS, SystemBiosVersion/Date,
SYSTEM\HardwareConfig, SYSTEM\MountedDevices, Software\Titania\Cpu). Unchanged:
SID, ProductId's value (= the old WMI SerialNumber), MachineGuid, the DMI-derived serials and UUID for a
user (root now gets the same), NVMe serials, the build number.

## Rules (never break these)
- **A derivation never changes.** Every formula above, including its salts, is pinned by
  `tests/fingerprint.golden` (a fake host via `TITANIA_FP_ROOT`: `/etc/machine-id`, DMI, `/sys/block`,
  `/run/udev/data`, `/proc/sys/kernel/hostname`). Changing one means every user's machine reports a new
  identity after an update. If a change is unavoidable (a value was wrong), make it once, update the
  golden file in the same commit and say so in the commit message and here.
- **Nothing from Titania's build, version, a process, a start or the kernel's enumeration order.** No
  hashing of `sdX`/`cardN`/`st_dev`, no random value per process, no build date or version string.
- **Hardware values follow the host only**, never the prefix: two prefixes on one machine report the
  same hardware (one activation per machine). **Install values are the prefix's**, seeded once and then
  read back: a later Titania never rewrites them (a user's own change stays).
- **The reported Windows version** is `TT_WIN_*` (build, UBR, DisplayVersion, ReleaseId, BuildLab, BuildLabEx)
  and nothing else; never bump it as a side effect. A deliberate bump changes the constants (a feature
  release changes the strings too); `seed_identity` then updates prefixes whose registry still holds the
  previous values (`HKLM\Software\Titania\ReportedVersion` records what was seeded) and leaves values a
  user edited.
- **Truthful**: real values where Linux shows them to a user; derived ones only for what only root can
  read. CPUID is the real CPU; HypervisorPresent is CPUID's hypervisor bit.

## Known limits
- A host that makes `product_uuid` world-readable (a udev rule) reports the real UUID: a change for that
  host, once.
- A volume of a type without a stable `f_fsid` gets its serial at first use in a prefix: from its UUID if
  that run could see it, else random (a sandbox hiding /dev on the very first use); later runs keep it.
- A new `/etc/machine-id` (reinstalled host) changes the fallback serials, as a reinstall changes them on
  Windows for software-derived ids.
- Hosts that randomise MAC addresses change the current MACs (`PhysicalAddress`), as on Windows with random
  hardware addresses; the burned-in ones stay. So WMI `MACAddress` (burned-in) differs from GetAdaptersAddresses
  `PhysicalAddress` (current) on such a host, where Windows reports the current one in both: accepted (review 136 F6),
  WMI's stays stable.
- A volume whose serial comes from neither `f_fsid` nor an ioctl (exfat) and whose first use was in a sandbox
  hiding udev keeps the random serial that run gave it.
- A volume GUID belongs to the drive letter, not the file system behind it: pointing D: elsewhere keeps D:'s GUID.
- btrfs: a snapper rollback of the subvolume a drive is on (a new subvolume id) or `btrfstune -u/-m` changes that
  drive's serial (f_fsid mixes the subvolume id); a cloned file system mounted next to its original (temp_fsid) gets
  a per-boot one. C: is not affected (persisted).
- Two prefixes on one machine report different clocks only if the host's nominal clock source moved between their
  first starts (cTDP, driver switch); each keeps its own.
- Disk and volume handles cannot be duplicated into or inherited by another process (no host fd to pass).
- `\\.\PhysicalDriveN`/`\\.\X:` open only without data access (a standard user's rights; Titania never reads or
  writes host disks): `IOCTL_DISK_GET_LENGTH_INFO`, SMART (`SMART_GET_VERSION`, `SMART_RCV_DRIVE_DATA`) and the
  pass-through IOCTLs fail with ERROR_ACCESS_DENIED, as on such a handle on Windows. A VM's virtio-blk disk (no
  `device/model`) is not listed, by WMI or here.

## Never (decided; do not add)
- `GetSystemFirmwareTable` `ACPI`/`FIRM`: the ACPI tables are root-only (0400) on Linux, so no truthful value
  exists for a user; only `RSMB` is offered.
- Partition table ids (GPT disk GUID or MBR signature in `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX`'s partition
  information, `IOCTL_DISK_GET_DRIVE_LAYOUT(_EX)`): Linux shows them only through udev, which sandboxes hide, so
  they could not be stable. GEOMETRY_EX's partition information is a raw disk's (style RAW, no signature or GUID).
- Raw disk or volume data access (ReadFile/WriteFile on `\\.\PhysicalDriveN`/`\\.\X:`, the pass-through, SMART and
  length IOCTLs, a section on a disk handle), even when the token says elevated: an elevated process gets
  ERROR_ACCESS_DENIED where Windows would grant access. Titania never reads or writes host block devices.
