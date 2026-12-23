#!/bin/sh
# Machine identity stays the same (src/fingerprint.cpp, docs/arch/identity.md; review G10: anti-tamper counts a
# changed fingerprint as a new machine activation).
#  1. On this host: tests/fingerprint.c dumps every identity value twice, in two starts of a fresh prefix; the
#     dumps must be the same.
#  2. On a fake host (TITANIA_FP_ROOT: machine-id, DMI, disks, host name below) with a fixed MachineGuid: the
#     values must be the ones in tests/fingerprint.golden. A change of a derivation fails here: change the
#     golden file only for a deliberate change, and document it (docs/arch/identity.md).
#  3./4. On the fake host: the persisted volume key per kind of block device, the persisted nominal clock.
# Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/fingerprint.sh [build-dir]. Prints FINGERPRINT SH OK.
# FP_UPDATE_GOLDEN=1 rewrites the golden file from the fake host's dump.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
R=$(cd "$B" && pwd)/titania
EXE=$(cd "$B/tests" && pwd)/fingerprint.exe
T=$(mktemp -d "$(cd "$B" && pwd)/fingerprint-test.XXXXXX") || exit 1   # scratch prefixes under the build directory
trap 'rm_prefixes "$R" "$T"' EXIT
fails=0
fail() { echo "FAIL: $1"; fails=$((fails+1)); }
export TITANIA_VCREDIST=0 TITANIA_STRICT=1
unset TITANIA_FP_ROOT

# ---- 1: two starts on this host
export TITANIA_PREFIX=$T/host
"$R" "$EXE" api >"$T/api.txt" 2>&1 || { cat "$T/api.txt"; fail "api cases"; }
"$R" "$EXE" disk >"$T/disk.txt" 2>&1 || { cat "$T/disk.txt"; fail "disk device cases (this host)"; }
TITANIA_PREFIX=$T/wipe "$R" "$EXE" wipe >"$T/wipe.txt" 2>&1 || { cat "$T/wipe.txt"; fail "HKLM restored and deleted as a whole"; }
# two more drives: D: on the build directory's file system, E: on a tmpfs (no stable file system id: a serial
# persisted in the prefix)
mkdir -p "$T/dvol" && ln -sfn "$T/dvol" "$TITANIA_PREFIX/dosdevices/d:"
SHM=/dev/shm/titania-fp-$$; mkdir -p "$SHM" && ln -sfn "$SHM" "$TITANIA_PREFIX/dosdevices/e:"
trap 'rm_prefixes "$R" "$T" "$SHM"' EXIT
# the serial does not depend on which API asks first: an attributes-only handle on an unreadable file, in a fresh process
# (bug, review 136 F2: GetFileInformationByHandle stored a random serial where GetVolumeInformation took the ioctl's)
for d in d e; do
    dir=$T/dvol; [ $d = e ] && dir=$SHM
    : >"$dir/locked" && chmod 000 "$dir/locked"
    "$R" "$EXE" volfirst $d "$d:\\locked" >"$T/vf.txt" 2>&1 || { cat "$T/vf.txt"; fail "volume serial by handle first ($d:)"; }
done
# a drive new to the prefix met by eight processes at once: one volume GUID, no orphan (bug: check-then-set, review
# 136). The eight start (a drive present at start is claimed by the registry's seeding), the drive appears while the
# HKLM lock is held here, then the gate opens: all read "no entry" (no lock needed) and queue on the lock to store
# theirs. The old code kept several GUIDs.
for L in k l m; do
    mkdir -p "$T/v$L"
    for i in 1 2 3 4 5 6 7 8; do "$R" "$EXE" guidrace $L "Z:$(printf '%s' "$T/gate$L" | tr / '\\')" >"$T/gr$L$i.txt" 2>&1 & done
    i=0; until [ "$(ls "$T" | grep -c "^gate$L\.")" -ge 8 ] || [ $i -ge 400 ]; do sleep 0.05; i=$((i+1)); done   # all eight wait at the gate
    exec 9>"$TITANIA_PREFIX/system.reg.lock"; flock -x 9
    ln -sfn "$T/v$L" "$TITANIA_PREFIX/dosdevices/$L:"; : >"$T/gate$L"; sleep 1   # (they try the lock again and again: nothing shows that all eight do)
    flock -u 9; exec 9>&-; wait
    [ "$(grep -h '^guid=' "$T"/gr$L?.txt | tr -d '\r' | sort -u | wc -l)" = 1 ] || { cat "$T"/gr$L?.txt | head -20; fail "racing volume GUID ($L:)"; }
done
"$R" "$EXE" guidrace k | tr -d '\r' | grep -qx 'orphans=0' || fail "orphan volume GUIDs"
rm -f "$TITANIA_PREFIX/dosdevices/k:" "$TITANIA_PREFIX/dosdevices/l:" "$TITANIA_PREFIX/dosdevices/m:"
"$R" "$EXE" dump >"$T/a.txt" 2>"$T/a.err" || { cat "$T/a.txt" "$T/a.err"; fail "first dump"; }
"$R" "$EXE" dump >"$T/b.txt" 2>"$T/b.err" || { cat "$T/b.txt"; fail "second dump"; }
grep -q '^FINGERPRINT DUMP OK' "$T/a.txt" || fail "first dump has no verdict"
if ! cmp -s "$T/a.txt" "$T/b.txt"; then fail "the values changed between two starts:"; diff "$T/a.txt" "$T/b.txt" | head -20; fi
# without /dev/disk and /run/udev (bwrap --dev, Flatpak): the same volume serials (bug: by-uuid first, then f_fsid)
mkdir -p "$T/nodev"
TITANIA_TEST_HOOKS=1 TITANIA_FP_ROOT=$T/nodev "$R" "$EXE" dump fake >"$T/c.txt" 2>&1
grep '^volume\.' "$T/a.txt" >"$T/va.txt"; grep '^volume\.' "$T/c.txt" >"$T/vc.txt"
grep -q '^volume\.D=' "$T/va.txt" && grep -q '^volume\.E=' "$T/va.txt" || fail "no D:/E: serial"
if ! cmp -s "$T/va.txt" "$T/vc.txt"; then fail "volume serials depend on /dev/disk:"; diff "$T/va.txt" "$T/vc.txt"; fi
# the test hook is off without TITANIA_TEST_HOOKS: the real host, not the root given
TITANIA_FP_ROOT=$T/nodev "$R" "$EXE" dump >"$T/d.txt" 2>&1
grep "^wmi.Win32_ComputerSystemProduct\[0\].UUID=" "$T/a.txt" >"$T/ua.txt"; grep "^wmi.Win32_ComputerSystemProduct\[0\].UUID=" "$T/d.txt" >"$T/ud.txt"
cmp -s "$T/ua.txt" "$T/ud.txt" || fail "TITANIA_FP_ROOT honoured without TITANIA_TEST_HOOKS"
# a value no start may report empty
for k in wmi.Win32_ComputerSystemProduct\\[0\\].UUID reg.MachineGuid reg.ProductId GetComputerName user.sid volume.C volguid.C volguid.D volguid.E reg.hw.Identifier reg.DigitalProductId.key; do
    grep -q "^$k=." "$T/a.txt" || fail "no value for $k"
done

# ---- 2: the fake host
F=$T/root
mkdir -p "$F/etc" "$F/proc/sys/kernel" "$F/sys/class/dmi/id" "$F/run/udev/data"
echo 0123456789abcdef0123456789abcdef >"$F/etc/machine-id"
echo fake-host.example.org >"$F/proc/sys/kernel/hostname"
d=$F/sys/class/dmi/id
echo "Fake BIOS Inc." >"$d/bios_vendor"; echo "F.10" >"$d/bios_version"; echo "03/14/2021" >"$d/bios_date"; echo "5.17" >"$d/bios_release"
echo "Fake Vendor" >"$d/sys_vendor"; echo "Fake PC 9000" >"$d/product_name"; echo "1.0" >"$d/product_version"
echo "SKU-1" >"$d/product_sku"; echo "Fakes" >"$d/product_family"; echo "Default string" >"$d/product_serial"
echo "Fake Boards" >"$d/board_vendor"; echo "FB-1" >"$d/board_name"; echo "Rev 2" >"$d/board_version"
echo "3" >"$d/chassis_type"; echo "Fake Vendor" >"$d/chassis_vendor"
# product_uuid, board_serial, chassis_serial: root-only (0400) on a real host. Readable to this test (its owner) as to
# root: never used (bug: root got the real values, a user the machine-id ones)
echo 11111111-2222-3333-4444-555555555555 >"$d/product_uuid"; echo ROOT-BOARD >"$d/board_serial"; echo ROOT-CHASSIS >"$d/chassis_serial"
chmod 0400 "$d/product_uuid" "$d/board_serial" "$d/chassis_serial"
# the disk drive_c is on (sdc) is PHYSICALDRIVE0, a removable one (sdb) the last
mkdir -p "$F/proc/self" "$F/sys/class/block"
echo "21 1 8:33 / / rw,relatime - ext4 /dev/sdc1 rw" >"$F/proc/self/mountinfo"
mkdir -p "$F/sys/devices/fake/sdc/sdc1" &&  ln -s ../../devices/fake/sdc/sdc1 "$F/sys/class/block/sdc1"
# two network adapters: a PCI one and a virtual one (names no real host has)
mkdir -p "$F/sys/devices/pci0000:00/0000:03:00.0" "$F/sys/class/net/enpfake0" "$F/sys/class/net/fakebr0"
ln -s ../../../devices/pci0000:00/0000:03:00.0 "$F/sys/class/net/enpfake0/device"
echo 52:54:00:12:34:56 >"$F/sys/class/net/enpfake0/address"; echo up >"$F/sys/class/net/enpfake0/operstate"
echo 02:42:ac:11:00:01 >"$F/sys/class/net/fakebr0/address"; echo down >"$F/sys/class/net/fakebr0/operstate"
s=$F/sys/block
mkdir -p "$s/nvme0n1/device" "$s/sda/device" "$s/sdb/device" "$s/sdc/device" "$s/loop0"
echo "Fake NVMe 1TB" >"$s/nvme0n1/device/model"; echo "  FNV123456789  " >"$s/nvme0n1/device/serial"; echo 1953525168 >"$s/nvme0n1/size"
echo "FW1" >"$s/nvme0n1/device/firmware_rev"
echo "Fake SATA SSD" >"$s/sda/device/model"; echo 8:0 >"$s/sda/dev"; echo 976773168 >"$s/sda/size"
printf 'E:ID_MODEL=Fake_SATA_SSD\nE:ID_SERIAL_SHORT=SATA-0001\n' >"$F/run/udev/data/b8:0"
echo "QEMU HARDDISK" >"$s/sdb/device/model"; echo 8:16 >"$s/sdb/dev"; echo 41943040 >"$s/sdb/size"; echo 1 >"$s/sdb/removable"   # no serial anywhere
echo "Fake SAS" >"$s/sdc/device/model"; echo 8:32 >"$s/sdc/dev"; echo 100 >"$s/sdc/size"
printf '\000\200\000\012 SAS-0042 ' >"$s/sdc/device/vpd_pg80"   # the unit serial page
printf '\000\203\000\014\001\003\000\010\120\001\043\105\147\211\253\315' >"$s/sdc/device/vpd_pg83"   # device ids: one NAA designator
echo 01234567-89ab-cdef-0123-456789abcdef >"$s/nvme0n1/nguid"
echo 1 >"$F/sys/devices/fake/sdc/sdc1/partition"; echo 2048 >"$F/sys/devices/fake/sdc/sdc1/start"; echo 98 >"$F/sys/devices/fake/sdc/sdc1/size"
# the nominal clock (registry ~MHz, WMI MaxClockSpeed)
mkdir -p "$F/sys/devices/system/cpu/cpu0/cpufreq"; echo 3600000 >"$F/sys/devices/system/cpu/cpu0/cpufreq/base_frequency"
export TITANIA_PREFIX=$T/fake TITANIA_FP_ROOT=$F TITANIA_TEST_HOOKS=1
"$R" "$EXE" setguid 6f1c2a3b-4d5e-4f60-8172-839405a6b7c8 >"$T/g.txt" 2>&1 || { cat "$T/g.txt"; fail "setguid"; }
"$R" "$EXE" dump fake >"$T/fake.txt" 2>"$T/fake.err" || { cat "$T/fake.txt" "$T/fake.err" | tail -20; fail "fake-host dump"; }
"$R" "$EXE" disk fake >>"$T/fake.txt" 2>>"$T/fake.err" || { tail -20 "$T/fake.txt"; fail "fake-host disk devices"; }
# the numbers are the session's: a process started before a hotplug and one started after it agree (bug: per process)
"$R" "$EXE" hpshare "Z:$(printf '%s' "$F/sys/block" | tr / '\\')" >"$T/hs.txt" 2>&1 || { cat "$T/hs.txt"; fail "PhysicalDriveN numbers differ between processes"; }
# disks plugged in and removed while a program runs: PhysicalDriveN and open handles keep naming their disks
"$R" "$EXE" hotplug "Z:$(printf '%s' "$F/sys/block" | tr / '\\')" >"$T/hp.txt" 2>&1 || { cat "$T/hp.txt"; fail "hotplug"; }
# the own name's addresses when the host's name does not resolve: only adapters with a carrier (bug: one that is up
# without a carrier, a docker0 or virbr0, was listed; Windows skips disconnected adapters). In a network namespace with
# a veth end that is up while its peer is down (NO-CARRIER) and a dummy adapter (always running); skipped where an
# unprivileged network namespace is not available. The kernel's link watch sets the veth's operational state (IFF_RUNNING)
# asynchronously: the program starts once it has (flaky under load: oper.tvc0=1). The adapters are told apart by address:
# their FriendlyName is "Ethernet 3" and the like, as on Windows (own-tests row wave_1374b_nt_k32_sec_dbg.c:797).
if command -v unshare >/dev/null && command -v ip >/dev/null && unshare -rn true 2>/dev/null; then
    # tve0 (a higher index than tvd0) has the default route: its address comes first, as Windows orders by metric
    unshare -rn sh -c 'ip link add tvc0 type veth peer name tvc1 && ip link add tvd0 type dummy && ip link add tve0 type dummy &&
        ip link set tvc0 up && ip link set tvd0 up && ip link set tve0 up &&
        { i=0; until ip -o link show tvc0 | grep -q "state LOWERLAYERDOWN" || [ $i -ge 250 ]; do sleep 0.02; i=$((i+1)); done; } &&
        ip addr add 10.9.8.7/24 dev tvc0 && ip addr add 10.1.2.3/24 dev tvd0 && ip addr add 10.5.5.5/24 dev tve0 &&
        ip route add default via 10.5.5.1 dev tve0 && exec "$0" "$1" ownaddr' "$R" "$EXE" >"$T/own.txt" 2>&1
    tr -d '\r' <"$T/own.txt" >"$T/own2.txt"
    { grep -qx 'addr=10.1.2.3' "$T/own2.txt" && ! grep -q '^addr=10.9.8.7' "$T/own2.txt" && grep -qx 'oper.10.9.8.7=2' "$T/own2.txt" && grep -qx 'oper.10.1.2.3=1' "$T/own2.txt" &&
      ! grep -q '^oper\.tv' "$T/own2.txt"; } ||
        { cat "$T/own.txt"; fail "own name: an adapter without a carrier"; }
    [ "$(grep -m1 '^addr=' "$T/own2.txt")" = addr=10.5.5.5 ] || { cat "$T/own.txt"; fail "own name: the default route's adapter not first"; }
else echo "fingerprint.sh: no unprivileged network namespace, own-name carrier case skipped"; fi
# volume GUIDs are the prefix's own: another prefix has others
[ "$(grep '^volguid.C=' "$T/a.txt")" != "$(grep '^volguid.C=' "$T/fake.txt")" ] || fail "two prefixes share C:'s volume GUID"
G=tests/fingerprint.golden
if [ -n "$FP_UPDATE_GOLDEN" ]; then
    { sed -n '1,/^#--/p' "$G"
      grep -E '^(wmi\.Win32_(BIOS|BaseBoard|ComputerSystemProduct|DiskDrive|PhysicalMedia|NetworkAdapter)\[|wmi\.Win32_ComputerSystem\[0\]\.(Name|DNSHostName|Manufacturer|Model)=|wmi\.Win32_OperatingSystem\[0\]\.(SerialNumber|Version|BuildNumber|Caption|CSName)=|reg\.(ProductId|CurrentBuild|CurrentBuildNumber|UBR|ComputerName|Hostname|DisplayVersion|ReleaseId|BuildLab|BuildLabEx|ProductName|EditionID)=|GetComputerName=|GetComputerNameEx\.DnsHostname=|gethostname=|volume\.C=|version=|ioctl\.|reg\.bios\.|reg\.hw\.(~MHz|SystemBiosVersion)=|reg\.DigitalProductId\.|wmi\.Win32_Processor\[0\]\.MaxClockSpeed=)' "$T/fake.txt"
      sed -n 's/^\(user\.sid=S-1-5-21-[0-9]*-[0-9]*-[0-9]*\)-.*/\1/p' "$T/fake.txt"; } >"$T/golden.new" && command cp -f "$T/golden.new" "$G"
    echo "golden file rewritten"
fi
while IFS= read -r line; do
    case $line in ''|'#'*) continue;; esac
    case $line in
    user.sid=*) grep -q "^$line-" "$T/fake.txt" || fail "derivation changed: want $line-<rid>, have $(grep '^user.sid=' "$T/fake.txt")";;
    *) grep -qxF -- "$line" "$T/fake.txt" || fail "derivation changed: want '$line', have '$(grep -F "${line%%=*}=" "$T/fake.txt" | head -1)'";;
    esac
done <"$G"
# ---- 3: the fake host, the persisted volume key (review 136 X3): a block device's sysfs identity, never the file
# system's size (which resize2fs moves and a project quota replaces); the size of the drive's root only without one.
# TITANIA_FP_VOLDEV makes D: (a tmpfs) a block device with no file system id.
mkdir -p "$F/sys/dev/block" "$F/sys/devices/virtual/block/dm-0/dm" "$F/sys/devices/virtual/block/md0/md" "$F/sys/devices/virtual/block/nbd0" "$s/loop0/loop"
ln -s ../../devices/fake/sdc/sdc1 "$F/sys/dev/block/8:33"; ln -s ../../block/sda "$F/sys/dev/block/8:0"; ln -s ../../block/loop0 "$F/sys/dev/block/7:0"
ln -s ../../devices/virtual/block/dm-0 "$F/sys/dev/block/253:0"; ln -s ../../devices/virtual/block/md0 "$F/sys/dev/block/9:0"
ln -s ../../devices/virtual/block/nbd0 "$F/sys/dev/block/43:0"
echo LVM-fakevgfakelv >"$F/sys/devices/virtual/block/dm-0/dm/uuid"; echo 0a1b2c3d:4e5f6071:8293a4b5:c6d7e8f9 >"$F/sys/devices/virtual/block/md0/md/uuid"
echo /var/lib/images/fake.img >"$s/loop0/loop/backing_file"; echo 1048576 >"$s/loop0/loop/offset"
echo 'E:ID_FS_UUID=1234-ABCD' >"$F/run/udev/data/b8:33"
SHM2=/dev/shm/titania-fp-vol-$$; mkdir -p "$SHM2" && ln -sfn "$SHM2" "$TITANIA_PREFIX/dosdevices/d:"
trap 'rm_prefixes "$R" "$T" "$SHM" "$SHM2"' EXIT
vol() { TITANIA_FP_VOLDEV=$1 "$R" "$EXE" vol D >"$T/vol.txt" 2>&1 || { cat "$T/vol.txt"; fail "vol D ($1)"; }; sed -i 's/\r$//' "$T/vol.txt"; }
vol 8:33   # a partition: its disk's serial and start; the serial from the file system UUID udev shows
grep -qxF 'volkey=D:2011BAB0:part:SAS-0042:2048=1234ABCD' "$T/vol.txt" && grep -qxF 'serial=1234ABCD' "$T/vol.txt" || { cat "$T/vol.txt"; fail "partition key"; }
rm -f "$F/run/udev/data/b8:33"; vol 8:33   # persisted: the same without udev (a sandbox)
grep -qxF 'serial=1234ABCD' "$T/vol.txt" || { cat "$T/vol.txt"; fail "partition serial not persisted"; }
vol 8:0; grep -q '^volkey=D:2011BAB0:disk:SATA-0001=' "$T/vol.txt" || { cat "$T/vol.txt"; fail "whole-disk key"; }
vol 253:0; grep -q '^volkey=D:2011BAB0:dm:LVM-fakevgfakelv=' "$T/vol.txt" || { cat "$T/vol.txt"; fail "device-mapper key"; }
vol 9:0; grep -q '^volkey=D:2011BAB0:md:0a1b2c3d:4e5f6071:8293a4b5:c6d7e8f9=' "$T/vol.txt" || { cat "$T/vol.txt"; fail "md key"; }
vol 7:0; grep -q '^volkey=D:2011BAB0:loop:/var/lib/images/fake.img:1048576=' "$T/vol.txt" || { cat "$T/vol.txt"; fail "loop key"; }
vol 43:0; grep -qE '^volkey=D:2011BAB0:[0-9]+:[0-9]+=' "$T/vol.txt" || { cat "$T/vol.txt"; fail "last-resort key"; }
k=$(grep -E '^volkey=D:2011BAB0:[0-9]+:[0-9]+=' "$T/vol.txt"); vol 43:0
grep -qxF "$k" "$T/vol.txt" && [ "$(grep -c '^volkey=D:2011BAB0:[0-9]*:[0-9]*=' "$T/vol.txt")" = 1 ] || { cat "$T/vol.txt"; fail "last-resort key not stable"; }

# ---- 4: the nominal clock is persisted per CPU (review 136 X5): a moved host source (cTDP, driver switch) keeps it,
# another CPU (brand string) is measured again
mhz() { "$R" "$EXE" mhz >"$T/mhz.txt" 2>&1; sed -i 's/\r$//' "$T/mhz.txt"; }
echo 3400000 >"$F/sys/devices/system/cpu/cpu0/cpufreq/base_frequency"
mhz; grep -qxF 'mhz=3600:3600' "$T/mhz.txt" || { cat "$T/mhz.txt"; fail "the clock moved with the host's source"; }
"$R" "$EXE" setcpubrand "Other CPU @ 1.00GHz" >"$T/g.txt" 2>&1 || { cat "$T/g.txt"; fail "setcpubrand"; }
mhz; grep -qxF 'mhz=3400:3400' "$T/mhz.txt" || { cat "$T/mhz.txt"; fail "another CPU kept the old clock"; }
echo 3600000 >"$F/sys/devices/system/cpu/cpu0/cpufreq/base_frequency"
mhz; grep -qxF 'mhz=3400:3400' "$T/mhz.txt" || { cat "$T/mhz.txt"; fail "the re-measured clock was not persisted"; }

# ---- 5: the session's service host (svchost.exe, started by the sessions above) saw the fake host too: one hardware
# profile, the fake host's (bug: it was started without TITANIA_FP_ROOT and seeded the real host's into the prefix,
# which raced the dump's LastConfig check)
flock -w 20 "$TITANIA_PREFIX/services/svchost.lock" true || fail "the fake host's last session did not end"
"$R" 'C:\windows\system32\reg.exe' query 'HKLM\SYSTEM\HardwareConfig' >"$T/hc.txt" 2>&1; sed -i 's/\r$//' "$T/hc.txt"
[ "$(grep -c '^HKEY_LOCAL_MACHINE\\SYSTEM\\HardwareConfig\\{' "$T/hc.txt")" = 1 ] && grep -qx '    LastId    REG_DWORD    0x0' "$T/hc.txt" ||
    { cat "$T/hc.txt"; fail "a service host seeded another host's hardware profile"; }
[ $fails = 0 ] && echo "FINGERPRINT SH OK"
