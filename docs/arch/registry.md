# Registry (`src/registry.cpp`)

## Hives

Two hives, `$PREFIX/system.reg` (HKLM, HKU) and `$PREFIX/user.reg` (HKCU), in a small text
format (`TITANIA REGISTRY 1 <epoch>`, then Wine's `#arch=win64`, which Lutris reads; `[escaped\\path] filetime` key lines, `"name"=value` lines; strings in
Wine's syntax, which Lutris reads: `"..."`, `str(2):"..."`, `str(7):"..."` with Wine's escapes, `\xhhhh` for non-ASCII;
then `dword:`, `hex(type):`. The log keeps Titania's `sz:"..."`/`expand:"..."`; both, Wine's `hex:` and `@=`, are read). Key metadata
is in Wine-style meta lines after the key line (`#sd=`, and `#titania-epoch=<epoch>` under the root key `[]`):
Lutris rewrites `user.reg` in Wine's format before every launch, keeping those lines but dropping the header,
so the epoch, and with it a log an unclean exit left behind, survives that. The tree lives in memory, keyed by lowercase UTF-16. The files are
snapshots: every change goes at once into a change log next to them (`system.reg.log`, one text
record per change, appended under `flock("<hive>.lock")`), and the other processes of the prefix
apply the log's new records on their next registry call. A counter per hive in the mmapped
`registry.gen` tells them that the log grew, so a read that finds nothing new costs one atomic
load; a writer applies the others' records before appending its own, so all processes see one
order and no update is lost. RegNotifyChangeKeyValue sees other processes' changes through a
native thread waiting on a futex word in the same page. A log over 1 MiB, and the changes left at
process exit, are folded into a new snapshot (temp file + rename) with the next epoch (not when all that the process
wrote is not for the snapshot: volatile keys, values that were there already, `folds_in`; the log holds up to 64 KB of that, as every
start replays it; but a snapshot that another tool rewrote is written in Titania's format again); a log whose
epoch is older than its snapshot (a crash between the two renames) is ignored, and the one that belongs to the snapshot,
still named `<log>.new`, is read instead; the next writer renames it (`finish_compaction`). Volatile keys
(`REG_OPTION_VOLATILE`, `HKLM\HARDWARE`) never reach a snapshot: they stay in the log, which
records the boot it belongs to, so they are gone after a reboot.

A change that cannot be saved is not reported as saved (`Txn::commit`, `flush_pending`): the records are appended before the
call returns; when that fails (full disk 112, no access 5, read-only 19, else 1016) the log is cut back to its old length,
the change is taken back in memory and the call returns the code. On a full volume Windows 11 26100 gives 112 from
`RegSetValueEx` (application hive) and `RegSaveKeyEx` (which leaves an empty file) and 0 from `RegFlushKey` (recorded); the
other codes are inferred. There is no delayed write whose failure could come later, except the change of Titania's own
housekeeping (seeding), which stays in memory. A failed compaction changes nothing: snapshot and log are written as new files,
then renamed. Before a writer appends (`settle`) it cuts off a record a killed writer left unfinished, and reads the hive
again and finishes the renames when another process's compaction died between its two renames (it leaves its mark in `registry.gen[3 + hive]`); a line whose name is not closed is never applied. A
hive that cannot be read (`load_err`) is not an empty hive: changes fail until it can be.

An error of a host file operation is never taken for "empty", "old" or "free"; only ENOENT means that there is no file.
Everywhere: EINTR repeats the call; EACCES gives 5, EROFS 19, a full disk 112, EMFILE, EIO and the rest 1016. A hive that
could not be read is tried again with every call, without parsing the snapshot first (`readable`).

| Operation | ENOENT | EACCES | EMFILE, EIO and others |
|---|---|---|---|
| snapshot, `<log>.new`: open, stat, read | a new hive; no unfinished compaction | `load_err`: reads answer from memory, changes fail, the next call tries again | the same |
| log: open, stat, fstat, read | a new log with the snapshot's epoch | also EROFS: opened read-only: read, changes fail with 5 or 19 (`log_ro`), and each one tries again to open it for writing | `load_err`; nothing is cut off or replaced |
| `<hive>.lock`: open, flock | `lock_err` (`--check-prefix`: nobody writes) | also EROFS: opened read-only, which is enough for flock; no lock file: nobody writes, so reads need no lock, and changes fail with the reason there can be none. EBADF from flock (NFS: no exclusive lock through a read-only descriptor): opened again | `lock_err`: nothing is written or taken over without the lock; a first load reads without it, and again as soon as it has it |
| log: append, cut back | - | changes fail | the change fails and is taken back |
| compaction: write, rename the snapshot | - | the files stay as they were, tried again when the log has grown by another MiB | the same |
| compaction: rename or open the new log | - | `load_err`; the next writer finishes it | the same |
| a loaded hive's file: load | 2 (`RegLoadAppKey` makes it) | the load fails | the load fails |
| a private one's file: read again | written again with the next change | `Mount::err`: changes fail, the next writer tries again | the same |
| `registry.gen`: open, mmap | - | no counter: this process looks at the files with every call; the others see its changes with their next own write, and it compacts nothing (it could leave no mark), unless this user may never open it (EACCES). Each call tries again; then it tells the others and looks once for a compaction that died without a mark (`map_gen`) | the same |

A file system without flock (ENOLCK, EOPNOTSUPP, ENOSYS or EINVAL from the call, `try_flock`): nobody can hold a lock there,
so the hive is saved without one; two programs that write at the same moment are not kept apart. Once flock has worked for a
hive or found it locked (`flock_works`), these are errors like any other.

A lock is waited for at most 30 s (`lock_limit`), 100 ms (a read: not at all) for as long as it stays taken after that.
Holders let go within milliseconds, a compaction after one fsync; one that holds it this long is stopped (SIGSTOP, a
debugger, a frozen cgroup). The call then fails or answers from memory as above.
`HKCR` is Windows' merged view of `HKCU\Software\Classes` over `HKLM\Software\Classes`: a key
opened through it has both halves (either may be missing; a half created later, or re-created, is found; the handle is deleted only when the half it was opened on is); values
and subkeys are the union with the user's winning, writes go to the user's key when it exists, a
new key goes where the deepest existing part of its path is (HKLM on a tie), a delete takes the
user's key or value first and the machine's when the user has none; RegDeleteTree lists anew after each delete, so of the subkeys
both parts go, while `reg delete` and SHDeleteKey delete each name once and only empty the machine's (`delete_below`; Windows 11
26100, rows `q1440.hkcr.*`). A subkey that refuses stays with the keys above it; RegDeleteTree ends there, the other two go on
(`*.refused_subkey`). Deliberately not as on Windows: a registry link inside a deleted tree is deleted and never entered. Windows
follows it and destroys what it leads to, also outside the named key, and with a loop RegDeleteTree fails with 8 and reg.exe and
SHDeleteKey crash (`q1440.regdel.*.link_*`). Here the target is the user's data and stays; no program can depend on losing it. A named key that is itself a link is followed, as
on Windows; when it leads to a key that it is in, the walk ends at the first link that leads there again (8), and what comes after
it stays, as recorded (`*_of_the_link.*`).
`HKCU` is `HKU\<the user's SID>`. The rest of `HKEY_USERS` (`.DEFAULT`, `S-1-5-19`, `S-1-5-20`, loaded hives) is stored in `system.reg` below
`HKLM\SECURITY\Runtime\Users` (`USERS_KEY`; `key_path`, `apply` and `sync_machine` translate, no tree shows it there); `S-1-5-18` and
`<SID>_Classes` are links that every process makes. A prefix from before gets the empty accounts at its first start; an older Titania keeps
the keys as private data it does not show. Sign-extended predefined
handles (`0xFFFFFFFF80000002`, as 64-bit code passes them) are normalised.

Defaults (`seed_defaults`, every start; written only where missing): the identity values, Windows NT\CurrentVersion,
the shell folders, file associations and the rest in code, then the Windows skeleton's keys and values
(`seed_skeleton`): `gen/skeleton.txt` lists what a fresh Windows 11 24H2 (`10.0.26100`) x64 has that programs read (folders and
files too, created by `src/skeleton.cpp` from `prefix_init`), applied once per version of the list (stamp
`HKLM\SECURITY\Runtime` `Skeleton`, the files' `.titania-skeleton`), so existing prefixes get new entries at
their first start. An entry marked `@seed` is made by other code, `@<topic>`/`@redist`/`@gap` by pending work, a
redistributable or nobody yet; `titania --check-prefix [prefix]` lists what a prefix lacks (loads the registry
without defaults and read-only: log, lock and registry.gen are opened O_RDONLY or not at all, so a read-only or
another user's prefix is checked as it is; exit 1 when something Titania provides is missing; entries behind a
symbolic link, which the start never creates, are listed as "linked"). The stamps include the user name: two users
or two Titania builds alternating on one prefix re-run the pass at each switch (harmless, nothing is overwritten).
A prefix whose root is not writable gets no walk at all; folders that cannot be created for lack of permission
are not retried at every start.
Locale and zone (`seed_locale`): Nls\CodePage/Language/Locale, Control Panel\International (+Geo),
TimeZoneInformation and the host zone's `Time Zones` key mirror what the locale, code page and zone functions report
(the host's TITANIA_LOCALE/LC_*/LANG, TITANIA_ACP, TZ, /etc/localtime). Each of the three parts (Nls, International,
zone) is recomputed (ICU, a zone scan) only when its own sources differ from `SECURITY\Runtime` `LocaleSourceNls`/`Intl`/`Zone`
or its marker value (ACP, Locale, TimeZoneKeyName) is gone; a value is written only when it changed. International follows
only the format locale (TITANIA_LOCALE/LC_ALL/LC_TIME/LANG), as Windows resets it only for a new format locale: a new TZ or
UI language keeps a program's sShortDate. The zone's source has /etc/localtime's link, inode, mtime, the year and the
table hash. It runs after the skeleton list and the full `Time Zones` list (`seed_time_zones`: every Windows zone from
gen/windows_zones.txt with TZI and Dynamic DST from the build host's tzdata, gen/gen_timezones.py; rewritten once per
table hash and tzdata version, `SECURITY\Runtime` `TimeZonesTable`), and rewrites the host zone's TZI and Dynamic DST
from the tzdata of now with kernel32's scan (the same rules as the generator), so the key and GetTimeZoneInformation
agree after a tzdata update without a rebuild; a zone without a Windows ID gets no `Time Zones` key. EnumDynamicTimeZoneInformation and other zones' rules for
GetTimeZoneInformationForYear / ...EffectiveYears read these keys (src/timezones.cpp). The standard services' `Services` keys (gen/skeleton.txt) match `src/services.cpp` builtins.
A zone that a program sets (`SetTimeZoneInformation`, `SetDynamicTimeZoneInformation`) is that of every program in the prefix until the PC starts
again; the PC's own zone stays. It lies behind the counters in `registry.gen`'s page (`tt_zone_page`, `src/timezones.h`): the clock thread of each
process sees the change at its next tick and empties every cache of the zone together (`tt_tz_invalidate_cache`), so `GetLocalTime` pays nothing for it.

## WOW64 views

**WOW64 views** as on Windows 7 and later: a 32-bit process sees `HKLM\Software` through
`Software\Wow6432Node`, except the keys Microsoft lists as shared (Policies, Clients, Fonts,
FontSubstitutes, Image File Execution Options, SystemCertificates, ...); `Software\Classes` is shared
except `CLSID`, `Interface`, `DirectShow`, `Media Type` and `MediaFoundation`, which a 32-bit process
finds in `Classes\Wow6432Node` (HKLM and `HKCU\Software\Classes`). `KEY_WOW64_32KEY`/`64KEY` pick
the view in every open, create and delete (`RegOpenKeyEx`, `RegCreateKeyEx`, `RegDeleteKeyEx`,
`RegGetValue`'s `RRF_SUBKEY_WOW64*`, and `NtOpenKey`/`NtCreateKey` in 32-bit processes only: a 64-bit
process's kernel ignores them, as on Windows); a handle keeps its view, and an open
without a flag uses its parent handle's. The redirection works on the key's full path, like the
kernel's: a relative open below a 64-bit handle is redirected too, an explicit `Wow6432Node` is the
32-bit key in every view (and the shared key, for a shared one, in the 32-bit view), and the 64-bit
view is the tree as stored apart from the link `HKLM\Software\Wow6432Node\Classes` ->
`Software\Classes\Wow6432Node` (the 32-bit view shows that key as the shared Classes), so 64-bit
processes pay almost nothing for it. Both views are seeded where Windows
has both (Windows NT `CurrentVersion`, the program folders, with Program Files (x86) for 32-bit
programs, DirectX, MMCSS, the common shell folders); `MachineGuid` is 64-bit only, as on Windows.
A prefix from before the views (one view: 32-bit programs wrote into the 64-bit one) is migrated once
(`HKLM\Software\Titania` `Wow64Views`): its `HKLM\Software` keys, apart from the shared ones,
Windows Installer's own data and Titania's, and the redirected Classes keys are copied into the 32-bit
view where it lacks them, as are keys stored under `Software\Wow6432Node\Classes` (into
`Classes\Wow6432Node`); nothing is deleted or overwritten. Not modelled: the shared keys under `Wow6432Node` are not listed by `RegEnumKey` in the 32-bit view unless they exist
there. Windows Installer keeps its own data (`Installer\UserData`, products, features) in the 64-bit
view from both architectures, writes a 32-bit package's Uninstall key and every component's Registry
rows in the component's view (`msidbComponentAttributes64bit`), and searches `RegLocator` in the view
`msidbLocatorType64bit` names; avrt reads the MMCSS tasks in the 64-bit view, as the service does. The hive is
seeded with what games and launchers probe: Windows 11 24H2 `CurrentVersion` (build 26100, `BuildBranch = ge_release`,
with automatic migration from legacy `19045` prefixes; `ProductName` remains `"Windows 10 Pro"` as on real Win11 24H2),
`HARDWARE\DESCRIPTION\System\CentralProcessor` from `/proc/cpuinfo` (volatile, rebuilt
every start), `DirectX\Version`, `Cryptography\MachineGuid`, and Control Panel defaults.
The complete `Reg*` A/W API is exported, including `RegGetValue` type filtering and
`RegNotifyChangeKeyValue` (one-shot, filters and subtrees, changes of any process). Hive files of
their own (`RegSaveKey`, `RegRestoreKey`, `RegLoadKey`, `RegLoadAppKey`, `RegReplaceKey`, and
`NtSaveKey`/`NtLoadKey`) use the same text format; a loaded hive's file is written anew
(temp file, fsync, rename) by each change, before the call returns, and by nothing else. The files of the hives below `HKLM` are listed in a
private volatile key (`mount_files`; one below `HKEY_USERS` as `USER\<name>`), so every process can change and unload them; an application hive another process
has changed is read again first (`refresh_private_hives`). A loaded file is in use (Windows 11 26100,
`q1440.hives.*`, `q1440.hive.*`): the same name and file again is 0, another name or process 32, `RegLoadAppKey` too (not recorded and allowed: of a file another process loaded below `HKLM`); another file under the name 5 below `HKEY_USERS`, 183 below `HKLM` (not recorded); a missing or empty file is a new hive below `HKEY_USERS`.
After `RegReplaceKey` the loaded hive goes on in the old file, the new one is what is loaded next. A key's class name is a `#class="..."` line (a `K` record in the log; older builds
skip both). Names of `Nt*Key` may hold NULs: such a key or value is one of its own, `\x00` in the files.

Names compare as `RtlUpcaseUnicodeChar` sees them (`lower`, in memory only: files and log keep the case given). Values are
listed, and written to the files, in the order they were made in (`Value::seq`). A link (`REG_OPTION_CREATE_LINK`) is a
`#link` line (an `L` record); `locate` follows it on every path a program gives, checks each step against the closed keys
(SECURITY and all below SAM) and stops after 32. `\REGISTRY` (`top_key`) can be opened and listed only.

Program pointers: an unreadable or unwritable one is `ERROR_NOACCESS`. Nothing of the program is touched unguarded
while the registry lock (and, in a write, the hive's flock) is held: names and data are read before it (`Str`,
`set_value`), results written with `copy_user`/`put_u32`, which report a fault instead of raising it.

`HKEY_PERFORMANCE_DATA`, `_TEXT` and `_NLSTEXT` are no keys (`performance_key`): counter names and help texts, and
"Global" or object numbers as a data block without objects (`tt_perf_key_value`, src/pdh.cpp).

Change notifications (`add_watch`): the first one of a handle fixes filter and subtree for the later ones; the event is
reset; a change, the last close of the handle, or the end of the calling thread (not with
`REG_NOTIFY_THREAD_AGNOSTIC`) completes one, with `NtNotifyChangeKey`'s IO_STATUS_BLOCK and APC (at the thread's end 10Bh
and no APC; else the block and the event of a call with an APC stay untouched until it is delivered). A thread agnostic one never touches the
IO_STATUS_BLOCK; with an APC or without an event it is refused. Setting a value to the type and data it has does not
complete one that watches the key itself with an event (a watch of a tree above it, one without an event, or a call that waits: not recorded, completed).

## Security

**Security** as Windows: a key's descriptor (`RegSetKeySecurity`, `SetSecurityInfo`, `RegCreateKeyEx`'s
`SECURITY_ATTRIBUTES`) is stored with the key (`#sd=` lines in the snapshot, `@sd ` in older files, `A` records in the log), shared by the
prefix's processes; keys without one inherit their ancestors' DACL, else Windows' defaults (HKLM: Administrators and
SYSTEM full, Users read; the user's hive: the user, SYSTEM and Administrators full, RESTRICTED read; `HKCU\Software\
AppDataLow` labelled Low, no write up). The program's opens (`Reg*`, `NtOpenKey`/`NtCreateKey`, the subkey forms)
are access-checked against the caller's effective token and the handle keeps the granted rights, which every call
needs (query, set, enumerate, notify, delete, security; a new key needs `KEY_CREATE_SUB_KEY` on its parent;
`RegSaveKey` and the hive loads `SeBackupPrivilege`/`SeRestorePrivilege` for a filtered token). So `TITANIA_UAC=1`
gives unelevated programs a read-only HKLM (an HKCR class created there fails too), and a Low integrity process
writes only below `AppDataLow`. Nothing is checked for the full administrator's token while no descriptor is stored
(one flag), and Titania's own lookups (fonts, COM, time zones: the system's side on Windows) are never checked.
Key handles cross processes (inheritance, `DuplicateHandle` through the broker) as their path, view and rights;
a handle opened through HKCR has bit 1 set (`(h & 3) == 2`).

## Windows Installer (`src/msi_*.cpp`, `src/cab.cpp`, `src/cabinet.cpp`)

`msi.dll` reads and writes installer databases itself: OLE compound files (v3/v4 read, v3
written), the string pool, column-major table streams, `_Tables`/`_Columns`/`_Streams`, summary
information, and an SQL engine (joins with hash indexes, `DISTINCT`, `ORDER BY`, parameters,
`INSERT`/`UPDATE`/`DELETE`/`CREATE`/`ALTER`/`DROP`, temporary rows and tables). On purpose unlike
Windows 11: a database opened with `MSIDBOPEN_DIRECT` or `MSIDBOPEN_CREATEDIRECT` and closed without a commit
keeps every change and still opens; Windows loses the new tables and texts, or leaves a file nobody can open
(win26100 sweep175 `q1440.direct.DIRECT.*.MsiCloseHandle` and `q1440.fresh.CREATEDIRECT.*.MsiCloseHandle`, sweep152
`q1440.msi.existing_file.{DIRECT.table,CREATEDIRECT.nothing_done,CREATEDIRECT.table}.MsiCloseHandle`). Packages get
the Property table, system properties (Windows 10 values: `VersionNT` 603, 64-bit folders) and
the command line; the condition language and formatted strings follow Windows (Wine's tests as
reference). `InstallExecuteSequence` runs with the standard actions real packages use (AppSearch,
LaunchConditions, FindRelatedProducts, costing, files from embedded/external cabinets or the
source tree with Windows' versioning rules, registry, environment, INI, fonts, shortcuts through
`CLSID_ShellLink`, folders, RemoveExistingProducts, registration, services: `InstallServices` creates or
reconfigures the `ServiceInstall` rows of installed components through the SCM, failing the install for a vital
one, and `StartServices`/`StopServices`/`DeleteServices` run the `ServiceControl` events, waiting up to 30 s where
`Wait` asks). System-changing actions
queue operations on a script that runs at `InstallFinalize`, interleaved with deferred custom
actions. A failed or cancelled sequence (1603/1602) rolls back (`src/msi_rollback.cpp`): the registry helpers
and file operations journal the previous state (files saved in `C:\Config.Msi`), replayed newest first together
with the rollback custom actions the script reached. When an installation is killed, nothing is undone: the next one
keeps the files it had replaced or removed in `C:\Config.Msi` as `ttXXXXXX-N.rbf`, and `ttXXXXXX-list` has a line for each,
its name (`N.rbf`, or the whole path of one that lies beside its file) and the file it belongs to.
A nested `RemoveExistingProducts` run hands its journal to
the upgrade, so a failed major upgrade restores the old product. Not journalled: service deletion/stop, .NET/SxS
assembly copies, deferred custom actions' own changes (their rollback actions undo those).
`FindRelatedProducts` runs on first installs only. A missing external cabinet is looked for on a CD-ROM or
removable drive with the medium's volume label, then asked for (error 1302, retry/cancel). Custom actions: DLL (Binary table or installed file, `msi.dll` ordinals
resolve), EXE (four source kinds), set property/directory, error; scripts fail clearly. A package
whose Binary-table DLL custom actions are all of the other architecture (WiX's x86 CAs under the
64-bit msiexec) is handed to that architecture's msiexec. The standard actions run with WOW64
file-system redirection off, as Windows Installer's 64-bit service does (`SystemFolder` is already
`SysWOW64`; WiX Burn installs x64 packages with msi.dll in its 32-bit process); custom actions get
the redirection state the calling thread had when the install started, and the hand-over from a
32-bit process starts the real (64-bit) `system32\msiexec.exe`, never the redirected one. The
verbose log names the installing process's image (`Calling process:`). Products register in the Windows layout
(`Classes\Installer\Products`, `UserData\<SID>\Products\...\InstallProperties`, `Uninstall`,
`UpgradeCodes`, component clients) with the package cached in `C:\windows\Installer` under a name of its own
(never over another product's cached package). Maintenance and removal by product code (`msiexec /x`,
`MsiConfigureProduct`, repair, patches, `RemoveExistingProducts`) take the cached package when it is the product's (its
ProductCode or registered PackageCode) and otherwise, as Windows, the registered source (`SourceList`:
`LastUsedSource`, then `SearchOrder`, default `nmu`: `Net` folders (REG_EXPAND_SZ, expanded), `Media` disks by
volume label, `URL`s downloaded through WinINet or `file:` paths), cached again; without either they fail with 1612. Every engine run, failures before a package is open included, is
framed in the verbose log as on Windows (`=== Verbose logging started ... Calling process ===`, `MainEngineThread
is returning N`, `=== Verbose logging stopped ===`); `msiexec /l+` appends, and a log that cannot be created ends
msiexec with 1622. A host shell sees only the low 8 bits of a program's exit code (1619 shows as 83).
Transforms (`src/msi_patch.cpp`): `MsiDatabaseApplyTransform` and `TRANSFORMS` (files, `:substorages`,
validated against the product code/language/version/upgrade code, cached in `C:\windows\Installer\{ProductCode}`
and applied again in maintenance). Patches (`.msp`): `PATCH=`, `MsiApplyPatch`, `MsiApplyMultiplePatches`,
`msiexec /p /update /uninstall`; the patch's transforms change the product's database in memory (the cached
package stays as installed), its cabinets are read from the patch, its files are numbered after those already in
the database and a taken media `DiskId` moves on (patches from one base number alike); patches are applied in
`MsiPatchSequence` order (registered and new together; a later patch with `SupersedeEarlier` supersedes, a patch
without `MsiPatchSequence` obsoletes the codes in its RevisionNumber: state 2/4, registered, not applied), cached
and registered (`Products\..\Patches`, `UserData\..\Patches`), applied again in maintenance and by
`MsiOpenPackage`, removed with `MsiRemovePatches`/`MSIPATCHREMOVE` (`AllowRemoval`: the files it changed are
written back whatever their version, its own files and components go) or with the product. A broken transform
fails as a whole (`ERROR_INSTALL_TRANSFORM_FAILURE`, in a patch `ERROR_PATCH_PACKAGE_INVALID`). Binary-delta file patches (Patch table, PA19/PA30) fail with `ERROR_PATCH_PACKAGE_UNSUPPORTED`.
`msiexec.exe` (like `netsh.exe`, `hostopen.exe` and `regsvr32.exe`, `src/regsvr32.cpp`: `/s /u /n
/i[:cmdline]` with Windows' exit codes) is a builtin program (`src/builtin_programs.cpp`): each prefix has code-less stub PEs
in `system32` (PE32+) and `SysWOW64` (PE32) whose DOS stub names the builtin entry point, so
CreateProcess, ShellExecute and existence checks find it; `titania foo.msi` and `--open` run it.
The registry tools are builtin programs the same way: `regedit.exe` (`C:\windows` and `SysWOW64`, `src/regedit.cpp`:
`/s` import, `/e` and `/a` export, `/d`; no editor window) and `reg.exe` (`src/reg_exe.cpp`: add, query, delete,
copy, import, export with Windows' output and exit codes, `/reg:32|64`), both through the advapi32 registry API;
`src/regedit.cpp` reads and writes the .reg format (REGEDIT4 in ANSI, Version 5.00 in UTF-16LE). `cmd.exe`
(`src/cmd_exe.cpp`) is the command processor for batch files and `cmd /c`; CreateProcess of a `.bat`/`.cmd` runs
`cmd.exe /c "<command line>"`, and `ComSpec` names it. Ctrl+C and Ctrl+Break end the running
command, never `cmd.exe`: the prompt comes again, the rest of the line and the next line of a pipe or file run, and a batch file asks
"Terminate batch job (Y/N)?" (y: exit code 255), also after a program that took the event itself or ended with `C000013A` for another
reason; `set /p` goes on reading. The question goes to the standard output and the answer is the next line of the standard input,
whatever they are; its end (NUL, a closed pipe) is a no. As recorded on Windows (sweep301 to 303, 452 to 457). The signal handler
counts the event, the main thread takes it between two commands (`interrupted`, `tt_ctrl_settle`); the control handler's thread only
wakes it.
`attrib.exe` (`src/attrib_exe.cpp`) shows and changes
file attributes (`+R/-R`, `+H`, `+S`, `+A`, `+O`, `+I`, wildcards, `/S`, `/D`) as Windows' attrib.
`MsiPublishAssemblies`/`MsiUnpublishAssemblies` publish global Win32 side-by-side assemblies
(`MsiAssembly` with Attributes 1 and no `File_Application`, identity from `MsiAssemblyName`): the
files in `C:\Windows\WinSxS\<key>\`, the manifest as `WinSxS\Manifests\<key>.manifest`, publisher
policies (`win32-policy`) likewise, where the loader's side-by-side binding ([loader.md](loader.md)) finds them. A
component directory that is already named as WinSxS names it (the VC++ 2005/2008 "uplevel"
components) keeps that name; otherwise the files move into `<arch>_<name>_<token>_<version>_<lang>_`
plus a hash of Titania's own.
UI: silent and basic only (no dialog tables); transforms, patches (`.msp`, the `PATCH` property),
advertisement and a custom-action server for mixed-architecture packages are open. `cabinet.dll`
has FDI on the same cabinet reader: stored, MSZIP (zlib) and LZX folders (`src/lzx.cpp`: verbatim,
aligned-offset and uncompressed blocks, E8 translation; the cabinets of older Microsoft installers).

### WinVerifyTrust

WinVerifyTrust (`src/crypt_msg.cpp`) checks the Authenticode signature of PE images, of installer
packages (the PKCS#7 in the `\5DigitalSignature` stream over all streams and storage CLSIDs in name
order, `\5MsiDigitalSignatureEx` included at its place: it must hold the metadata hash) and of cabinets (the
20 reserved header bytes point at the appended PKCS#7): bootstrappers verify their payloads before
they run them. The Root store holds Microsoft's root certificates (1997, 2001, 2010, 2011;
`src/ms_roots.h`) next to the host's CA bundle, as every Windows does, so those chains are complete.
The rest of the Microsoft Root Program comes in as on Windows, through automatic root update
(`src/crypt_chain.cpp`): `src/authroot_ctl.h` is generated from Microsoft's signed `authroot.stl` and
`disallowedcert.stl` (`gen/gen_authroot.py` checks the signatures; refresh it now and then), and
`src/authroot_certs.h` holds the certificates of the listed roots that may anchor code signatures or
timestamps (376, from Microsoft's `RootDirUrl`, both thumbprints checked; about 650 KB of the binary), so
offline and sandboxed verification matches an up-to-date Windows. A listed root in hand is installed into
the machine's AuthRoot store with the program's usages; a missing issuer the list names comes from the
compiled-in copies or is fetched by thumbprint from `RootDirUrl` (default `ctldl.windowsupdate.com`; policy
`DisableRootAutoUpdate` turns it off) within one deadline per chain (the URL retrieval timeout, 15 s), at
most two same-host redirects, and with a per-process negative cache. The list stays the authority for a
listed root on every use (outside the Root stores people manage): its usages, its NotBefore cut-off
(certificates issued later are not trusted for the cut-off's usages) and its disable date (the root anchors
only chains judged at a verified timestamp before the date, `CERT_CHAIN_TIMESTAMP_TIME`; WinVerifyTrust
evaluates RFC 3161 and Authenticode countersignature timestamps). Other roots carry the same rules as
context properties. Certificates on the disallowed list (MD5 of the public key) are explicitly distrusted;
MD5 below a third-party program root is weak (`CERT_TRUST_HAS_WEAK_SIGNATURE`) for server authentication,
code signing and time stamping, the latter two not for certificates from before March 2009. For every
format a chain that ends in a self-signed certificate the Root store does not hold is
`CERT_E_UNTRUSTEDROOT` and one whose issuer is in neither the signature nor the stores nor the program (a
partial chain) `CERT_E_CHAINING`, as on Windows; the chain is built for code signing. Signed cabinets
must have Microsoft's reserve layout (`cbCFHeader` 20, `cbCFFolder` and `cbCFData` 0, first field
`00 00 10 00`): those bytes lie outside the digest, and other reserve sizes would move what the
extractor reads.
