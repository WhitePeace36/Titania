# setupapi INF engine (`src/setupapi_inf.cpp`), advpack and sfc (`src/advpack.cpp`)

- **INF files**: the parser follows Windows' grammar (sections merge by name; `key = f1, f2` or bare
  fields, a lone field being its own key; quotes with `""`; `;` comments; `\` continues a line;
  511-character fields; ANSI, UTF-8 with BOM and UTF-16 files) and the error codes and lines of
  `SetupOpenInfFile` (`ERROR_EXPECTED_SECTION_NAME`, `ERROR_BAD_SECTION_NAME_LINE`,
  `ERROR_SECTION_NAME_TOO_LONG`, `ERROR_WRONG_INF_STYLE` for a file without a Windows 4 signature).
  Values substitute `%strkey%` from `[Strings]` of any appended file, `%%`, and directory ids (`%10%`,
  `%11%`, `%1%` the INF's directory, CSIDL ids, user ids from `SetupSetDirectoryId`). The query API
  (`SetupFindFirstLine`/`NextLine`/`NextMatchLine`, `SetupGetLineText`, `SetupGet{String,Int,MultiSz,
  Binary}Field`, `SetupGetLineCount`/`ByIndex`, `SetupEnumInfSections`, `SetupOpenAppendInfFile`
  with `LayoutFile`, `SetupGetInfInformation` and `SetupQueryInf{File,Version}Information`). Handles
  are checked: a bad HINF or queue is `ERROR_INVALID_HANDLE` instead of a crash.
- **File queues**: copy/delete/rename operations (by hand, from INF sections, `SetupQueueDefaultCopy`
  via `[SourceDisksFiles]`/`[SourceDisksNames]` with `.amd64`/`.x86` decoration) committed with the
  `SPFILENOTIFY_*` protocol (`NEEDMEDIA` once per medium, `COPYERROR`/`DELETEERROR`/`RENAMEERROR`,
  `ENDQUEUE` always); a source file that is not on disk comes from the cabinet its medium's tag file
  names; `SP_COPY_NOOVERWRITE`, `REPLACEONLY`, `NEWER_OR_SAME`/`NEWER_ONLY` (FileVersion),
  `DELETESOURCE`. A `CopyFiles` line's flags field holds `COPYFLG_*` values, translated bit by bit
  (`NO_OVERWRITE`, `REPLACEONLY`, `OVERWRITE_OLDER_ONLY`, `NO_VERSION_DIALOG`, `NOVERSIONCHECK`; the
  prompt/reboot/in-use/protection/decompression flags change nothing), never ORed into `SP_COPY_*`.
  A/W callbacks are bridged.
- **Titania safety rule**: the queue engine writes, renames and deletes only inside the prefix's
  `drive_c` (resolved with symbolic links followed); anything else, `Z:` (the host's `/`) included,
  fails with `ERROR_ACCESS_DENIED` through the queue's error callback, as a sandbox would. An
  INF-driven copy never deletes its source (the installer's medium is often a host directory), even
  when the caller's copy style says `SP_COPY_DELETESOURCE`; `SetupQueueCopy`'s own
  `SP_COPY_DELETESOURCE` and `SetupCopyOEMInf`'s delete only inside `drive_c`. A `DelReg` line with
  a root and no subkey deletes no key (on Windows it would try the root itself); a value named on
  it goes from the root. Hostile input stays bounded: only regular files up to 64 MB open as INFs,
  section and string lookups are hashed, directory ids are parsed without overflow, and the OS
  component strings are cut to their fixed arrays. The default callback does everything and ends the queue
  at an error (no dialog: installs run unattended); a file missing for `DelFiles` is skipped.
- **`SetupInstallFromInfSection`**: `CopyFiles` (sections and `@file`), `DelFiles`, `RenFiles` into
  `[DestinationDirs]`, `DelReg` then `AddReg` (the `FLG_ADDREG_*` types and flags, `HKR` = the
  caller's key), `RegisterDlls`/`UnregisterDlls` (`DllRegisterServer`, `DllInstall`; reported to a
  `SPINST_REGISTERCALLBACKAWARE` callback). `Ini2Reg`, `BitReg`,
  `ProfileItems` and `CopyINF`: a line that fails does not stop the rest, the first error is the answer.
  `UpdateInis`, `UpdateIniFields` and `LogConf` are logged and skipped.
- `SetupIterateCabinet` (src/cab.cpp, Windows' order of errors), `SetupCopyOEMInf` (`%windir%\inf\oem<n>
  .inf`, an identical file reused, the catalog into `catroot`), `SetupRegisterOsComponent` and its query
  and removal (the exception-package registry under `HKLM\SYSTEM\...\Setup\Exception Components`),
  and `SetupDiSetDeviceRegistryProperty` (src/devenum.cpp: the writable SPDRP properties, kept per
  device for the process; administrators only).
- advpack: `IsNTAdmin` (membership in Administrators through `CheckTokenMembership`, so a UAC-filtered
  token is not), `NeedRebootInit`/`NeedReboot` (never), `GetVersionFromFile(Ex)`. sfc:
  `SfcIsFileProtected`/`SfcIsKeyProtected` say "not protected" (Titania has no Resource Protection).
- Not checked: device installs (`SetupDiInstallDevice` and the class installers answer, but no driver is loaded:
  [KERNEL_BOUNDARY.md](../KERNEL_BOUNDARY.md)) with a real installer, and INF signatures against catalogs.
