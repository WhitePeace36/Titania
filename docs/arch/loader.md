# Loader

`src/loader*.cpp` (loader, loader_api, loader_builtin, loader_image) maps PE32+ images (preferred base, else relocated at 64 KiB granularity),
resolves imports, applies section protections, and handles:

- **Static TLS** (`IMAGE_TLS_DIRECTORY`, `ThreadLocalStoragePointer`) including modules
  loaded after threads already exist, and TLS callbacks (mingw relies on them). Each block is aligned
  as `IMAGE_TLS_DIRECTORY.Characteristics` says; the start of its heap block and a mark stand in front of it. A block
  without the mark is one that the program has put into the slot itself.
- **Exports** with binary search, ordinals and forwarders (`NTDLL.RtlAllocateHeap`); a forwarder
  target is loaded and initialised once as a dependency of the forwarding DLL and released with it.
- **What a system DLL brings along.** `builtin_deps` (loader_builtin.cpp) lists the DLLs Windows 11 loads with one, in its
  order and spelling; `builtin_load_deps` loads them and holds a reference to each until the DLL's own last one goes.
  mswsock comes with the program's first socket.
- **API sets** (`api-ms-win-core-*`, `api-ms-win-crt-*`) resolve to builtin groups.
- **Builtin vs native.** System DLLs are always builtin. Others (`d3d11`, `dxgi`, `d3d12`,
  `d3dcompiler_47`, ...) are loaded as native PE files from the game directory, `TITANIA_DLL_PATH`
  or the prefix's `system32` when present. This is how DXVK and VKD3D-Proton plug in. 32-bit
  processes search the prefix's `SysWOW64` instead and get `SysWOW64\x.dll` for
  `C:\windows\system32\x.dll` (WOW64's redirection; Microsoft's x86 runtime lives there).
  A load by full path matches loaded modules by file (real path), not by name. A path into the
  system directory without a real file there gets what Titania has in Windows' place
  (`TITANIA_DLL_PATH`, its own and Proton's DXVK, then the builtin), never the program's copy:
  wrappers next to the game (DDrawCompat, dxwrapper, mod loaders' `dinput8.dll`) that load
  `<system32>\ddraw.dll` by path reach the real one. `GetModuleHandle` of a path matches the same way.
  The file system redirects the same way (`tt_win_to_unix`): in a 32-bit process
  `C:\windows\system32` is `SysWOW64` except `catroot`, `catroot2`, `driverstore`, `drivers\etc`,
  `logfiles` and `spool`, `C:\windows\Sysnative` is the real `system32`, and
  `Wow64DisableWow64FsRedirection`/`Revert`/`Enable` and ntdll's `RtlWow64EnableFsRedirection{,Ex}`
  switch it per thread, except `Sysnative`, which always works (64-bit processes are not
  WOW64: the calls fail with `ERROR_INVALID_FUNCTION`, as on Windows). Drive-absolute, `\\?\`, `\\.\`,
  NT, root-relative (`\windows\system32`) and relative paths are redirected: a 32-bit process keeps
  the Windows string of its current directory (`GetCurrentDirectory` says `C:\windows\system32` after
  `SetCurrentDirectory` to it), and a relative name the current directory completes into
  `C:\windows\...` resolves as that full path, with the thread's redirection state at that moment.
  Unix paths, `Z:\<prefix>\drive_c\...` and Titania's own prefix code are not redirected. A prefix
  from before redirection is migrated once (marker `wow64-migrated`): files of `system32` that
  `SysWOW64` lacks (any case) and that are not 64-bit images are copied there with their
  subdirectories, never moved or deleted; links, special files, exempt directories and files over
  256 MB are left alone.
  `TITANIA_DLLOVERRIDES` (WINEDLLOVERRIDES syntax, `d3dcompiler_47=b;d3d11=n`) forces the
  builtin (`b`) over any native copy or allows only the native one (`n`); system DLLs stay builtin.
  Microsoft's redistributables' DLLs have no builtin: a missing one is installed before the program
  starts ([crt.md](crt.md)).
- **AMD driver libraries** (`src/amd_*.cpp`). A game's `amd_ags_x64.dll` /
  `amd_ags_x86.dll` never loads: AMD's AGS needs AMD's Windows driver and fails or crashes without
  it. The builtin stands in (as in Proton), keeps the game file's path as its module name
  (`GetModuleFileName`) and reads the file's version resource (else its exports) to pick the AGS
  interface version; `amd_ags_x64=n` loads the game's copy, `=b` still reads the game's file. `atiadlxx`/`atiadlxy` (ADL) and
  `amdxc64` (64-bit) exist only when sysfs shows an AMD GPU (`PROTON_HIDE_AMD_GPU` /
  `WINE_HIDE_AMD_GPU` hide it), as on Windows, where AMD's driver installs them. Proton keeps
  `atiadlxx` disabled unless a game is listed; `atiadlxx=n` (with no native copy) does that here.
- **Unimplemented imports** resolve to generated per-symbol stubs that log once and return 0
  with `ERROR_CALL_NOT_IMPLEMENTED`, so a missing API never crashes the loader.
  `TITANIA_STRICT=1` aborts instead, and `GetProcAddress` returns NULL for unknown names
  so feature detection works.
  Only for DLLs that stand for one of Windows' (builtins, DXVK, Wine's): a function missing in one of the program's own
  DLLs fails the load as on Windows (127, by ordinal 182; a program ends with `C0000139` or `C0000138`).
- **PEB->Ldr lists** and resource lookup (`FindResource*`) for code that walks them.
- **Image cache.** Most PE files use a 0x200 file alignment, so sections cannot be mapped from
  the file directly. Images of 1 MiB and more are laid out once, as in memory, in
  `$XDG_CACHE_HOME/titania/images` and mapped `MAP_PRIVATE` from there: pages arrive lazily from
  the page cache, relocations and writes copy only the pages they touch, and processes share
  the clean pages (Windows also pages images in lazily). Entries are keyed by path, inode, size,
  mtime and ctime and trimmed to 4 GiB; a file whose ctime proves nothing (FAT, FUSE, network folders,
  changed less than 100 ms ago) gets none, and an entry outlives the boot only once the disk has it; `TITANIA_IMAGE_CACHE=0` copies sections as before.
- **Image headers from the file.** Whatever the sections come from, an image's header pages are a
  private mapping of the image file itself (written once at load, so later changes of the file do
  not show through), as Windows backs an image by its file and Wine maps the headers from it:
  `/proc/self/maps` names the file at the image base (EOS Easy Anti-Cheat's Linux module finds the
  process's executable there). Not when a section starts inside those pages, not from a `noexec`
  mount (such a mapping could never become executable for `VirtualProtect`), and not for .NET
  IL-only images (built in memory).
- **Module list locking.** Loading, unloading and DllMain run under the (recursive) loader lock. Only the mapping of a file
  (`map_pe_unlocked`: read, image cache, relocations) runs without it, so that threads can start and end meanwhile; a file
  without relocations is mapped under it (it has one place only). An image counts as loaded once it is in the list;
  lock order: `map_lock`, then the loader lock.
  Lookups (`GetModuleHandle`, `GetModuleFileName`, `RtlPcToFileHeader`, the SEH unwinder) walk the
  list without it, in read sections that never block (two epoch-flipped reader counters,
  `include/titania.h`), as Windows' lookups take LdrpModuleDatatableLock rather than the loader
  lock; FreeLibrary frees a module struct only after the read sections that might see it end.
  `TITANIA_LOADER_POISON=1` poisons freed structs instead (tests/unload.c).
- **Unloading.** A module holds one reference per import descriptor and per forwarder target; it unloads
  at count 0. A builtin's image and loader entry stay mapped for the next load, but at count 0 the
  entry leaves the PEB's three lists, the hash chain and the address index tree (`builtin_listed`), and the
  next load appends it. DLLs that import each other (a cycle) would keep each other loaded, so FreeLibrary (and
  every reference an unload gives back) runs trial deletion over the native modules the released one
  reaches: a set held only from inside unloads as one unit, as Windows' single DDAG node for a cycle:
  every member's DLL_PROCESS_DETACH (reverse initialisation order) before the first
  `LDR_DLL_NOTIFICATION_REASON_UNLOADED` and unmap. `DONT_RESOLVE_DLL_REFERENCES` modules are never
  initialised and stay off InInitializationOrderModuleList.
- **Builtin lookups** (GetProcAddress, import binding) go through a lock-free memo of the final
  answer per `dll!name`; ordinals only resolve in their own DLL's tables.
- **Test hooks** (the `Titania*` exports of kernel32, user32, dwmapi, ole32, imm32, dcomp; msvcrt on i386) exist only with
  `TITANIA_TEST_HOOKS=1`, read once at start-up: otherwise no lookup resolves them and no export directory
  lists them (no runtime-specific export for an anti-cheat scan, DECISIONS 35; tests/anticheat.sh).
- **GetProcAddress on a builtin finds what the builtin's export directory holds, nothing else** (`find_export`, `program`), as on
  Windows. Imports and forwarders also find names of the DLL's group. A name Windows exports whose code is in another DLL's table
  needs a row in `eat_forwarders.inc` (kernel32 and kernelbase: `kernel_forwarders.inc`), `eat_shared_names.inc` or a `*_name` filter of `visit_nonbase_sources`. Compare with Windows:
  `tests/win_oracle/q1440/exports_probe.c` and `exports_diff.py`.
- **Builtin images.** A builtin module is a small fake image (MZ/PE headers). The 32-bit ntdll,
  kernel32 and kernelbase also carry an export directory with the names GetProcAddress resolves
  for them through the export tables (kernel32 without the kernelbase-only names, ntdll with its
  C-runtime subset, kernelbase with the shlwapi names; not the ordinal-only exports, and ordinals are
  positions that GetProcAddress does not resolve), for code that walks a base DLL's export table
  itself (Microsoft's Layer for Unicode decides "NT or 9x" by looking `LdrUnloadDll` up in ntdll's;
  packers look up `LoadLibraryA`). It is built on first access: its pages are reserved no-access and
  the first read faults into the builder (VirtualQuery, VirtualProtect, IsBadReadPtr and
  ReadProcessMemory build it first), so a process that never reads it pays nothing. The builder runs
  in the fault handler: no malloc (mmap scratch), it cannot be suspended halfway, other first readers
  sleep on a futex. Every builtin image is `MEM_IMAGE` memory of its module; the base DLLs' header has
  a `.rdata` section over the directory. On x86-64 an RVA cannot reach the builtin functions, so each
  name's RVA is a 16-byte thunk (`jmp [rip+disp]`, then 10 x `int3`) in a `.text` section of the image that
  jumps through entry i of a function table (the image's last section, `.data`), so the code does not depend on
  where the image or the functions are. 16 bytes leave room for a hook's 14-byte absolute jump
  (`FF 25 00000000` + address) at an export without touching the next one. **Known limit:** on x86-64 the directory and GetProcAddress/imports disagree
  for every name (thunk vs. function; the thunk jumps to the same function). Integrity checks of the
  form "IAT entry == export-table address" see every import as hooked, and a hook patched into the
  export-table address is bypassed by imports. Making GetProcAddress and imports return the thunks
  would put an extra indirect jump on every call into the base DLLs, so it is not done.
  Window and dialog procedures of builtin classes (`TT_IMAGE_PROCS(dll, tag, fn...)` next to the procedure) get
  unnamed thunks in the last slots of the owning DLL's thunk area, with no directory entry: what a program reads
  (`GetClassLongPtr`, `GetClassInfo`, `GetWindowLongPtr`, `DWLP_DLGPROC`) is that address (`MEM_IMAGE` in user32,
  comctl32, riched20, ...), never host code, which `VirtualQuery` reports as `MEM_FREE`. user32 keeps the host pointer
  in the class and window (dispatch has no extra jump) and translates at its getters and setters (`proc_out`,
  `proc_in`, `src/user32_internal.h`); `tt_builtin_thunk_target` unwraps them like any thunk. A new builtin class or
  dialog, and any procedure the runtime sets on a window a program can reach (comctl32's subclass master, ole32's
  frame hook, the combo box's edit/list subclasses), needs its `TT_IMAGE_PROCS` line. The host address is still read
  when the owning DLL has no thunks to give: it is not loaded (RichEdit classes that user32 registers lazily for a
  window created before riched20/msftedit/riched32 was loaded) or stayed header-only (more than `LAZY_DIR_MAX`
  builtins, or a name of 96 characters or more). `TITANIA_DEBUG=1` logs each such procedure once when a getter
  returns it (`host_proc_out`, `src/user32_xlate.cpp`), and traces a program that queries a host address.
  A thunk set back (`SetWindowLongPtr`, `SetClassLongPtr`) never changes the window's or class's A/W kind.
  Exception: kernel32's `GetProcAddress` (x86-64) is code in kernel32's image (a page after the thunks; Windows'
  frameless shape `mov r8,[rsp]; rex.W jmp [rip]` through a pointer at the start of `.data`, zeros on disk, so the leaf
  unwind rule is exact), and
  imports, GetProcAddress and the directory all give it: EOS Easy Anti-Cheat's module hooks it inline (14 bytes, Proton:
  its only change to any image) and the EOS SDK reaches the hook through its import (`tests/rtl.c` test_gpa_in_image).
  Exception: ntdll's `Nt`/`Zw` system calls, which resolve everywhere to Windows-style stubs in the image
  ([process.md](process.md#direct-system-calls-srcsyscallcpp)).
  The public `wine_*`/`__wine_*` names (`is_public_wine_export`) are listed like every other export; `wglWine*` and other
  internal names are resolved but not listed.
- **System DLL files.** Every builtin-only DLL Windows 10/11 has in system32 exists there as a file
  (`tt_builtin_image_file`, written by `tt_builtin_images_install` after the system call setup; x86:
  SysWOW64): the image as memory has it, each section's data at its RVA, sparse. Headers (ImageBase apart),
  and on x86-64 the export directory, thunks, ntdll's system call stubs and kernelbase's page are the same
  bytes as in memory; the thunks' table is zeros on disk. Protectors that find no Wine read ntdll's system
  call numbers from the file (AION 2). Gap: a 32-bit file's export directory is empty (its RVAs lead to the
  functions, outside the image, per process); other builtins' files are their header page (no resources:
  GetFileVersionInfo synthesises the version, without reading the file). The loader never maps such a file
  under its own name (`tt_builtin_stub_file`: the module is the builtin). Any other mapping of it (a
  SEC_IMAGE view, a copy under another name loaded with LoadLibrary: "a clean ntdll") gets its thunks' table
  filled from its own directory (`tt_builtin_image_view_fill`: each name's builtin function); a file whose
  directory names a function this runtime lacks is refused (ERROR_BAD_EXE_FORMAT), never code jumping to 0.
  Writing: never over a file another program put there (link/RENAME_NOREPLACE as the stubs'
  data files), no fsync (a file a power loss left empty is written again); one of ours left empty, zeroed or cut short by a crash is written
  again (a native installer that has just created the file empty and not written it yet would
  lose it: one start per runtime update, accepted).
  Header (`src/builtin_image.h`): every generated image and stub starts as a Windows system DLL does:
  the DOS header link writes, the MS-DOS stub program at 0x40, zeros where link has its Rich header (no tool ids
  to tell), NT headers at 0xF8 (`TT_BUILTIN_NT_OFF`). Programs use a system DLL's DOS stub
  as scratch space (Black Desert Online: a jump stub at ntdll+0x40). The loader's own code reaches a builtin's NT
  headers by that constant and takes layout and function table from its records (`lazy_dir::layout`,
  `tt_module::pdata`), never from the header page, which is the program's to change. A file of ours is told by
  that DOS part with `builtin_headers`' TimeDateStamp, or by the form of before (e_lfanew 0x40 after a DOS header
  of zeros; stubs: 0x80), which the next start rewrites in place; both with SizeOfHeaders 0x1000 at FileAlignment
  0x200 (no linker writes it; the constants are shared with the writer in `src/builtin_image.h`). The recognised
  forms are append-only: one a released runtime wrote stays recognised. Downgrade: a runtime from before this header
  cannot use a prefix a newer runtime has touched - it does not know the 0xF8 form, leaves those files as foreign
  and maps the generated DLLs as native ones (crash in the first call into ucrtbase & co.). No late fix-up of a
  loaded builtin's header page: the .pdata/.reloc size written at load is the lazy build's own (measured by the
  same `lazy_dir_fill`); a build that fails for lack of memory leaves it over tables of zeros. Open: no base
  relocation (x86-64), debug or load config directory; ntdll's `NlsAnsiCodePage`, `NlsMbCodePageTag` and
  `NlsMbOemCodePageTag` data exports are not in the image's export directory.
  Open: the file has the writing process's ntdll layout (system call stubs on; a process
  with 0x7FFE1000 taken writes nothing, but its own memory layout then differs from the file); two
  runtimes sharing a prefix rewrite the files at each alternating start; a 32-bit file has an export
  DataDirectory over an empty directory (`{0, 0}` and no `.rdata` would say "no exports" more cleanly).
  L6 a 64-bit process loading SysWOW64\ntdll.dll by path gets the 64-bit builtin (Windows:
  ERROR_BAD_EXE_FORMAT). Nits: `.data` is 0x40000040 (0x40000080 fits better), no DYNAMIC_BASE/NX_COMPAT,
  CheckSum 0.
- **LoadLibraryEx** search flags, as Windows, for the DLL and every DLL loaded for it (thread-local, the length of the
  load): `LOAD_WITH_ALTERED_SEARCH_PATH` (8) with a full path puts the DLL's directory in place of the program's;
  `LOAD_LIBRARY_SEARCH_*` (0x100 the DLL's directory, 0x200 the program's, 0x400 `AddDllDirectory`'s, 0x800 system32
  with `TITANIA_DLL_PATH` and Proton's DXVK, 0x1000 the three) search only those, never the current directory or
  PATH; builtins are found whatever the flags (Windows' KnownDLLs). 8 with any 0x1f00 flag, and 0x100 with a relative
  name (`x.dll`, `foo\x.dll`, `C:x.dll`; `\dir\x.dll`, rooted on the current drive, counts as full), fail with
  `ERROR_INVALID_PARAMETER`. WPF loads `wpfgfx_cor3.dll` with 8, which imports
  `D3DCompiler_47_cor3.dll` beside it. In a 32-bit process with CoreCLR loaded, an IL-only assembly (CLR header,
  ILONLY) is mapped as data as a program loaded as a library: its `mscoree.dll` import and `_CorDllMain` entry are
  the .NET Framework's and are not bound (64-bit processes map such PE32 images with `map_il_only`).
- **Side-by-side assemblies** (`src/actctx.cpp`). A manifest's `dependentAssembly` entries bind
  DLL names to assemblies. An activation context (the program's `RT_MANIFEST` 1 or
  `<exe>.manifest`, a DLL's resource 2, `CreateActCtx`) resolves each dependency: the newest
  publisher policy `WinSxS\Manifests\<arch>_policy.<major>.<minor>.<name>_<token>_<version>_*`
  redirects the version (`bindingRedirect`), then the shared assembly
  `WinSxS\Manifests\<arch>_<name>_<token>_<version>_<lang>_<hash>.manifest` with its files in
  `WinSxS\<the same name>\` is taken (matched by identity; the hash is not computed), else a
  private assembly next to the program (`<name>.manifest` or `<name>\<name>.manifest`).
  `tt_load_library` asks `tt_sxs_find_dll` before its ordinary search, with the importing
  module's own manifest first, then the thread's active context, then the program's; only the
  `<file>` names of a resolved assembly's manifest are redirected, and without a manifest the
  name is searched as always. `FindActCtxSectionString` answers
  for the DLL redirection section, which Microsoft's msvcr80/msvcr90 check when they initialise
  (R6034 otherwise). A process has one module per name: two versions of an assembly side by side
  are not supported. The assemblies come from `msi.dll`'s `MsiPublishAssemblies` ([registry.md](registry.md)) or from
  the program's own directory.
