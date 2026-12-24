# What real programs import

A function that a real program imports matters more than one that only stands on Windows' export list
([missing/](missing/README.md)). `gen/import_gaps.py` finds these gaps:

```sh
make && make all32                                                       # the census asks both runtimes
gen/import_gaps.py -o OUT "Program A"=/path/to/a "Program B"=/path/to/b
```

It reads the imports and delay imports of every PE file below the directories (nothing is started) and asks
`titania --resolve` which ones a builtin serves. `OUT/gaps.tsv` lists the gaps, those of the most programs first:

- *missing*: no builtin has the function. A missing import ends the program at its start, a missing delay import at the first
  call (Chromium-based programs: breakpoint `0x80000003`).
- *stub*: the function ignores all its arguments (`gen/stub_scan.py`). That can be right (Windows has stubs too) or a fake.

`gen/import_census.py DIR... | cut -f2 | build/titania --resolve` is the quick form for one program.

The last whole census was on 2026-12-03 (775 PE files of 19 programs). Its missing functions exist by now. No newer one was
recorded; run it again with other programs before you plan work from it.

## Known differences

- **32-bit programs: `NtSetInformationProcess(ProcessInstrumentationCallback)`** works for the caller itself (system calls only:
  exceptions, APCs and new threads do not go through the callback, Windows' answer there is not recorded). For another process it
  returns `STATUS_NOT_SUPPORTED` (without `SeDebugPrivilege`: `STATUS_PRIVILEGE_NOT_HELD`) and success for none. 64-bit
  programs: `src/instrcb.cpp`; it is not called for `KiUserCallbackDispatcher`, because user32 makes no win32k system calls here, nor for Win32 functions, whose ntdll calls
  are direct calls inside the runtime.
- **VMR-9 renderless on a Direct3D 9 device without `D3DCREATE_MULTITHREADED`**: Windows requires the flag. DXVK does not lock
  such a device, so the frames uploaded by the streaming thread race the game's drawing (logged once).
- **gdiplus**: `GdipWindingModeOutline` does not merge overlapping areas into one outline; `GdipPlayTSClientRecord` answers
  `NotImplemented`.
