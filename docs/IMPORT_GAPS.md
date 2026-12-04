# Import gaps: what real programs import that Titania does not resolve

## Census of 2026-12-03 (D1, `gen/import_gaps.py` on e20ca8a1)

Re-run of the whole census (`gen/import_gaps.py`, x64 and i386 runtimes, `titania --resolve` in
bwrap). Corpus: **775 PE files with imports (614 x64, 161 x86) of 19 programs**: the 10 unpacked from
`titania-games/corpus/dl` plus the VC++ redistributable DLLs, Godot, .NET, Heaven, Superposition,
Steam (the unpacked client), 4Classic (installed client + its setup), the Battle.net and GIMP 3.2
setups (Battle.net's installed client was not on this machine, which is most of the 25 files fewer than
on 12-01).

**390 gaps: 253 missing, 137 argument-ignoring stubs**; 95 of the missing are the D3D12 Agility SDK's
`ext-ms-win-dx-d3dkmt-dxcore-*` sets (4Classic's D3D12Core.dll, replaced by VKD3D-Proton), so
**295 without them: 158 missing, 137 stubs** (12-01: 275 missing, 156 stubs after round 83).

| DLL | missing | stubs | most programs importing one |
|---|---:|---:|---:|
| user32 | 6 | 25 | 10 (GetKeyboardLayout, MessageBeep, AllowSetForegroundWindow, NotifyWinEvent) |
| kernel32 | 8 | 13 | 6 (DeleteProcThreadAttributeList, HeapSetInformation, FlushInstructionCache; debug API missing) |
| advapi32 | 3 | 13 | 7 (event log Register/DeregisterEventSource, ETW EventWrite/EventUnregister) |
| ole32 | 16 | 4 | 3 (structured storage and monikers done) |
| uxtheme | 2 | 10 | 5 |
| shell32 | 4 | 5 | 8 (Shell_NotifyIconW, SHChangeNotify, SHAppBarMessage) |
| gdi32 | 0 | 8 | 6 (printing: done, topic 160; SetDeviceGammaRamp) |
| winspool, comdlg32 | 8, 4 | 0 | 5 (EnumPrintersW, GetPrinterW, DeviceCapabilitiesW, PrintDlgExW: done, topic 160) |
| wldap32, mpr, setupapi, winscard | 17, 9, 9, 7 | 0 | 1-2 |
| esent, comctl32, uiautomationcore, api-ms-win-crt-*, dwmapi | 0-3 | 4-9 | 3-6 |
| ntdll | 1 | 0 | 1 |

Against the 12-01 ranking below: row 1 (HeapDestroy, HeapLock/HeapUnlock) is done and row 2 is down
to MessageBeep (9 programs) and NotifyWinEvent/UnhookWinEvent (6/2), all stubs; `SetWindowRgn`/
`GetWindowRgn(Box)`, `SetLayeredWindowAttributes`, `CryptProtectMemory`, `ImpersonateSelf` and
`SetFileSecurityW` resolve to real implementations. Rows 3-12 are still gaps.

## Census of 2026-12-01 (round 83, `gen/import_gaps.py`)

`gen/import_gaps.py [-o OUT] LABEL=DIR ...` does the whole census in one run: it parses every PE of the
corpora statically (imports and delay imports, x86 and x64), asks `build/titania --resolve` or
`build32/titania --resolve` by bitness, marks resolved exports whose body ignores all arguments
(`gen/stub_scan.py`) as stubs, drops imports of DLLs the program ships itself and of natively
replaced DLLs (VC++ runtime, MFC, D3D through DXVK/VKD3D-Proton, D3DX/XACT, .NET, MSXML), and
weights every gap by distinct programs and binaries (`gaps.tsv`, `summary.txt`). Corpus: 800 PE
files with imports (638 x64, 162 x86) of 18 programs: 7-Zip, Chromium, Notepad++, paint.net, Python,
SuperTuxKart, SumatraPDF, Chop Chop, Unity Hub, VLC (unpacked from `titania-games/corpus/dl`), the VC++
redistributable DLLs, Godot, .NET, Heaven, Superposition, Steam, Battle.net, 4Classic and the
4Classic/Battle.net/GIMP installers. (GIMP 3.2's Inno Setup 6.7 installer cannot be unpacked by
innoextract; its files are not in this census.)

**475 gaps before the round, 431 after** (missing 312 -> 275, argument-ignoring stubs 163 -> 156;
`ext-ms-win-dx-d3dkmt-dxcore` (89, the D3D12 Agility SDK's D3D12Core.dll in 4Classic, replaced by
VKD3D-Proton) not counted below).

| DLL | missing before -> after | stubs before -> after | done this round |
|---|---:|---:|---|
| ntdll | 7 -> 1 | 0 | RtlIpv6AddressToString(Ex)A/W, RtlAcquirePrivilege/RtlReleasePrivilege, DbgPrompt, x86 `_allmul` `_alldiv` `_allrem` `_aulldiv` `_aullrem` `_alldvrm` `_aulldvrm` `_allshl` `_allshr` `_aullshr` |
| kernel32 | 18 -> 13 | 25 -> 21 | GetDriveTypeA/W (was DRIVE_FIXED for everything) + GetLogicalDrives (dosdevices), SetConsoleCtrlHandler (was a no-op) + GenerateConsoleCtrlEvent, UnhandledExceptionFilter (ignored the top-level filter), FindFirstStreamW/FindNextStreamW, GetCurrentConsoleFont(Ex), GetConsoleFontSize, GetConsoleDisplayMode, FatalAppExitA/W, IsApiSetImplemented, QuirkIsEnabled, WerRegister/UnregisterCustomMetadata |
| user32 | 14 -> 7 | 32 | CloseWindow, DragDetect, SetDoubleClickTime, SetLastErrorEx, OpenDesktopA, EnumDesktopWindows, ShutdownBlockReasonCreate/Destroy/Query; SM_CXDRAG/SM_CYDRAG were 0 |
| ole32 / combase | 16 -> 16, WinRT sets 15 -> 1 | 6 -> 4 | CreateILockBytesOnHGlobal, GetHGlobalFromILockBytes; RoOriginateError(W), RoTransformError(W), Set/GetRestrictedErrorInfo, RoRegister/RevokeActivationFactories, RoGetApartmentIdentifier, Ro(Un)RegisterForApartmentShutdown, WindowsStringHasEmbeddedNull |
| dnsapi | 2 -> 0 | 0 | DnsQuery_W/_A/_UTF8, DnsFree, DnsRecordListFree (dnsapi exported nothing) |
| msimg32 | 1 -> 0 | 0 | GradientFill (also gdi32 GdiGradientFill) |
| advapi32, shell32 | 4 -> 3, 5 -> 4 | | GetExplicitEntriesFromAclA, SHCreateDirectory (#165) |

### Ranked open base-layer gaps (programs importing)

| # | gap | programs | notes / suggested topic |
|---:|---|---:|---|
| 1 | kernel32 HeapDestroy keeps the heap (12), HeapLock/HeapUnlock no-ops (3) | 12 | heap internals (ntdll/kernel32 owner) |
| 2 | user32 SetWindowRgn/GetWindowRgn(Box) (9/5), SetLayeredWindowAttributes (8), MessageBeep (10) (NotifyWinEvent/SetWinEventHook/UnhookWinEvent: done, topic 148) | 9 | window regions as Wayland input/opaque regions + alpha (wp_alpha_modifier_v1): a user32 topic |
| 3 | shell32 Shell_NotifyIconGetRect, SHAppBarMessage, SHChangeNotify (7), SHAddToRecentDocs (4) | 9 | Shell_NotifyIconW/A done (StatusNotifierItem, topic 148); GetRect: the protocol has no icon position |
| 4 | advapi32 ETW EventWrite/EventSetInformation/TraceEvent... (6) (classic event log: done, $PREFIX/eventlog/<log>.evt in Windows' .evt layout, src/eventlog.cpp, topic 148) | 6 | ETW consumer API: separate topic |
| 5 | gdi32 printing: StartPage/EndPage/EndDoc/AbortDoc/SetAbortProc (7), winspool EnumPrintersW/GetPrinterW/DeviceCapabilitiesW (6), comdlg32 PrintDlgExW (5) | 7 | done (topic 160: print to PDF + CUPS, src/winspool.cpp) |
| 6 | kernel32 debug API: DebugActiveProcess(Stop), WaitForDebugEvent, ContinueDebugEvent; ntdll NtGetNextThread | 3 | needs a debug-event channel between processes: separate topic (ntdll/kernel32 owner) |
| 7 | ole32 structured storage, monikers, OleCreate*/OleLoad/OleSave | 4 | done (src/cfb.cpp, ole32_storage/propset/moniker/oleobj.cpp) |
| 8 | setupapi driver installation (SetupDiBuildDriverInfoList, SetupDiCallClassInstaller, ...) | 2 | no drivers to install; honest errors would do |
| 9 | iphlpapi GetIpNetEntry2/ResolveIpNetEntry2 (neighbour table), IpReleaseAddress/IpRenewAddress | 3 | netlink; Winsock/network owner |
| 10 | kernel32 PssCaptureSnapshot family (Python), thread-pool I/O (Create/Start/Cancel/CloseThreadpoolIo: Unity Hub), DeleteVolumeMountPointW, SetSystemPowerState | 1-2 | thread-pool I/O sits on the completion ports |
| 11 | oleaut32 GetRecordInfoFromTypeInfo (#323), OleCreateFontIndirect (#420), OleCreatePictureIndirect, OleCreatePropertyFrame, type libraries (LoadTypeLib fails, RegisterTypeLib does nothing) | 2-4 | type library loader: separate topic |
| 12 | user32 touch/gestures (GetGestureInfo, GetTouchInputInfo, SetGestureConfig), SetDisplayConfig, DdeFreeDataHandle | 1-3 | |

Owned elsewhere: CharToOemA, IsDBCSLeadByte(Ex), GetUserGeoID, SetConsoleCP/OutputCP (code pages);
FlashWindowEx (user32 round 2, in flight); ws2_32 inet_ntop prints IPv6 with glibc's rules, not
RtlIpv6AddressToString's (ISATAP and IPv4-compatible forms differ: Winsock owner); user32 coalesces
*posted* WM_MOUSEMOVE messages (queue_post), Windows only coalesces mouse input (user32 owner).


Census of 2026-11-30 (`gen/import_census.py` per binary + `build/titania --resolve` /
`build32/titania --resolve` by PE bitness). Corpus: 3,086 distinct PE files (46,886 distinct
`dll!function` imports): the gen/corpus.sh apps (Python 3.14, 7-Zip, Notepad++, SumatraPDF,
paint.net, VLC, Chromium, SuperTuxKart, Chop Chop, Unity Hub, Godot, .NET runtime + tests,
Unigine Heaven/Superposition), 4Classic (launcher, TClient, MFC/OLE DLLs), Battle.net (installed +
`Battle.net-Setup.exe`), GIMP 3 (installed + setup), `4Classic Setup.exe`, Steam (bootstrapper +
the unpacked client packages: steamui, steamclient(64), tier0/vstdlib, libcef, steamwebhelper,
GameOverlayRenderer), the VC++ redist DLLs in system32/SysWOW64, DXVK and VKD3D-Proton.

Only imports of DLLs Titania serves as builtins (`builtins[]` in src/loader_builtin.cpp) and API sets
count as gaps; imports of DLLs the program ships itself are not gaps.

**Headline: 665 unresolved builtin-DLL imports** (base layer 288 + CRT API sets 70), and 296
exports that ignore every argument (stubs or canned results; `gen/stub_scan.py`: a `tt_*`
function whose body is only `(void)arg;` + `return const;`).

**After round 36: 543 unresolved** (on a7ef7b4, with 27/28/31/33/34 in) (CRT sets 70 -> 20, ole32 43 -> 16, kernel32 38 -> 30, gdi32
20 -> 4, oleaut32 12 -> 4), 295 argument-ignoring exports; the tables below are the census before
the round, the "status" column says what this round did. Fakes replaced on the way: PlayEnhMetaFile
/ CloseEnhMetaFile (nothing recorded or played),
GetTimeZoneInformation (no DST rules), SHGetFileInfoW (returned 0), ExtractIcon
(stock icon), GetKeyNameTextW ("Key N"), SendNotifyMessage (waited), IStream::Clone (copied).

## Unresolved imports per DLL (base layer)

| DLL | missing | importing binaries | notes |
|---|---:|---:|---|
| kernel32 | 38 | 63 | serial ports (7), debug API (4), GetEnvironmentStrings (14 bins), PSS snapshots, Beep |
| advapi32 | 35 | 37 | ETW consumer (OpenTrace/ProcessTrace...), registry hives (owner 28), CryptSetProvParam/CryptSignHashA |
| crypt32 | 23 | 29 | CertFindChainInStore, CRL enumeration, CryptAcquireCertificatePrivateKey, signature verification |
| api-ms-win-crt-* | 70 | 21 | `_flushall`, float math (atanhf, acoshf...), conio, `_o_*` private set (Steam) |
| ole32 | 43 | 14 | OLE clipboard, menu descriptors, OleReg*, advise holders, monikers, structured storage |
| user32 | 20 | 14 | gestures/touch, EnumDesktopWindows, OpenDesktopA, DdeFreeDataHandle |
| shell32 | 10 | 12 | Shell_NotifyIconGetRect/A, SHGetImageList, #165 SHCreateDirectory |
| shlwapi | 6 | 11 | SHDeleteKeyA (owner 28), AssocCreate, UrlCanonicalizeW, UrlIsW |
| gdi32 | 20 | 10 | metafile family (also Wine's gdiplus.dll), SetMapperFlags, LineDDA, ResizePalette |
| ntdll | 11 | 10 | NtGetNextThread, RtlAcquirePrivilege, RtlRunOnceExecuteOnce, `_allshl`/`_aullshr` (i386) |
| oleaut32 | 12 | 8 | ordinals #94 #104 #113 #114 #197 #228 #232 (VarXxxFromStr/Cy/Dec), #323, #420 OleCreateFontIndirect |
| dbghelp | 54 | 6 | GIMP's crash handler (drmingw) imports the whole legacy Sym* set |
| winrt api sets | 10 | 4 | RoOriginateError, RoRegisterActivationFactories, ... |
| setupapi | 11 | 3 | driver installation (SetupDi*DriverInfo*, SetupCopyOEMInfW) |
| secur32 | 3 | 3 | QuerySecurityContextToken, SetCredentialsAttributesW |
| wininet | 1 | 6 | GetUrlCacheEntryInfoExW |
| bcrypt | 1 | 1 | BCryptKeyDerivation |

Other builtin DLLs (by binaries): imm32 7 functions / 19 binaries (ImmGetCandidateListW 12; done in topic 231),
winspool 14/15 (EnumPrintersW, GetPrinterW, DeviceCapabilitiesW, #203), comdlg32 4/11
(PrintDlgExW), ncrypt 13/10, propsys 6/10, wintrust 9/10 (CryptCATAdmin*, WTHelper*), urlmon 3/9 (FindMimeFromData done in topic 231),
dnsapi 3/7, mfplat 7/7 + mf 2/7 (DXGI device manager, device sources), mpr 9/6, msimg32
GradientFill 1/6, iphlpapi 8/6, winmm 13/4, usp10 7/4, cfgmgr32 1/5.

gdiplus (topics 230, 239): Wine's/Proton's PE gdiplus.dll first when one is installed, else Titania's builtin
(`src/gdiplus*.cpp`: images through WIC, LockBits, codecs and saving, Graphics on HDC/HWND/bitmap, solid and
linear brushes, pens with dash styles, custom dash arrays, dash offset and dash caps, rectangles/ellipses/polygons/
lines, DrawImage, DrawString/MeasureString, matrices; paths: GdipCreatePath(2), every Add* except AddPathString,
figures, markers, reverse, transform, flatten, widen, bounds, hit tests, Fill/DrawPath; arcs, pies, Beziers, cardinal
curves; regions: rect/path/HRGN, all CombineModes, scans, bounds, HRGN out, transforms, IsVisible/IsEmpty/IsEqual,
FillRegion; clipping: SetClipRect/Path/Region/Hrgn/Graphics with every CombineMode, rotated clips, GetClip(Bounds),
GetVisibleClipBounds, IsClipEmpty, IsVisibleClipEmpty, TranslateClip, IsVisiblePoint/Rect); `TITANIA_GDIPLUS=builtin`
forces the builtin. Its other exports return NotImplemented. Before the default flips to the builtin
(System.Drawing/WinForms need most of this): AddPathString, path iterators, GetRegionData/CreateRegionRgnData; hatch,
texture and path-gradient brushes, line-brush blends; pen caps, line joins, pen transforms, compound pens; text:
rotated text, DrawDriverString, MeasureCharacterRanges, installed/private font collections, family metrics
(GetEmHeight, GetCellAscent/Descent, GetLineSpacing); images: property items (EXIF, GIF frame delays), GIF frame
composition, ImageRotateFlip, GetThumbnail, SaveAdd, GIF/TIFF encoders, 48/64 bpp, CMYK,
ImageAttributes beyond the colour matrix; metafiles (EMF/WMF); GdipTransformPoints and the GDI+ 1.1 effects.

DLLs not served at all that corpus binaries import: mscoree (managed assemblies only), winusb, bthprops.cpl,
ndfapi, fontsub, tbs, msdmo, imagehlp (steamclient),
bluetoothapis, mantle32/64 (GameOverlayRenderer, delay-loaded).
mmdevapi (`ActivateAudioInterfaceAsync`) is a builtin. quartz and qedit (DirectShow) are builtins since G6; amstream is not served yet (needs ddraw).
VMR-9 renderless on a Direct3D 9 device created without D3DCREATE_MULTITHREADED (Windows requires the
flag) uploads frames from the streaming thread unsynchronised with the game's rendering under DXVK (logged once).

## Ranked base-layer gaps (binaries importing, apps)

| # | family | functions | bins | apps | owner |
|---:|---|---|---:|---|---|
| 1 | kernel32 environment | GetEnvironmentStrings | 14 | GIMP, Steam | done |
| 2 | crypt32 chains/CRLs/keys | CertFindChainInStore, CertEnumCRLsInStore, CertFreeCRLContext, CryptAcquireCertificatePrivateKey, CryptVerifyCertificateSignatureEx, CertGetIssuerCertificateFromStore, CertAddCertificateLinkToStore, CertSaveStore, CryptHashPublicKeyInfo, CryptImportPublicKeyInfo(Ex2), CertNameToStrA, CertStrToNameA, CryptMemFree, CertFreeCTLContext | 10 | 4Classic, Battle.net, Chromium, GIMP, Unity Hub, Steam, Python, VLC | next round |
| 3 | ole32 OLE clipboard | OleSetClipboard, OleGetClipboard, OleFlushClipboard, OleIsCurrentClipboard | 8 | 4Classic, Battle.net, VLC, Heaven | done |
| 4 | CRT | `_flushall`, atanhf/acoshf/asinhf/log1pf/ilogbf/nextafterf..., `_wcserror_s`, `_aligned_offset_malloc`, conio, `_o_*` | 10 | GIMP, Unity Hub, .NET, paint.net, Steam | done except `_flushall`, `_popen` (stdio/pipes: 27) |
| 5 | advapi32 legacy CryptoAPI | CryptSetProvParam, CryptSignHashA | 7 | GIMP, VLC | next round |
| 6 | kernel32 serial ports | ClearCommError, EscapeCommFunction, GetCommModemStatus, GetCommState, PurgeComm, SetCommState, SetCommTimeouts | 7 | Chromium/CEF (Battle.net, Unity Hub, Steam) | next round |
| 7 | kernel32 debug API | DebugActiveProcess(Stop), WaitForDebugEvent, ContinueDebugEvent | 6 | .NET, paint.net, Unity Hub, Steam | open |
| 8 | kernel32 console | GenerateConsoleCtrlEvent, GetConsoleDisplayMode, GetCurrentConsoleFont | 6 | GIMP, Python, CEF | open |
| 9 | wininet cache | GetUrlCacheEntryInfoExW | 6 | CEF | open |
| 10 | advapi32 ETW consumers | StartTrace, ControlTrace, OpenTrace, ProcessTrace, CloseTrace, EnableTrace, TraceMessage, TraceSetInformation | 5 | CEF, paint.net, Steam | open |
| 11 | kernel32 misc | Beep, GetFirmwareType, IsValidLanguageGroup, EnumCalendarInfoW, GetTimeZoneInformationForYear, EnumResourceLanguagesA, GetProcessIoCounters, SetSystemPowerState | 5 | GIMP, Python, CEF, 4Classic, Heaven | done (EnumCalendarInfo etc.; SetSystemPowerState open) |
| 12 | gdi32 metafiles | CreateMetaFileA/W, CloseMetaFile, PlayMetaFile(Record), EnumMetaFile, CopyMetaFileA, DeleteMetaFile, Get/SetMetaFileBits(Ex), GetWinMetaFileBits, SetWinMetaFileBits, CopyEnhMetaFileW, GetEnhMetaFileDescriptionW, GetEnhMetaFilePaletteEntries, GetEnhMetaFileW, GetMetaFileW | 3 (+ gdiplus) | 4Classic, GIMP, VLC, Wine gdiplus | done (text recording: owner 31) |
| 13 | ole32 OLE in-place / registry | OleCreateMenuDescriptor, OleDestroyMenuDescriptor, OleSetMenuDescriptor, IsAccelerator, OleTranslateAccelerator, OleRegGetUserType, OleRegEnumVerbs, OleRegGetMiscStatus, CreateDataAdviseHolder, CreateOleAdviseHolder, OleRun, OleIsRunning, OleSetContainedObject, CoTreatAsClass, IsEqualGUID, StringFromIID | 3 | 4Classic (MFC), VLC, Notepad++ | done |
| 14 | oleaut32 ordinals | #94 #104 #113 #114 #197 #228 #232, #420 OleCreateFontIndirect, #323 GetRecordInfoFromTypeInfo, OleTranslateColor, OleCreatePictureIndirect | 3 | 4Classic, .NET, VLC | done except #323, #420 OleCreateFontIndirect, OleCreatePictureIndirect |
| 15 | ole32 structured storage + monikers | StgCreateDocfile, StgOpenStorage(OnILockBytes), StgIsStorageFile, ReadClassStg/WriteClassStg, Read/WriteFmtUserTypeStg, SetConvertStg, CreateILockBytesOnHGlobal (E_NOTIMPL today), CreateItemMoniker, CreateFileMoniker, CreateGenericComposite, OleCreate*, OleLoad, OleSave | 3 | 4Classic (MFC COleDocument) | done (OleCreateLink* open) |
| 16 | setupapi drivers | SetupDiBuildDriverInfoList, SetupDiCallClassInstaller, SetupDiCreateDeviceInfoW, ... | 3 | CEF, Steam | open |
| 17 | user32 touch/gestures | GetGestureInfo, CloseGestureInfoHandle, SetGestureConfig, GetTouchInputInfo, IsTouchWindow, UnregisterTouchWindow, PhysicalToLogicalPoint(ForPerMonitorDPI) | 3 | 4Classic, Battle.net, GIMP, Godot | open |
| 18 | shell32 notify icon | Shell_NotifyIconGetRect, Shell_NotifyIconA | 3 | Battle.net, Godot, Unity Hub, Steam | Shell_NotifyIconW/A done (StatusNotifierItem); GetRect open |
| 19 | winrt api sets | RoOriginateError, Ro(Un)RegisterActivationFactories, RoRegisterForApartmentShutdown, Get/SetRestrictedErrorInfo, WindowsStringHasEmbeddedNull | 4 | msvc runtime, Battle.net, Steam | open |
| 20 | dbghelp legacy Sym* | 54 functions | 1-2 | GIMP (drmingw) | open |

## Also done this round (not in the top table)

SendNotifyMessage/SendMessageCallback (no waiting, FIFO sent-message queue), GetKeyNameTextW
(Windows names per layout), StrFormatByteSize/KBSize families (exact digits, locale separators,
StrFormatByteSizeA DWORD fix), OleTranslateColor, LineDDA, ResizePalette, SetMapperFlags.

Since the census (N3, .NET 6-10): a builtin `activeds.dll` (ADs memory/string helpers, ADsSetLastError/
ADsGetLastError, ADsEncodeBinaryData, ADsBuildVarArray*, ADsBuild/Free/EnumerateNext enumerators,
ADsOpenObject/ADsGetObject through registered providers: the WiX 4 util custom action imports it), gdi32
`GdiEntry13` (DdQueryDisplaySettingsUniqueness, WPF's renderer).
Open (review 135 F7): on x64 the icu.dll functions that take callbacks (ucnv_setToUCallBack, u_enumCharTypes,
ubidi_setClassCallback, utrace_setFunctions, u_setMemoryFunctions) pass the program's ms_abi callbacks to SysV ICU
unwrapped; .NET does not use them.

## Ranked list for the next rounds

1. crypt32 chains/CRLs/private keys + advapi32 CryptSetProvParam/CryptSignHashA (rows 2, 5)
2. kernel32 serial ports (row 6): termios on COM devices
3. ~~ole32 structured storage + monikers + OleCreate*/OleLoad/OleSave (row 15)~~ done
4. advapi32 ETW consumers (row 10), kernel32 debug API (row 7), console bits (row 8)
5. user32 touch/gestures (row 17), shell32 notify icon (row 18, StatusNotifierItem), SHGetImageList (IImageList)
6. oleaut32 OleCreateFontIndirect (IFont/IFontDisp), OleCreatePictureIndirect, GetRecordInfoFromTypeInfo; oledlg OleUIBusyA (#8)
7. winrt API sets (row 19), setupapi drivers (row 16), dbghelp legacy Sym* (row 20), wininet cache
8. other DLLs: imm32 candidate lists, winspool/comdlg32 printing, ncrypt keys, wintrust catalogs, propsys, mfplat DXGI manager

## Gaps in areas owned by other tasks (not touched here)

| owner | gaps |
|---|---|
| 27 files/pipes | `_flushall`; CreateFile ignores FILE_ATTRIBUTE_READONLY on creation; SetFileValidData (5 bins), CopyFile2 (4), GetFinalPathNameByHandleA, ReOpenFile, FindFirstStreamW, DeleteVolumeMountPointW, NtCreateNamedPipeFile, Create/Start/Cancel/CloseThreadpoolIo, CRT `_popen`/`_pclose`/`_wcreat`/`_wfreopen`/`_wsopen_dispatch`/`_fflush_nolock` |
| 28 registry/shreg | RegLoadKeyW (5), RegSaveKeyW (4), RegConnectRegistryW (4), RegUnLoadKeyW, RegReplaceKeyW, RegRestoreKeyW, RegLoadMUIStringW, RegQueryMultipleValuesW, RegDisableReflectionKey, SHDeleteKeyA (5) |
| 31 fonts | metafile text: TextOut/ExtTextOut on metafile DCs must call the recorder (src/metafile.cpp, tt_mf_*; EMR_EXTTEXTOUTW / META_EXTTEXTOUT); GetOutlineTextMetricsA, RemoveFontResourceA, GetCharacterPlacementA, TranslateCharsetInfo (Wine mlang), usp10 ScriptItemize/ScriptShape/ScriptFreeCache, fontsub |
| 34 sockets | iphlpapi GetIfEntry/GetIpNetEntry2/ResolveIpNetEntry2/Get/SetCurrentThreadCompartmentId, dnsapi DnsQuery_W/DnsFree, sensapi IsNetworkAlive, netapi32 NetShareEnum |

## Stubs and canned results among resolved exports

Regenerated on 2026-12-02 from `gen/stub_scan.py -v` (static source scan; the program census
above was not re-run): 315 `tt_*` exports ignore all their arguments. The ones that can hide bugs
the way 4Classic's CryptDeriveKey did (claim success, do nothing):

| file | functions |
|---|---|
| src/gdi.cpp | StartPage/EndPage/EndDoc/AbortDoc (-1), Escape, SetDeviceGammaRamp, SetColorAdjustment |
| src/user32.cpp, user32_ext.cpp | BringWindowToTop, WaitForInputIdle, Dde* client (DdeConnect fails), GetGuiResources |
| src/misc.cpp | DwmSetWindowAttribute/DwmExtendFrameIntoClientArea (S_OK) |
| src/oleaut32.cpp | LoadTypeLib (always TYPE_E_CANTLOADLIBRARY), RegisterTypeLib (S_OK, nothing stored), CreateStdDispatch (E_NOTIMPL) |
| src/hresult_stubs.cpp | SHGetPropertyStoreForWindow |
| src/msvcrt_mbcs.cpp | `isleadbyte` (0 for every code page) |
| src/optional_dlls.cpp | esent Jet* (JET_errFeatureNotAvailable), DXVA2CreateVideoService |

Real implementations since the previous table: CryptProtectMemory/CryptUnprotectMemory,
NCryptOpenStorageProvider/NCryptOpenKey, CryptGetUserKey, SetFileSecurityW,
SetKernelObjectSecurity, ImpersonateSelf/LoggedOnUser/NamedPipeClient/AnonymousToken,
SetThreadToken, GetSystemPaletteEntries, HeapDestroy, IsDBCSLeadByte(Ex), SetConsoleCP/OutputCP,
GetSystemFirmwareTable, SetLayeredWindowAttributes, FlashWindow(Ex), GetWindowRgn/GetWindowRgnBox,
SetWindowRgn, RegisterActiveObject, CreateILockBytesOnHGlobal,
GetHGlobalFromILockBytes, `_ismbblead`, `_controlfp`.

Honest failures waiting for a planned topic:

- NtSetInformationProcess(ProcessInstrumentationCallback, 40) returns STATUS_NOT_SUPPORTED for the
  current process (another one without SeDebugPrivilege: STATUS_PRIVILEGE_NOT_HELD, as on Windows).
  Windows 10+ and Proton accept it and call the callback on every return to user mode (r10 = the
  return address, the TEB's InstrumentationCallbackPreviousPc/Sp set). Accepting it without calling
  the callback would hide Titania's system calls from anti-cheat that watches them, so it stays a
  failure until the real implementation: invoke the callback at Titania's syscall returns, exception
  dispatch, APC delivery and user callbacks with that state.

## Other findings

- Steam: on a base without the file-layer work (27) the bootstrapper downloaded every client
  package and then failed with `Error: Failed to save manifest` (`package/steam_client_win32` left
  at 0 bytes, nothing extracted). With 27 it saves the manifest and logs `Extracting package...`;
  the client files are unpacked (re-checked on a7ef7b4).
