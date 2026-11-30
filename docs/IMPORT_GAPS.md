# Import gaps: what real programs import that Titania does not resolve

Census of 2026-11-30 (`gen/import_census.py` per binary + `build/titania --resolve` /
`build32/titania --resolve` by PE bitness). Corpus: 3,086 distinct PE files (46,886 distinct
`dll!function` imports): the gen/corpus.sh apps (Python 3.14, 7-Zip, Notepad++, SumatraPDF,
paint.net, VLC, Chromium, SuperTuxKart, Chop Chop, Unity Hub, Godot, .NET runtime + tests,
Unigine Heaven/Superposition), 4Classic (launcher, TClient, MFC/OLE DLLs), Battle.net (installed +
`Battle.net-Setup.exe`), GIMP 3 (installed + setup), `4Classic Setup.exe`, Steam (bootstrapper +
the unpacked client packages: steamui, steamclient(64), tier0/vstdlib, libcef, steamwebhelper,
GameOverlayRenderer), the VC++ redist DLLs in system32/SysWOW64, DXVK and VKD3D-Proton.

Only imports of DLLs Titania serves as builtins (`builtins[]` in src/loader.cpp) and API sets
count as gaps; imports of DLLs the program ships itself are not gaps.

**Headline: 665 unresolved builtin-DLL imports** (base layer 288 + CRT API sets 70), and 296
exports that ignore every argument (stubs or canned results; `gen/stub_scan.py`: a `tt_*`
function whose body is only `(void)arg;` + `return const;`).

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

Other builtin DLLs (by binaries): imm32 7 functions / 19 binaries (ImmGetCandidateListW 12),
winspool 14/15 (EnumPrintersW, GetPrinterW, DeviceCapabilitiesW, #203), comdlg32 4/11
(PrintDlgExW), ncrypt 13/10, propsys 6/10, wintrust 9/10 (CryptCATAdmin*, WTHelper*), urlmon 3/9,
dnsapi 3/7, mfplat 7/7 + mf 2/7 (DXGI device manager, device sources), mpr 9/6, msimg32
GradientFill 1/6, iphlpapi 8/6, winmm 13/4, usp10 7/4, cfgmgr32 1/5.

DLLs not served at all that corpus binaries import: gdiplus (from Wine's PE build when present;
it needs gdi32's metafile functions), mscoree (managed assemblies only), winusb, bthprops.cpl,
ndfapi, mmdevapi (`ActivateAudioInterfaceAsync`), fontsub, tbs, msdmo, imagehlp (steamclient),
bluetoothapis, mantle32/64 (GameOverlayRenderer, delay-loaded).

## Ranked base-layer gaps (binaries importing, apps)

| # | family | functions | bins | apps | owner |
|---:|---|---|---:|---|---|
| 1 | kernel32 environment | GetEnvironmentStrings | 14 | GIMP, Steam | this round |
| 2 | crypt32 chains/CRLs/keys | CertFindChainInStore, CertEnumCRLsInStore, CertFreeCRLContext, CryptAcquireCertificatePrivateKey, CryptVerifyCertificateSignatureEx, CertGetIssuerCertificateFromStore, CertAddCertificateLinkToStore, CertSaveStore, CryptHashPublicKeyInfo, CryptImportPublicKeyInfo(Ex2), CertNameToStrA, CertStrToNameA, CryptMemFree, CertFreeCTLContext | 10 | 4Classic, Battle.net, Chromium, GIMP, Unity Hub, Steam, Python, VLC | this round |
| 3 | ole32 OLE clipboard | OleSetClipboard, OleGetClipboard, OleFlushClipboard, OleIsCurrentClipboard | 8 | 4Classic, Battle.net, VLC, Heaven | this round |
| 4 | CRT | `_flushall`, atanhf/acoshf/asinhf/log1pf/ilogbf/nextafterf..., `_wcserror_s`, `_aligned_offset_malloc`, conio, `_o_*` | 10 | GIMP, Unity Hub, .NET, paint.net, Steam | this round (stdio/popen: 27) |
| 5 | advapi32 legacy CryptoAPI | CryptSetProvParam, CryptSignHashA | 7 | GIMP, VLC | this round |
| 6 | kernel32 serial ports | ClearCommError, EscapeCommFunction, GetCommModemStatus, GetCommState, PurgeComm, SetCommState, SetCommTimeouts | 7 | Chromium/CEF (Battle.net, Unity Hub, Steam) | this round |
| 7 | kernel32 debug API | DebugActiveProcess(Stop), WaitForDebugEvent, ContinueDebugEvent | 6 | .NET, paint.net, Unity Hub, Steam | open |
| 8 | kernel32 console | GenerateConsoleCtrlEvent, GetConsoleDisplayMode, GetCurrentConsoleFont | 6 | GIMP, Python, CEF | open |
| 9 | wininet cache | GetUrlCacheEntryInfoExW | 6 | CEF | open |
| 10 | advapi32 ETW consumers | StartTrace, ControlTrace, OpenTrace, ProcessTrace, CloseTrace, EnableTrace, TraceMessage, TraceSetInformation | 5 | CEF, paint.net, Steam | open |
| 11 | kernel32 misc | Beep, GetFirmwareType, IsValidLanguageGroup, EnumCalendarInfoW, GetTimeZoneInformationForYear, EnumResourceLanguagesA, GetProcessIoCounters, SetSystemPowerState | 5 | GIMP, Python, CEF, 4Classic, Heaven | this round |
| 12 | gdi32 metafiles | CreateMetaFileA/W, CloseMetaFile, PlayMetaFile(Record), EnumMetaFile, CopyMetaFileA, DeleteMetaFile, Get/SetMetaFileBits(Ex), GetWinMetaFileBits, SetWinMetaFileBits, CopyEnhMetaFileW, GetEnhMetaFileDescriptionW, GetEnhMetaFilePaletteEntries, GetEnhMetaFileW, GetMetaFileW | 3 (+ gdiplus) | 4Classic, GIMP, VLC, Wine gdiplus | this round |
| 13 | ole32 OLE in-place / registry | OleCreateMenuDescriptor, OleDestroyMenuDescriptor, OleSetMenuDescriptor, IsAccelerator, OleTranslateAccelerator, OleRegGetUserType, OleRegEnumVerbs, OleRegGetMiscStatus, CreateDataAdviseHolder, CreateOleAdviseHolder, OleRun, OleIsRunning, OleSetContainedObject, CoTreatAsClass, IsEqualGUID, StringFromIID | 3 | 4Classic (MFC), VLC, Notepad++ | this round |
| 14 | oleaut32 ordinals | #94 #104 #113 #114 #197 #228 #232, #420 OleCreateFontIndirect, #323 GetRecordInfoFromTypeInfo, OleTranslateColor, OleCreatePictureIndirect | 3 | 4Classic, .NET, VLC | this round |
| 15 | ole32 structured storage + monikers | StgCreateDocfile, StgOpenStorage(OnILockBytes), StgIsStorageFile, ReadClassStg/WriteClassStg, Read/WriteFmtUserTypeStg, SetConvertStg, CreateILockBytesOnHGlobal (E_NOTIMPL today), CreateItemMoniker, CreateFileMoniker, CreateGenericComposite, OleCreate*, OleLoad, OleSave | 3 | 4Classic (MFC COleDocument) | open: needs a compound-file implementation |
| 16 | setupapi drivers | SetupDiBuildDriverInfoList, SetupDiCallClassInstaller, SetupDiCreateDeviceInfoW, ... | 3 | CEF, Steam | open |
| 17 | user32 touch/gestures | GetGestureInfo, CloseGestureInfoHandle, SetGestureConfig, GetTouchInputInfo, IsTouchWindow, UnregisterTouchWindow, PhysicalToLogicalPoint(ForPerMonitorDPI) | 3 | 4Classic, Battle.net, GIMP, Godot | this round |
| 18 | shell32 notify icon | Shell_NotifyIconGetRect, Shell_NotifyIconA | 3 | Battle.net, Godot, Unity Hub, Steam | open (needs StatusNotifierItem) |
| 19 | winrt api sets | RoOriginateError, Ro(Un)RegisterActivationFactories, RoRegisterForApartmentShutdown, Get/SetRestrictedErrorInfo, WindowsStringHasEmbeddedNull | 4 | msvc runtime, Battle.net, Steam | open |
| 20 | dbghelp legacy Sym* | 54 functions | 1-2 | GIMP (drmingw) | open |

## Gaps in areas owned by other tasks (not touched here)

| owner | gaps |
|---|---|
| 27 files/pipes | SetFileValidData (5 bins), CopyFile2 (4), GetFinalPathNameByHandleA, ReOpenFile, FindFirstStreamW, DeleteVolumeMountPointW, NtCreateNamedPipeFile, Create/Start/Cancel/CloseThreadpoolIo, CRT `_popen`/`_pclose`/`_wcreat`/`_wfreopen`/`_wsopen_dispatch`/`_fflush_nolock` |
| 28 registry/shreg | RegLoadKeyW (5), RegSaveKeyW (4), RegConnectRegistryW (4), RegUnLoadKeyW, RegReplaceKeyW, RegRestoreKeyW, RegLoadMUIStringW, RegQueryMultipleValuesW, RegDisableReflectionKey, SHDeleteKeyA (5) |
| 31 fonts | GetOutlineTextMetricsA, RemoveFontResourceA, GetCharacterPlacementA, TranslateCharsetInfo (Wine mlang), usp10 ScriptItemize/ScriptShape/ScriptFreeCache, fontsub |
| 34 sockets | iphlpapi GetIfEntry/GetIpNetEntry2/ResolveIpNetEntry2/Get/SetCurrentThreadCompartmentId, dnsapi DnsQuery_W/DnsFree, sensapi IsNetworkAlive, netapi32 NetShareEnum |

## Stubs and canned results among resolved exports

296 `tt_*` exports ignore all their arguments. The ones that can hide bugs the way 4Classic's
CryptDeriveKey did (claim success, do nothing):

| file | functions |
|---|---|
| src/crypto.cpp | CryptProtectMemory/CryptUnprotectMemory (no encryption), NCryptOpenStorageProvider/NCryptOpenKey (fail), CryptGetUserKey |
| src/security.cpp | SetFileSecurityW, SetKernelObjectSecurity, ImpersonateSelf/LoggedOnUser/NamedPipeClient/AnonymousToken, SetThreadToken (TRUE) |
| src/gdi.cpp | PlayEnhMetaFileRecord (TRUE), StartPage/EndPage/EndDoc/AbortDoc (-1), Escape, SetDeviceGammaRamp, SetColorAdjustment, GetSystemPaletteEntries |
| src/kernel32.cpp | HeapDestroy (keeps the heap), RegisterEventSourceW (handle 0x1234), IsDBCSLeadByte(Ex) (FALSE for every code page), SetConsoleCP/OutputCP, GetSystemFirmwareTable |
| src/user32.cpp, user32_ext.cpp | SetLayeredWindowAttributes, BringWindowToTop, FlashWindow(Ex), WaitForInputIdle, GetWindowRgn/GetWindowRgnBox (0), Dde* client (fails), GetGuiResources |
| src/misc.cpp | SetWindowRgn (returns 1, no region), DwmSetWindowAttribute/DwmExtendFrameIntoClientArea (S_OK) |
| src/oleaut32.cpp | LoadTypeLib (always TYPE_E_CANTLOADLIBRARY), RegisterTypeLib (S_OK, nothing stored), RegisterActiveObject (E_NOTIMPL), CreateStdDispatch (E_NOTIMPL) |
| src/hresult_stubs.cpp | CreateILockBytesOnHGlobal, GetHGlobalFromILockBytes, StgCreateDocfileOnILockBytes, SHGetPropertyStoreForWindow, DCompositionCreateDevice* (E_NOTIMPL) |
| src/msvcrt*.cpp | `_ismbblead`/`isleadbyte` (0 for every code page), `_controlfp` (canned) |
| src/optional_dlls.cpp | esent Jet* (JET_errFeatureNotAvailable), DXVA2CreateVideoService |

## Other findings

- Steam: the bootstrapper downloads every client package but never unpacks them:
  `logs/bootstrap_log.txt` ends with `Error: Failed to save manifest` /
  `Failed to save package manifest`, and `package/steam_client_win32` is left at 0 bytes (the
  manifest write after the download fails, so the `.installed` manifest is never produced and
  nothing is extracted). A file-write problem; follow-up task (files owner 27 or a Steam task).
