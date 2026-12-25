#!/usr/bin/env python3
"""Generate src/ordinals.inc: (dll, ordinal) -> export name for system DLLs that programs import
by ordinal (ws2_32, oleaut32, shlwapi, comctl32, ...).

Input: .spec export tables (e.g. Wine's dlls/<name>/<name>.spec, which mirror the ordinals of
Microsoft's import libraries). Only the number -> name mapping is used; the loader resolves the
name against Titania's own exports.

Usage: gen_ordinals.py out.inc spec...
"""
import os, re, sys

out = sys.argv[1]
rows = []
# Ordinals Windows exports that Wine's specs omit or leave as '@' (unnumbered)
EXTRA = {
    # Win11 26100 recorded named ordinals (x64/x86 #62..#608 diverge -> EXTRA_ARCH)
    'combase': [(2, 'ObjectStublessClient3'), (3, 'ObjectStublessClient4'), (4, 'ObjectStublessClient5'),
               (5, 'ObjectStublessClient6'), (6, 'ObjectStublessClient7'), (7, 'ObjectStublessClient8'),
               (8, 'ObjectStublessClient9'), (9, 'ObjectStublessClient10'), (10, 'ObjectStublessClient11'),
               (11, 'ObjectStublessClient12'), (12, 'ObjectStublessClient13'), (13, 'ObjectStublessClient14'),
               (14, 'ObjectStublessClient15'), (15, 'ObjectStublessClient16'), (16, 'ObjectStublessClient17'),
               (17, 'ObjectStublessClient18'), (18, 'ObjectStublessClient19'), (19, 'ObjectStublessClient20'),
               (20, 'ObjectStublessClient21'), (21, 'ObjectStublessClient22'), (22, 'ObjectStublessClient23'),
               (23, 'ObjectStublessClient24'), (24, 'ObjectStublessClient25'), (25, 'ObjectStublessClient26'),
               (26, 'ObjectStublessClient27'), (27, 'ObjectStublessClient28'), (28, 'ObjectStublessClient29'),
               (29, 'ObjectStublessClient30'), (30, 'ObjectStublessClient31'), (31, 'ObjectStublessClient32'),
               (32, 'NdrProxyForwardingFunction3'), (33, 'NdrProxyForwardingFunction4'),
               (34, 'NdrProxyForwardingFunction5'), (35, 'NdrProxyForwardingFunction6'),
               (36, 'NdrProxyForwardingFunction7'), (37, 'NdrProxyForwardingFunction8'),
               (38, 'NdrProxyForwardingFunction9'), (39, 'NdrProxyForwardingFunction10'),
               (40, 'NdrProxyForwardingFunction11'), (41, 'NdrProxyForwardingFunction12'),
               (42, 'NdrProxyForwardingFunction13'), (43, 'NdrProxyForwardingFunction14'),
               (44, 'NdrProxyForwardingFunction15'), (45, 'NdrProxyForwardingFunction16'),
               (46, 'NdrProxyForwardingFunction17'), (47, 'NdrProxyForwardingFunction18'),
               (48, 'NdrProxyForwardingFunction19'), (49, 'NdrProxyForwardingFunction20'),
               (50, 'NdrProxyForwardingFunction21'), (51, 'NdrProxyForwardingFunction22'),
               (52, 'NdrProxyForwardingFunction23'), (53, 'NdrProxyForwardingFunction24'),
               (54, 'NdrProxyForwardingFunction25'), (55, 'NdrProxyForwardingFunction26'),
               (56, 'NdrProxyForwardingFunction27'), (57, 'NdrProxyForwardingFunction28'),
               (58, 'NdrProxyForwardingFunction29'), (59, 'NdrProxyForwardingFunction30'),
               (60, 'NdrProxyForwardingFunction31'), (61, 'NdrProxyForwardingFunction32')],
    # Win11 26100 recorded named ordinals (#100/#101 are ordinal-only)
    'comdlg32': [(102, 'ChooseColorA'), (103, 'ChooseColorW'), (104, 'ChooseFontA'), (105, 'ChooseFontW'),
                (106, 'CommDlgExtendedError'), (107, 'DllCanUnloadNow'), (108, 'DllGetClassObject'),
                (109, 'FindTextA'), (110, 'FindTextW'), (111, 'GetFileTitleA'), (112, 'GetFileTitleW'),
                (113, 'GetOpenFileNameA'), (114, 'GetOpenFileNameW'), (115, 'GetSaveFileNameA'),
                (116, 'GetSaveFileNameW'), (117, 'LoadAlterBitmap'), (118, 'PageSetupDlgA'),
                (119, 'PageSetupDlgW'), (120, 'PrintDlgA'), (121, 'PrintDlgExA'), (122, 'PrintDlgExW'),
                (123, 'PrintDlgW'), (124, 'ReplaceTextA'), (125, 'ReplaceTextW'),
                (126, 'Ssync_ANSI_UNICODE_Struct_For_WOW'), (127, 'WantArrows'), (128, 'dwLBSubclass'),
                (129, 'dwOKSubclass')],
    # Win11 26100 recorded named ordinals (#6/#7 are ordinal-only)
    'comsvcs': [(5, 'CosGetCallContext'), (8, 'CoCreateActivity'), (9, 'CoEnterServiceDomain'), (10, 'CoLeaveServiceDomain'),
               (11, 'CoLoadServices'), (12, 'ComSvcsExceptionFilter'), (13, 'ComSvcsLogError'),
               (14, 'DispManGetContext'), (15, 'DllCanUnloadNow'), (16, 'DllGetClassObject'),
               (17, 'DllRegisterServer'), (18, 'DllUnregisterServer'), (19, 'GetMTAThreadPoolMetrics'),
               (20, 'GetManagedExtensions'), (21, 'GetObjectContext'), (22, 'GetTrkSvrObject'),
               (23, 'MTSCreateActivity'), (24, 'MiniDumpW'), (25, 'RecycleSurrogate'), (26, 'SafeRef')],
    'dinput': [(1, 'DirectInputCreateA'), (2, 'DirectInputCreateEx'), (3, 'DirectInputCreateW'),
               (4, 'DllCanUnloadNow'), (5, 'DllGetClassObject'), (6, 'DllRegisterServer'), (7, 'DllUnregisterServer')],
    'dinput8': [(1, 'DirectInput8Create'), (2, 'DllCanUnloadNow'), (3, 'DllGetClassObject'),
                (4, 'DllRegisterServer'), (5, 'DllUnregisterServer'), (6, 'GetdfDIJoystick')],
    # Win11 26100 recorded named ordinals (x64/x86 #137/#138 swap is in EXTRA_ARCH; #24/#142 are ordinal-only)
    'mscoree': [(17, 'InitErrors'), (18, 'PostError'), (19, 'InitSSAutoEnterThread'), (20, 'UpdateError'),
                (21, 'CloseCtrs'), (22, 'LoadStringRC'), (23, 'ReOpenMetaDataWithMemory'), (25, 'CollectCtrs'),
                (26, 'CorDllMainWorker'), (27, 'EEDllGetClassObjectFromClass'),
                (28, 'GetPrivateContextsPerfCounters'), (29, 'GetProcessExecutableHeap'), (30, 'GetStartupFlags'),
                (31, 'GetTargetForVTableEntry'), (32, 'GetTokenForVTableEntry'), (33, 'LogHelp_LogAssert'),
                (34, 'LogHelp_NoGuiOnAssert'), (35, 'LogHelp_TerminateOnAssert'), (36, 'OpenCtrs'),
                (37, 'SetTargetForVTableEntry'), (38, 'CLRCreateInstance'), (39, 'CallFunctionShim'),
                (40, 'ClrCreateManagedInstance'), (41, 'CoEEShutDownCOM'), (42, 'CoInitializeCor'),
                (43, 'CoInitializeEE'), (44, 'CoUninitializeCor'), (45, 'CoUninitializeEE'),
                (46, 'CorBindToCurrentRuntime'), (47, 'CorBindToRuntime'), (48, 'CorBindToRuntimeByCfg'),
                (49, 'CorBindToRuntimeByPath'), (50, 'CorBindToRuntimeByPathEx'), (51, 'CorBindToRuntimeEx'),
                (52, 'CorBindToRuntimeHost'), (53, 'CorExitProcess'), (54, 'CorGetSvc'), (55, 'CorIsLatestSvc'),
                (56, 'CorMarkThreadInThreadPool'), (57, 'CorTickleSvc'), (58, 'CreateConfigStream'),
                (59, 'CreateDebuggingInterfaceFromVersion'), (60, 'CreateInterface'), (61, 'DllCanUnloadNow'),
                (62, 'DllGetClassObject'), (63, 'DllRegisterServer'), (64, 'DllUnregisterServer'),
                (65, 'EEDllRegisterServer'), (66, 'EEDllUnregisterServer'), (67, 'GetAssemblyMDImport'),
                (68, 'GetCLRMetaHost'), (69, 'GetCORRequiredVersion'), (70, 'GetCORRootDirectory'),
                (71, 'GetCORSystemDirectory'), (72, 'GetCORVersion'), (73, 'GetCompileInfo'), (74, 'GetFileVersion'),
                (75, 'GetHashFromAssemblyFile'), (76, 'GetHashFromAssemblyFileW'), (77, 'GetHashFromBlob'),
                (78, 'GetHashFromFile'), (79, 'GetHashFromFileW'), (80, 'GetHashFromHandle'),
                (81, 'GetHostConfigurationFile'), (82, 'GetMetaDataInternalInterface'),
                (83, 'GetMetaDataInternalInterfaceFromPublic'), (84, 'GetMetaDataPublicInterfaceFromInternal'),
                (85, 'GetPermissionRequests'), (86, 'GetRealProcAddress'), (87, 'GetRequestedRuntimeInfo'),
                (88, 'GetRequestedRuntimeVersion'), (89, 'GetRequestedRuntimeVersionForCLSID'),
                (90, 'GetVersionFromProcess'), (91, 'GetXMLElement'), (92, 'GetXMLElementAttribute'),
                (93, 'GetXMLObject'), (94, 'IEE'), (95, 'LoadLibraryShim'), (96, 'LoadLibraryWithPolicyShim'),
                (97, 'LoadStringRCEx'), (98, 'LockClrVersion'), (99, 'MetaDataGetDispenser'), (100, 'ND_CopyObjDst'),
                (101, 'ND_CopyObjSrc'), (102, 'ND_RI2'), (103, 'ND_RI4'), (104, 'ND_RI8'), (105, 'ND_RU1'),
                (106, 'ND_WI2'), (107, 'ND_WI4'), (108, 'ND_WI8'), (109, 'ND_WU1'),
                (110, 'ReOpenMetaDataWithMemoryEx'), (111, 'RunDll32ShimW'), (112, 'RuntimeOSHandle'),
                (113, 'RuntimeOpenImage'), (114, 'RuntimeReleaseHandle'), (115, 'StrongNameCompareAssemblies'),
                (116, 'StrongNameErrorInfo'), (117, 'StrongNameFreeBuffer'), (118, 'StrongNameGetBlob'),
                (119, 'StrongNameGetBlobFromImage'), (120, 'StrongNameGetPublicKey'), (121, 'StrongNameHashSize'),
                (122, 'StrongNameKeyDelete'), (123, 'StrongNameKeyGen'), (124, 'StrongNameKeyGenEx'),
                (125, 'StrongNameKeyInstall'), (126, 'StrongNameSignatureGeneration'),
                (127, 'StrongNameSignatureGenerationEx'), (128, 'StrongNameSignatureSize'),
                (129, 'StrongNameSignatureVerification'), (130, 'StrongNameSignatureVerificationEx'),
                (131, 'StrongNameSignatureVerificationFromImage'), (132, 'StrongNameTokenFromAssembly'),
                (133, 'StrongNameTokenFromAssemblyEx'), (134, 'StrongNameTokenFromPublicKey'),
                (135, 'TranslateSecurityAttributes'), (136, '_CorDllMain'), (139, '_CorImageUnloading'),
                (140, '_CorValidateImage')],
    # Win11 26100 recorded overrides & missing pinned ordinals (None drops stale Wine spec entries)
    'dwmapi': [(115, 'DllGetClassObject'), (118, 'DwmDetachMilContent'), (119, 'DwmEnableBlurBehindWindow'),
               (120, 'DwmEnableMMCSS'), (121, 'DwmExtendFrameIntoClientArea'), (125, 'DwmGetCompositionTimingInfo'),
               (126, 'DwmGetGraphicsStreamClient'), (129, 'DwmGetGraphicsStreamTransformHint'),
               (130, 'DwmGetTransportAttributes'), (133, 'DwmGetUnmetTabRequirements'),
               (134, 'DwmGetWindowAttribute'), (183, 'DwmpUpdateProxyWindowForCapture')],
    'msftedit': [(9, 'RichEditANSIWndProc'), (10, 'RichEdit10ANSIWndProc')],
    'oleaut32': [(o, None) for o in range(382, 400)] + [
                 (444, 'OaEnablePerUserTLibRegistration'), (500, 'OACleanup')],
    'oledlg': [(13, 'OleUIAddVerbMenuW'), (14, 'OleUIBusyW'), (15, 'OleUIChangeIconW'), (16, 'OleUIChangeSourceW'),
               (17, 'OleUIConvertW'), (18, 'OleUIEditLinksW'), (19, 'OleUIInsertObjectW'),
               (20, 'OleUIObjectPropertiesW'), (21, 'OleUIPasteSpecialW'), (22, 'OleUIPromptUserW')],
    'shdocvw': [(106, 'AddUrlToFavorites'), (107, 'DllCanUnloadNow'), (108, 'DllGetClassObject'), (109, 'DllGetVersion'),
               (112, 'DllRegisterWindowClasses'), (113, 'DoAddToFavDlg'), (114, 'DoAddToFavDlgW'),
               (124, 'DoFileDownload'), (126, 'DoFileDownloadEx'), (127, 'DoOrganizeFavDlg'),
               (128, 'DoOrganizeFavDlgW'), (129, 'DoPrivacyDlg'), (132, 'HlinkFindFrame'),
               (133, 'HlinkFrameNavigate'), (134, 'HlinkFrameNavigateNHL'), (144, 'ImportPrivacySettings'),
               (154, 'OpenURL'), (155, 'SHGetIDispatchForFolder'), (156, 'SetQueryNetSessionCount'),
               (157, 'SetShellOfflineState'), (163, 'SHAddSubscribeFavorite'), (166, 'SoftwareUpdateMessageBox'),
               (168, 'URLQualifyA'), (182, 'URLQualifyW'), (228, 'SafeOpenPromptForShellExec'),
               (235, 'ShowStoreAppRecommendation')],
    'shell32': [(14, 'SHStartNetConnectionDialogW'), (22, 'DAD_DragEnterEx2'), (80, 'SHOpenPropSheetW'),
                (81, 'OpenAs_RunDLL'), (125, 'OpenAs_RunDLLA'), (133, 'OpenAs_RunDLLW'),
                (135, 'PrepareDiscForBurnRunDllW'), (138, 'PrintersGetCommand_RunDLL'),
                (139, 'PrintersGetCommand_RunDLLA'), (150, 'PrintersGetCommand_RunDLLW'),
                (199, 'RealShellExecuteA'), (207, 'RealShellExecuteExA'), (208, 'RealShellExecuteExW'),
                (226, 'RealShellExecuteW'), (228, 'SHHelpShortcuts_RunDLL'), (229, 'SHHelpShortcuts_RunDLLA'),
                (231, 'SHSetFolderPathA'), (232, 'SHSetFolderPathW'), (238, 'SHHelpShortcuts_RunDLLW'),
                (239, 'PathIsSlowW'), (240, 'PathIsSlowA'), (245, 'SHTestTokenMembership'),
                (505, 'SHGetFolderPathEx'), (506, 'SHGetFolderPathW'), (507, 'SHGetIDListFromObject'),
                (508, 'SHGetIconOverlayIndexA'), (509, 'SHGetIconOverlayIndexW'), (510, 'SHGetInstanceExplorer'),
                (511, 'SHGetItemFromDataObject'), (512, 'SHGetItemFromObject'), (647, None),
                (682, 'StgMakeUniqueName'), (750, 'SHGetAttributesFromDataObject'), (846, 'ILLoadFromStreamEx'),
                (919, 'GetSystemPersistedStorageItemList'),
                (920, 'CreateStorageItemFromPath_PartialTrustCaller'),
                (921, 'CreateStorageItemFromShellItem_FullTrustCaller'),
                (925, 'CreateStorageItemFromShellItem_FullTrustCaller_ForPackage'),
                (929, 'CreateStorageItemFromShellItem_FullTrustCaller_ForPackage_WithProcessHandle'),
                (931, 'CreateStorageItemFromShellItem_FullTrustCaller_UseImplicitFlagsAndPackage'),
                (935, 'CreateStorageItemFromPath_FullTrustCaller'),
                (936, 'CreateStorageItemFromPath_FullTrustCaller_ForPackage'),
                (937, 'CStorageItem_GetValidatedStorageItemObject'),
                (941, 'IsProcessAnExplorer'), (942, 'IsDesktopExplorerProcess'), (1217, None)],
    'shfolder': [(1, 'SHGetFolderPathA'), (2, 'SHGetFolderPathW')],
    'shlwapi': [(553, 'IsInternetESCEnabled'), (567, 'SHPropertyBag_ReadStrAlloc'), (569, 'DelayLoadFailureHook'),
                (570, 'SHPropertyBag_WriteBSTR'), (629, 'SHRegGetValueFromHKCUHKLM'),
                (630, 'SHRegGetBoolValueFromHKCUHKLM')],
    'user32': [(1795, 'GetAppCompatFlags2'), (2079, 'SetThreadCursorCreationScaling'),
               (2675, 'ConvertToInterceptWindow'), (2676, 'IsInterceptWindow'),
               (2683, 'GetCurrentMonitorTopologyId'), (2686, 'EnterMoveSizeLoop'),
               (2688, 'RegisterTouchpadCapableThread'), (2689, 'RegisterTouchpadCapableWindow'),
               (2690, 'CreateSyntheticPointerDevice2'), (2806, 'SetMaxTouchpadSensitivity')],
    # Win11 26100 recorded named ordinals (20 ordinal-only slots #104..#219 in kernel32_p3_ext.cpp)
    'userenv': [(105, 'RsopLoggingEnabled'), (106, 'AreThereVisibleLogoffScripts'), (107, 'AreThereVisibleShutdownScripts'),
               (108, 'CreateAppContainerProfile'), (109, 'CreateEnvironmentBlock'), (110, 'CreateProfile'),
               (111, 'DeleteAppContainerProfile'), (112, 'DeleteProfileA'), (113, 'DeleteProfileW'),
               (114, 'DeriveAppContainerSidFromAppContainerName'),
               (115, 'DeriveRestrictedAppContainerSidFromAppContainerSidAndRestrictedName'),
               (116, 'DestroyEnvironmentBlock'), (117, 'DllCanUnloadNow'), (118, 'DllGetClassObject'),
               (119, 'DllRegisterServer'), (120, 'DllUnregisterServer'), (121, 'EnterCriticalPolicySection'),
               (123, 'ExpandEnvironmentStringsForUserA'), (124, 'ExpandEnvironmentStringsForUserW'),
               (125, 'ForceSyncFgPolicy'), (126, 'FreeGPOListA'), (127, 'FreeGPOListW'),
               (128, 'GenerateGPNotification'), (129, 'GetAllUsersProfileDirectoryA'),
               (130, 'GetAllUsersProfileDirectoryW'), (131, 'GetAppContainerFolderPath'),
               (132, 'GetAppContainerRegistryLocation'), (133, 'GetAppliedGPOListA'), (134, 'GetAppliedGPOListW'),
               (136, 'GetDefaultUserProfileDirectoryA'), (138, 'GetDefaultUserProfileDirectoryW'),
               (140, 'GetGPOListA'), (141, 'GetGPOListW'), (142, 'GetNextFgPolicyRefreshInfo'),
               (143, 'GetPreviousFgPolicyRefreshInfo'), (144, 'GetProfileType'), (145, 'GetProfilesDirectoryA'),
               (146, 'GetProfilesDirectoryW'), (147, 'GetUserProfileDirectoryA'),
               (148, 'GetUserProfileDirectoryW'), (149, 'HasPolicyForegroundProcessingCompleted'),
               (150, 'LeaveCriticalPolicySection'), (151, 'LoadProfileExtender'), (152, 'LoadUserProfileA'),
               (153, 'LoadUserProfileW'), (154, 'ProcessGroupPolicyCompleted'),
               (155, 'ProcessGroupPolicyCompletedEx'), (156, 'RefreshPolicy'), (157, 'RefreshPolicyEx'),
               (158, 'RegisterGPNotification'), (159, 'RsopAccessCheckByType'), (160, 'RsopFileAccessCheck'),
               (161, 'RsopResetPolicySettingStatus'), (162, 'RsopSetPolicySettingStatus'),
               (163, 'UnloadProfileExtender'), (164, 'UnloadUserProfile'), (165, 'UnregisterGPNotification'),
               (166, 'WaitForMachinePolicyForegroundProcessing'), (167, 'WaitForUserPolicyForegroundProcessing')],
    'uxtheme': [(120, 'GetUserColorPreference'), (121, 'GetColorFromPreference'), (139, 'IsDarkModeAllowedForApp')],
    'ws2_32': [(100, 'WSASetEvent')],
    'wsock32': [(1000, 'WSApSetPostRoutine'), (1102, 'rcmd'), (1103, 'rexec'), (1104, 'rresvport'), (1105, 'sethostname'),
                (1106, 'dn_expand'), (1115, 'GetNameByTypeA'), (1116, 'GetNameByTypeW'), (1130, 'NPLoadNameSpaces')],
    'xinput1_1': [(2, 'XInputGetState'), (3, 'XInputSetState'), (4, 'XInputGetCapabilities'),
                  (5, 'XInputEnable'), (6, 'XInputGetDSoundAudioDeviceGuids')],
    'xinput1_2': [(2, 'XInputGetState'), (3, 'XInputSetState'), (4, 'XInputGetCapabilities'),
                  (5, 'XInputEnable'), (6, 'XInputGetDSoundAudioDeviceGuids')],
    'xinput9_1_0': [(2, 'XInputGetCapabilities'), (3, 'XInputGetDSoundAudioDeviceGuids'),
                    (4, 'XInputGetState'), (5, 'XInputSetState')],
}
# Arch-specific Win11 ordinals where x86-64 and i386 differ: dll -> (x64_rows, x86_rows)
EXTRA_ARCH = {
    'combase': (
        [(62, 'HRGN_UserFree64'), (72, 'HRGN_UserFree'), (73, 'HRGN_UserMarshal64'), (74, 'HRGN_UserMarshal'),
         (75, 'HRGN_UserSize64'), (76, 'HRGN_UserSize'), (77, 'HRGN_UserUnmarshal64'), (78, 'HRGN_UserUnmarshal'),
         (82, 'RoFailFastWithErrorContextInternal2'), (83, 'RoFailFastWithErrorContextInternal'),
         (84, 'UpdateProcessTracing'), (85, 'CLIPFORMAT_UserFree'), (89, 'CLIPFORMAT_UserFree64'),
         (91, 'CLIPFORMAT_UserMarshal'), (94, 'CLIPFORMAT_UserMarshal64'), (105, 'CLIPFORMAT_UserSize'),
         (106, 'CLIPFORMAT_UserSize64'), (107, 'CLIPFORMAT_UserUnmarshal'), (108, 'CLIPFORMAT_UserUnmarshal64'),
         (109, 'CLSIDFromOle1Class'), (113, 'CLSIDFromProgID'), (114, 'CLSIDFromProgIDEx'),
         (115, 'CLSIDFromString'), (116, 'CStdAsyncStubBuffer2_Connect'), (117, 'CStdAsyncStubBuffer2_Disconnect'),
         (118, 'CStdAsyncStubBuffer2_Release'), (119, 'CStdAsyncStubBuffer_AddRef'),
         (131, 'CStdAsyncStubBuffer_Connect'), (132, 'CStdAsyncStubBuffer_Disconnect'),
         (144, 'CStdAsyncStubBuffer_Invoke'), (233, 'CStdAsyncStubBuffer_QueryInterface'),
         (234, 'CStdAsyncStubBuffer_Release'), (235, 'CStdStubBuffer2_Connect'),
         (236, 'CStdStubBuffer2_CountRefs'), (237, 'CStdStubBuffer2_Disconnect'),
         (238, 'CStdStubBuffer2_QueryInterface'), (239, 'CStdStubBuffer_AddRef'), (240, 'CStdStubBuffer_Connect'),
         (241, 'CStdStubBuffer_CountRefs'), (242, 'CStdStubBuffer_DebugServerQueryInterface'),
         (243, 'CStdStubBuffer_DebugServerRelease'), (244, 'CStdStubBuffer_Disconnect'),
         (245, 'CStdStubBuffer_Invoke'), (246, 'CStdStubBuffer_IsIIDSupported'),
         (247, 'CStdStubBuffer_QueryInterface'), (248, 'CleanupComl2StateInAllTls'),
         (249, 'CleanupOleStateInAllTls'), (250, 'CleanupTlsComl2State'), (251, 'CleanupTlsOleState'),
         (252, 'ClearCleanupFlag'), (253, 'CoAddComDependencyOnPackage'), (254, 'CoAddRefServerProcess'),
         (255, 'CoAllowUnmarshalerCLSID'), (256, 'CoCancelCall'), (257, 'CoCopyProxy'), (258, 'CoCreateErrorInfo'),
         (259, 'CoCreateFreeThreadedMarshaler'), (260, 'CoCreateGuid'), (261, 'CoCreateInstance'),
         (262, 'CoCreateInstanceEx'), (263, 'CoCreateInstanceExFromPackage'), (264, 'CoCreateInstanceFromApp'),
         (265, 'CoCreateInstanceFromPackage'), (266, 'CoCreateObjectInContext'), (267, 'CoDeactivateObject'),
         (268, 'CoDecodeProxy'), (269, 'CoDecrementMTAUsage'), (270, 'CoDisableCallCancellation'),
         (271, 'CoDisconnectContext'), (272, 'CoDisconnectObject'), (273, 'CoEnableCallCancellation'),
         (274, 'CoFileTimeNow'), (275, 'CoFreeUnusedLibraries'), (276, 'CoFreeUnusedLibrariesEx'),
         (277, 'CoGetActivationState'), (278, 'CoGetApartmentID'), (279, 'CoGetApartmentType'),
         (280, 'CoGetCallContext'), (281, 'CoGetCallState'), (282, 'CoGetCallerTID'), (283, 'CoGetCancelObject'),
         (284, 'CoGetClassObject'), (285, 'CoGetClassObjectFromPackage'), (286, 'CoGetClassVersion'),
         (287, 'CoGetContextToken'), (288, 'CoGetCurrentLogicalThreadId'), (289, 'CoGetCurrentProcess'),
         (290, 'CoGetDefaultContext'), (291, 'CoGetErrorInfo'), (292, 'CoGetInstanceFromFile'),
         (293, 'CoGetInstanceFromIStorage'), (294, 'CoGetInterfaceAndReleaseStream'), (295, 'CoGetMalloc'),
         (296, 'CoGetMarshalSizeMax'), (297, 'CoGetModuleArchitecture'), (298, 'CoGetModuleType'),
         (299, 'CoGetObjectContext'), (300, 'CoGetPSClsid'), (301, 'CoGetProcessIdentifier'),
         (302, 'CoGetStandardMarshal'), (303, 'CoGetStdMarshalEx'), (304, 'CoGetSystemSecurityPermissions'),
         (305, 'CoGetTreatAsClass'), (306, 'CoImpersonateClient'), (307, 'CoIncrementMTAUsage'),
         (308, 'CoInitializeEx'), (309, 'CoInitializeSecurity'), (310, 'CoInitializeWOW'),
         (311, 'CoInvalidateRemoteMachineBindings'), (312, 'CoIsHandlerConnected'), (313, 'CoIsOle1Class'),
         (314, 'CoLockObjectExternal'), (315, 'CoMarshalHresult'), (316, 'CoMarshalInterThreadInterfaceInStream'),
         (317, 'CoMarshalInterface'), (318, 'CoPopServiceDomain'), (319, 'CoPushServiceDomain'),
         (320, 'CoQueryAuthenticationServices'), (321, 'CoQueryClientBlanket'), (322, 'CoQueryProxyBlanket'),
         (323, 'CoReactivateObject'), (324, 'CoRegisterActivationFilter'), (325, 'CoRegisterClassObject'),
         (326, 'CoRegisterConsoleHandles'), (327, 'CoRegisterDeviceCatalog'), (328, 'CoRegisterInitializeSpy'),
         (329, 'CoRegisterMallocSpy'), (330, 'CoRegisterMessageFilter'), (331, 'CoRegisterPSClsid'),
         (332, 'CoRegisterRacActivationToken'), (333, 'CoRegisterSurrogate'), (334, 'CoRegisterSurrogateEx'),
         (335, 'CoReleaseMarshalData'), (336, 'CoReleaseServerProcess'), (337, 'CoResumeClassObjects'),
         (338, 'CoRetireServer'), (339, 'CoRevertToSelf'), (340, 'CoRevokeClassObject'),
         (341, 'CoRevokeConsoleHandles'), (342, 'CoRevokeDeviceCatalog'), (343, 'CoRevokeInitializeSpy'),
         (344, 'CoRevokeMallocSpy'), (345, 'CoRevokeRacActivationToken'), (346, 'CoSetCancelObject'),
         (347, 'CoSetErrorInfo'), (348, 'CoSetOutgoingCallState'), (349, 'CoSetProxyBlanket'),
         (350, 'CoSuspendClassObjects'), (351, 'CoSwitchCallContext'), (352, 'CoTaskMemAlloc'),
         (353, 'CoTaskMemFree'), (354, 'CoTaskMemRealloc'), (355, 'CoTestCancel'), (356, 'CoTreatAsClass'),
         (357, 'CoUninitialize'), (358, 'CoUnloadingWOW'), (359, 'CoUnmarshalHresult'),
         (360, 'CoUnmarshalInterface'), (361, 'CoVrfCheckThreadState'), (362, 'CoVrfGetThreadState'),
         (363, 'CoVrfReleaseThreadState'), (364, 'CoWaitForMultipleHandles'), (365, 'CoWaitForMultipleObjects'),
         (366, 'CreateErrorInfo'), (367, 'CreateStreamOnHGlobal'), (368, 'DcomChannelSetHResult'),
         (369, 'DllDebugObjectRPCHook'), (370, 'DllGetActivationFactory'), (371, 'DllGetClassObject'),
         (372, 'EnableHookObject'), (373, 'FreePropVariantArray'), (374, 'FreePropVariantArrayWorker'),
         (375, 'GetCatalogHelper'), (376, 'GetErrorInfo'), (377, 'GetFuncDescs'), (378, 'GetHGlobalFromStream'),
         (379, 'GetHookInterface'), (380, 'GetRestrictedErrorInfo'), (381, 'HACCEL_UserFree'),
         (382, 'HACCEL_UserFree64'), (383, 'HACCEL_UserMarshal'), (384, 'HACCEL_UserMarshal64'),
         (385, 'HACCEL_UserSize'), (386, 'HACCEL_UserSize64'), (387, 'HACCEL_UserUnmarshal'),
         (388, 'HACCEL_UserUnmarshal64'), (389, 'HBITMAP_UserFree'), (390, 'HBITMAP_UserFree64'),
         (391, 'HBITMAP_UserMarshal'), (392, 'HBITMAP_UserMarshal64'), (393, 'HBITMAP_UserSize'),
         (394, 'HBITMAP_UserSize64'), (395, 'HBITMAP_UserUnmarshal'), (396, 'HBITMAP_UserUnmarshal64'),
         (397, 'HBRUSH_UserFree'), (398, 'HBRUSH_UserFree64'), (399, 'HBRUSH_UserMarshal'),
         (400, 'HBRUSH_UserMarshal64'), (401, 'HBRUSH_UserSize'), (402, 'HBRUSH_UserSize64'),
         (403, 'HBRUSH_UserUnmarshal'), (404, 'HBRUSH_UserUnmarshal64'), (405, 'HDC_UserFree'),
         (406, 'HDC_UserFree64'), (407, 'HDC_UserMarshal'), (408, 'HDC_UserMarshal64'), (409, 'HDC_UserSize'),
         (410, 'HDC_UserSize64'), (411, 'HDC_UserUnmarshal'), (412, 'HDC_UserUnmarshal64'),
         (413, 'HGLOBAL_UserFree'), (414, 'HGLOBAL_UserFree64'), (415, 'HGLOBAL_UserMarshal'),
         (416, 'HGLOBAL_UserMarshal64'), (417, 'HGLOBAL_UserSize'), (418, 'HGLOBAL_UserSize64'),
         (419, 'HGLOBAL_UserUnmarshal'), (420, 'HGLOBAL_UserUnmarshal64'), (421, 'HICON_UserFree'),
         (422, 'HICON_UserFree64'), (423, 'HICON_UserMarshal'), (424, 'HICON_UserMarshal64'),
         (425, 'HICON_UserSize'), (426, 'HICON_UserSize64'), (427, 'HICON_UserUnmarshal'),
         (428, 'HICON_UserUnmarshal64'), (429, 'HMENU_UserFree'), (430, 'HMENU_UserFree64'),
         (431, 'HMENU_UserMarshal'), (432, 'HMENU_UserMarshal64'), (433, 'HMENU_UserSize'),
         (434, 'HMENU_UserSize64'), (435, 'HMENU_UserUnmarshal'), (436, 'HMENU_UserUnmarshal64'),
         (437, 'HMONITOR_UserFree'), (438, 'HMONITOR_UserFree64'), (439, 'HMONITOR_UserMarshal'),
         (440, 'HMONITOR_UserMarshal64'), (441, 'HMONITOR_UserSize'), (442, 'HMONITOR_UserSize64'),
         (443, 'HMONITOR_UserUnmarshal'), (444, 'HMONITOR_UserUnmarshal64'), (445, 'HPALETTE_UserFree'),
         (446, 'HPALETTE_UserFree64'), (447, 'HPALETTE_UserMarshal'), (448, 'HPALETTE_UserMarshal64'),
         (449, 'HPALETTE_UserSize'), (450, 'HPALETTE_UserSize64'), (451, 'HPALETTE_UserUnmarshal'),
         (452, 'HPALETTE_UserUnmarshal64'), (453, 'HSTRING_UserFree'), (454, 'HSTRING_UserFree64'),
         (455, 'HSTRING_UserMarshal'), (456, 'HSTRING_UserMarshal64'), (457, 'HSTRING_UserSize'),
         (458, 'HSTRING_UserSize64'), (459, 'HSTRING_UserUnmarshal'), (460, 'HSTRING_UserUnmarshal64'),
         (461, 'HWND_UserFree'), (462, 'HWND_UserFree64'), (463, 'HWND_UserMarshal'), (464, 'HWND_UserMarshal64'),
         (465, 'HWND_UserSize'), (466, 'HWND_UserSize64'), (467, 'HWND_UserUnmarshal'),
         (468, 'HWND_UserUnmarshal64'), (469, 'HkOleRegisterObject'), (470, 'IIDFromString'),
         (471, 'InternalAppInvokeExceptionFilter'), (472, 'InternalCAggIdRelease'),
         (473, 'InternalCAggIdSetHandler'), (474, 'InternalCCFreeUnused'),
         (475, 'InternalCCGetClassInformationForDde'), (476, 'InternalCCGetClassInformationFromKey'),
         (477, 'InternalCCSetDdeServerWindow'), (478, 'InternalCMLSendReceive'), (479, 'InternalCMLSendReceive2'),
         (480, 'InternalCStdIdentityGetIProxyManager'), (481, 'InternalCStdIdentityGetInternalUnk'),
         (482, 'InternalCStdIdentityUpdateFlags'), (483, 'InternalCallAsProxyExceptionFilter'),
         (484, 'InternalCallFrameExceptionFilter'), (485, 'InternalCallerIsAppContainer'),
         (486, 'InternalCanMakeOutCall'), (487, 'InternalCanMakeOutCall2'), (488, 'InternalCoIsSurrogateProcess'),
         (489, 'InternalCoRegisterDisconnectCallback'), (490, 'InternalCoRegisterSurrogatedObject'),
         (491, 'InternalCoStdMarshalObject'), (492, 'InternalCoUnregisterDisconnectCallback'),
         (493, 'InternalCompleteObjRef'), (494, 'InternalCreateCAggId'), (495, 'InternalCreateIdentityHandler'),
         (496, 'InternalDoATClassCreate'), (497, 'InternalFillLocalOXIDInfo'), (498, 'InternalFreeObjRef'),
         (499, 'InternalGetWindowPropInterface'), (500, 'InternalGetWindowPropInterface2'),
         (501, 'InternalIrotEnumRunning'), (502, 'InternalIrotEnumRunning2'), (503, 'InternalIrotGetObject'),
         (504, 'InternalIrotGetObject2'), (505, 'InternalIrotGetObject3'),
         (506, 'InternalIrotGetTimeOfLastChange'), (507, 'InternalIrotGetTimeOfLastChange2'),
         (508, 'InternalIrotIsRunning'), (509, 'InternalIrotIsRunning2'), (510, 'InternalIrotNoteChangeTime'),
         (511, 'InternalIrotRegister'), (512, 'InternalIrotRevoke'), (513, 'InternalIsApartmentInitialized'),
         (514, 'InternalIsProcessInitialized'), (515, 'InternalMarshalObjRef'),
         (516, 'InternalNotifyDDStartOrStop'), (517, 'InternalOle1ClassFromCLSID2'),
         (518, 'InternalOleModalLoopBlockFn'), (519, 'InternalRegOpenClassKey'),
         (520, 'InternalRegisterWindowPropInterface'), (521, 'InternalRegisterWindowPropInterface2'),
         (522, 'InternalReleaseMarshalObjRef'), (523, 'InternalRevokeWindowPropInterface'),
         (524, 'InternalSTAInvoke'), (525, 'InternalServerExceptionFilter'),
         (526, 'InternalSetAptCallCtrlOnTlsIfRequired'), (527, 'InternalSetOleThunkWowPtr'),
         (528, 'InternalStubInvoke'), (529, 'InternalTlsAllocData'), (530, 'InternalUnmarshalObjRef'),
         (531, 'IsErrorPropagationEnabled'), (532, 'NdrCStdStubBuffer2_Release'),
         (533, 'NdrCStdStubBuffer_Release'), (534, 'NdrExtStubInitialize'), (535, 'NdrOleDllGetClassObject'),
         (536, 'NdrOleInitializeExtension'), (537, 'NdrpFindInterface'), (538, 'ProgIDFromCLSID'),
         (539, 'PropVariantClear'), (540, 'PropVariantCopy'), (541, 'ReleaseFuncDescs'),
         (542, 'RoActivateInstance'), (543, 'RoCaptureErrorContext'), (544, 'RoClearError'),
         (545, 'RoFailFastWithErrorContext'), (546, 'RoFreeParameterizedTypeExtra'),
         (547, 'RoGetActivatableClassRegistration'), (548, 'RoGetActivationFactory'), (549, 'RoGetAgileReference'),
         (550, 'RoGetApartmentIdentifier'), (551, 'RoGetErrorReportingFlags'),
         (552, 'RoGetMatchingRestrictedErrorInfo'), (553, 'RoGetParameterizedTypeInstanceIID'),
         (554, 'RoGetServerActivatableClasses'), (555, 'RoInitialize'), (556, 'RoInspectCapturedStackBackTrace'),
         (557, 'RoInspectThreadErrorInfo'), (558, 'RoOriginateError'), (559, 'RoOriginateErrorW'),
         (560, 'RoOriginateLanguageException'), (561, 'RoParameterizedTypeExtraGetTypeSignature'),
         (562, 'RoRegisterActivationFactories'), (563, 'RoRegisterForApartmentShutdown'),
         (564, 'RoReportCapabilityCheckFailure'), (565, 'RoReportFailedDelegate'), (566, 'RoReportUnhandledError'),
         (567, 'RoResolveRestrictedErrorInfoReference'), (568, 'RoRevokeActivationFactories'),
         (569, 'RoSetErrorReportingFlags'), (570, 'RoTransformError'), (571, 'RoTransformErrorW'),
         (572, 'RoUninitialize'), (573, 'RoUnregisterForApartmentShutdown'), (574, 'SetCleanupFlag'),
         (575, 'SetErrorInfo'), (576, 'SetRestrictedErrorInfo'), (577, 'StringFromCLSID'),
         (578, 'StringFromGUID2'), (579, 'StringFromIID'), (580, 'UpdateDCOMSettings'),
         (581, 'WdtpInterfacePointer_UserFree'), (582, 'WdtpInterfacePointer_UserFree64'),
         (583, 'WdtpInterfacePointer_UserMarshal'), (584, 'WdtpInterfacePointer_UserMarshal64'),
         (585, 'WdtpInterfacePointer_UserSize'), (586, 'WdtpInterfacePointer_UserSize64'),
         (587, 'WdtpInterfacePointer_UserUnmarshal'), (588, 'WdtpInterfacePointer_UserUnmarshal64'),
         (589, 'WindowsCompareStringOrdinal'), (590, 'WindowsConcatString'), (591, 'WindowsCreateString'),
         (592, 'WindowsCreateStringReference'), (593, 'WindowsDeleteString'), (594, 'WindowsDeleteStringBuffer'),
         (595, 'WindowsDuplicateString'), (596, 'WindowsGetStringLen'), (597, 'WindowsGetStringRawBuffer'),
         (598, 'WindowsInspectString'), (599, 'WindowsInspectString2'), (600, 'WindowsIsStringEmpty'),
         (601, 'WindowsPreallocateStringBuffer'), (602, 'WindowsPromoteStringBuffer'),
         (603, 'WindowsReplaceString'), (604, 'WindowsStringHasEmbeddedNull'), (605, 'WindowsSubstring'),
         (606, 'WindowsSubstringWithSpecifiedLength'), (607, 'WindowsTrimStringEnd'),
         (608, 'WindowsTrimStringStart')],
        [(62, 'HRGN_UserFree'), (72, 'HRGN_UserMarshal'), (73, 'HRGN_UserSize'), (74, 'HRGN_UserUnmarshal'),
         (75, 'RoFailFastWithErrorContextInternal2'), (76, 'RoFailFastWithErrorContextInternal'),
         (77, 'UpdateProcessTracing'), (78, 'CLIPFORMAT_UserFree'), (82, 'CLIPFORMAT_UserMarshal'),
         (83, 'CLIPFORMAT_UserSize'), (84, 'CLIPFORMAT_UserUnmarshal'), (85, 'CLSIDFromOle1Class'),
         (89, 'CLSIDFromProgID'), (91, 'CLSIDFromProgIDEx'), (94, 'CLSIDFromString'),
         (105, 'CStdAsyncStubBuffer2_Connect'), (106, 'CStdAsyncStubBuffer2_Disconnect'),
         (107, 'CStdAsyncStubBuffer2_Release'), (108, 'CStdAsyncStubBuffer_AddRef'),
         (109, 'CStdAsyncStubBuffer_Connect'), (113, 'CStdAsyncStubBuffer_Disconnect'),
         (114, 'CStdAsyncStubBuffer_Invoke'), (115, 'CStdAsyncStubBuffer_QueryInterface'),
         (116, 'CStdAsyncStubBuffer_Release'), (117, 'CStdStubBuffer2_Connect'),
         (118, 'CStdStubBuffer2_CountRefs'), (119, 'CStdStubBuffer2_Disconnect'),
         (131, 'CStdStubBuffer2_QueryInterface'), (132, 'CStdStubBuffer_AddRef'), (144, 'CStdStubBuffer_Connect'),
         (205, 'CStdStubBuffer_CountRefs'), (206, 'CStdStubBuffer_DebugServerQueryInterface'),
         (207, 'CStdStubBuffer_DebugServerRelease'), (208, 'CStdStubBuffer_Disconnect'),
         (209, 'CStdStubBuffer_Invoke'), (210, 'CStdStubBuffer_IsIIDSupported'),
         (211, 'CStdStubBuffer_QueryInterface'), (212, 'CleanupComl2StateInAllTls'),
         (213, 'CleanupOleStateInAllTls'), (214, 'CleanupTlsComl2State'), (215, 'CleanupTlsOleState'),
         (216, 'ClearCleanupFlag'), (217, 'CoAddComDependencyOnPackage'), (218, 'CoAddRefServerProcess'),
         (219, 'CoAllowUnmarshalerCLSID'), (220, 'CoCancelCall'), (221, 'CoCopyProxy'), (222, 'CoCreateErrorInfo'),
         (223, 'CoCreateFreeThreadedMarshaler'), (224, 'CoCreateGuid'), (233, 'CoCreateInstance'),
         (234, 'CoCreateInstanceEx'), (235, 'CoCreateInstanceExFromPackage'), (236, 'CoCreateInstanceFromApp'),
         (237, 'CoCreateInstanceFromPackage'), (238, 'CoCreateObjectInContext'), (239, 'CoDeactivateObject'),
         (240, 'CoDecodeProxy'), (241, 'CoDecrementMTAUsage'), (242, 'CoDisableCallCancellation'),
         (243, 'CoDisconnectContext'), (244, 'CoDisconnectObject'), (245, 'CoEnableCallCancellation'),
         (246, 'CoFileTimeNow'), (247, 'CoFreeUnusedLibraries'), (248, 'CoFreeUnusedLibrariesEx'),
         (249, 'CoGetActivationState'), (250, 'CoGetApartmentID'), (251, 'CoGetApartmentType'),
         (252, 'CoGetCallContext'), (253, 'CoGetCallState'), (254, 'CoGetCallerTID'), (255, 'CoGetCancelObject'),
         (256, 'CoGetClassObject'), (257, 'CoGetClassObjectFromPackage'), (258, 'CoGetClassVersion'),
         (259, 'CoGetContextToken'), (260, 'CoGetCurrentLogicalThreadId'), (261, 'CoGetCurrentProcess'),
         (262, 'CoGetDefaultContext'), (263, 'CoGetErrorInfo'), (264, 'CoGetInstanceFromFile'),
         (265, 'CoGetInstanceFromIStorage'), (266, 'CoGetInterfaceAndReleaseStream'), (267, 'CoGetMalloc'),
         (268, 'CoGetMarshalSizeMax'), (269, 'CoGetModuleArchitecture'), (270, 'CoGetModuleType'),
         (271, 'CoGetObjectContext'), (272, 'CoGetPSClsid'), (273, 'CoGetProcessIdentifier'),
         (274, 'CoGetStandardMarshal'), (275, 'CoGetStdMarshalEx'), (276, 'CoGetSystemSecurityPermissions'),
         (277, 'CoGetTreatAsClass'), (278, 'CoImpersonateClient'), (279, 'CoIncrementMTAUsage'),
         (280, 'CoInitializeEx'), (281, 'CoInitializeSecurity'), (282, 'CoInitializeWOW'),
         (283, 'CoInvalidateRemoteMachineBindings'), (284, 'CoIsHandlerConnected'), (285, 'CoIsOle1Class'),
         (286, 'CoLockObjectExternal'), (287, 'CoMarshalHresult'), (288, 'CoMarshalInterThreadInterfaceInStream'),
         (289, 'CoMarshalInterface'), (290, 'CoPopServiceDomain'), (291, 'CoPushServiceDomain'),
         (292, 'CoQueryAuthenticationServices'), (293, 'CoQueryClientBlanket'), (294, 'CoQueryProxyBlanket'),
         (295, 'CoReactivateObject'), (296, 'CoRegisterActivationFilter'), (297, 'CoRegisterClassObject'),
         (298, 'CoRegisterConsoleHandles'), (299, 'CoRegisterDeviceCatalog'), (300, 'CoRegisterInitializeSpy'),
         (301, 'CoRegisterMallocSpy'), (302, 'CoRegisterMessageFilter'), (303, 'CoRegisterPSClsid'),
         (304, 'CoRegisterRacActivationToken'), (305, 'CoRegisterSurrogate'), (306, 'CoRegisterSurrogateEx'),
         (307, 'CoReleaseMarshalData'), (308, 'CoReleaseServerProcess'), (309, 'CoResumeClassObjects'),
         (310, 'CoRetireServer'), (311, 'CoRevertToSelf'), (312, 'CoRevokeClassObject'),
         (313, 'CoRevokeConsoleHandles'), (314, 'CoRevokeDeviceCatalog'), (315, 'CoRevokeInitializeSpy'),
         (316, 'CoRevokeMallocSpy'), (317, 'CoRevokeRacActivationToken'), (318, 'CoSetCancelObject'),
         (319, 'CoSetErrorInfo'), (320, 'CoSetOutgoingCallState'), (321, 'CoSetProxyBlanket'),
         (322, 'CoSuspendClassObjects'), (323, 'CoSwitchCallContext'), (324, 'CoTaskMemAlloc'),
         (325, 'CoTaskMemFree'), (326, 'CoTaskMemRealloc'), (327, 'CoTestCancel'), (328, 'CoTreatAsClass'),
         (329, 'CoUninitialize'), (330, 'CoUnloadingWOW'), (331, 'CoUnmarshalHresult'),
         (332, 'CoUnmarshalInterface'), (333, 'CoVrfCheckThreadState'), (334, 'CoVrfGetThreadState'),
         (335, 'CoVrfReleaseThreadState'), (336, 'CoWaitForMultipleHandles'), (337, 'CoWaitForMultipleObjects'),
         (338, 'CreateErrorInfo'), (339, 'CreateStreamOnHGlobal'), (340, 'DcomChannelSetHResult'),
         (341, 'DllDebugObjectRPCHook'), (342, 'DllGetActivationFactory'), (343, 'DllGetClassObject'),
         (344, 'EnableHookObject'), (345, 'FreePropVariantArray'), (346, 'FreePropVariantArrayWorker'),
         (347, 'GetCatalogHelper'), (348, 'GetErrorInfo'), (349, 'GetFuncDescs'), (350, 'GetHGlobalFromStream'),
         (351, 'GetHookInterface'), (352, 'GetRestrictedErrorInfo'), (353, 'HACCEL_UserFree'),
         (354, 'HACCEL_UserMarshal'), (355, 'HACCEL_UserSize'), (356, 'HACCEL_UserUnmarshal'),
         (357, 'HBITMAP_UserFree'), (358, 'HBITMAP_UserMarshal'), (359, 'HBITMAP_UserSize'),
         (360, 'HBITMAP_UserUnmarshal'), (361, 'HBRUSH_UserFree'), (362, 'HBRUSH_UserMarshal'),
         (363, 'HBRUSH_UserSize'), (364, 'HBRUSH_UserUnmarshal'), (365, 'HDC_UserFree'), (366, 'HDC_UserMarshal'),
         (367, 'HDC_UserSize'), (368, 'HDC_UserUnmarshal'), (369, 'HGLOBAL_UserFree'),
         (370, 'HGLOBAL_UserMarshal'), (371, 'HGLOBAL_UserSize'), (372, 'HGLOBAL_UserUnmarshal'),
         (373, 'HICON_UserFree'), (374, 'HICON_UserMarshal'), (375, 'HICON_UserSize'),
         (376, 'HICON_UserUnmarshal'), (377, 'HMENU_UserFree'), (378, 'HMENU_UserMarshal'),
         (379, 'HMENU_UserSize'), (380, 'HMENU_UserUnmarshal'), (381, 'HMONITOR_UserFree'),
         (382, 'HMONITOR_UserMarshal'), (383, 'HMONITOR_UserSize'), (384, 'HMONITOR_UserUnmarshal'),
         (385, 'HPALETTE_UserFree'), (386, 'HPALETTE_UserMarshal'), (387, 'HPALETTE_UserSize'),
         (388, 'HPALETTE_UserUnmarshal'), (389, 'HSTRING_UserFree'), (390, 'HSTRING_UserMarshal'),
         (391, 'HSTRING_UserSize'), (392, 'HSTRING_UserUnmarshal'), (393, 'HWND_UserFree'),
         (394, 'HWND_UserMarshal'), (395, 'HWND_UserSize'), (396, 'HWND_UserUnmarshal'),
         (397, 'HkOleRegisterObject'), (398, 'IIDFromString'), (399, 'InternalAppInvokeExceptionFilter'),
         (400, 'InternalCAggIdRelease'), (401, 'InternalCAggIdSetHandler'), (402, 'InternalCCFreeUnused'),
         (403, 'InternalCCGetClassInformationForDde'), (404, 'InternalCCGetClassInformationFromKey'),
         (405, 'InternalCCSetDdeServerWindow'), (406, 'InternalCMLSendReceive2'), (407, 'InternalCMLSendReceive'),
         (408, 'InternalCStdIdentityGetIProxyManager'), (409, 'InternalCStdIdentityGetInternalUnk'),
         (410, 'InternalCStdIdentityUpdateFlags'), (411, 'InternalCallAsProxyExceptionFilter'),
         (412, 'InternalCallFrameExceptionFilter'), (413, 'InternalCallerIsAppContainer'),
         (414, 'InternalCanMakeOutCall2'), (415, 'InternalCanMakeOutCall'), (416, 'InternalCoIsSurrogateProcess'),
         (417, 'InternalCoRegisterDisconnectCallback'), (418, 'InternalCoRegisterSurrogatedObject'),
         (419, 'InternalCoStdMarshalObject'), (420, 'InternalCoUnregisterDisconnectCallback'),
         (421, 'InternalCompleteObjRef'), (422, 'InternalCreateCAggId'), (423, 'InternalCreateIdentityHandler'),
         (424, 'InternalDoATClassCreate'), (425, 'InternalFillLocalOXIDInfo'), (426, 'InternalFreeObjRef'),
         (427, 'InternalGetWindowPropInterface2'), (428, 'InternalGetWindowPropInterface'),
         (429, 'InternalIrotEnumRunning2'), (430, 'InternalIrotEnumRunning'), (431, 'InternalIrotGetObject2'),
         (432, 'InternalIrotGetObject3'), (433, 'InternalIrotGetObject'),
         (434, 'InternalIrotGetTimeOfLastChange2'), (435, 'InternalIrotGetTimeOfLastChange'),
         (436, 'InternalIrotIsRunning2'), (437, 'InternalIrotIsRunning'), (438, 'InternalIrotNoteChangeTime'),
         (439, 'InternalIrotRegister'), (440, 'InternalIrotRevoke'), (441, 'InternalIsApartmentInitialized'),
         (442, 'InternalIsProcessInitialized'), (443, 'InternalMarshalObjRef'),
         (444, 'InternalNotifyDDStartOrStop'), (445, 'InternalOle1ClassFromCLSID2'),
         (446, 'InternalOleModalLoopBlockFn'), (447, 'InternalRegOpenClassKey'),
         (448, 'InternalRegisterWindowPropInterface2'), (449, 'InternalRegisterWindowPropInterface'),
         (450, 'InternalReleaseMarshalObjRef'), (451, 'InternalRevokeWindowPropInterface'),
         (452, 'InternalSTAInvoke'), (453, 'InternalServerExceptionFilter'),
         (454, 'InternalSetAptCallCtrlOnTlsIfRequired'), (455, 'InternalSetOleThunkWowPtr'),
         (456, 'InternalStubInvoke'), (457, 'InternalTlsAllocData'), (458, 'InternalUnmarshalObjRef'),
         (459, 'IsErrorPropagationEnabled'), (460, 'NdrCStdStubBuffer2_Release'),
         (461, 'NdrCStdStubBuffer_Release'), (462, 'NdrExtStubInitialize'), (463, 'NdrOleDllGetClassObject'),
         (464, 'NdrOleInitializeExtension'), (465, 'NdrpFindInterface'), (466, 'ProgIDFromCLSID'),
         (467, 'PropVariantClear'), (468, 'PropVariantCopy'), (469, 'ReleaseFuncDescs'),
         (470, 'RoActivateInstance'), (471, 'RoCaptureErrorContext'), (472, 'RoClearError'),
         (473, 'RoFailFastWithErrorContext'), (474, 'RoFreeParameterizedTypeExtra'),
         (475, 'RoGetActivatableClassRegistration'), (476, 'RoGetActivationFactory'), (477, 'RoGetAgileReference'),
         (478, 'RoGetApartmentIdentifier'), (479, 'RoGetErrorReportingFlags'),
         (480, 'RoGetMatchingRestrictedErrorInfo'), (481, 'RoGetParameterizedTypeInstanceIID'),
         (482, 'RoGetServerActivatableClasses'), (483, 'RoInitialize'), (484, 'RoInspectCapturedStackBackTrace'),
         (485, 'RoInspectThreadErrorInfo'), (486, 'RoOriginateError'), (487, 'RoOriginateErrorW'),
         (488, 'RoOriginateLanguageException'), (489, 'RoParameterizedTypeExtraGetTypeSignature'),
         (490, 'RoRegisterActivationFactories'), (491, 'RoRegisterForApartmentShutdown'),
         (492, 'RoReportCapabilityCheckFailure'), (493, 'RoReportFailedDelegate'), (494, 'RoReportUnhandledError'),
         (495, 'RoResolveRestrictedErrorInfoReference'), (496, 'RoRevokeActivationFactories'),
         (497, 'RoSetErrorReportingFlags'), (498, 'RoTransformError'), (499, 'RoTransformErrorW'),
         (500, 'RoUninitialize'), (501, 'RoUnregisterForApartmentShutdown'), (502, 'SetCleanupFlag'),
         (503, 'SetErrorInfo'), (504, 'SetRestrictedErrorInfo'), (505, 'StringFromCLSID'),
         (506, 'StringFromGUID2'), (507, 'StringFromIID'), (508, 'UpdateDCOMSettings'),
         (509, 'WdtpInterfacePointer_UserFree'), (510, 'WdtpInterfacePointer_UserMarshal'),
         (511, 'WdtpInterfacePointer_UserSize'), (512, 'WdtpInterfacePointer_UserUnmarshal'),
         (513, 'WindowsCompareStringOrdinal'), (514, 'WindowsConcatString'), (515, 'WindowsCreateString'),
         (516, 'WindowsCreateStringReference'), (517, 'WindowsDeleteString'), (518, 'WindowsDeleteStringBuffer'),
         (519, 'WindowsDuplicateString'), (520, 'WindowsGetStringLen'), (521, 'WindowsGetStringRawBuffer'),
         (522, 'WindowsInspectString2'), (523, 'WindowsInspectString'), (524, 'WindowsIsStringEmpty'),
         (525, 'WindowsPreallocateStringBuffer'), (526, 'WindowsPromoteStringBuffer'),
         (527, 'WindowsReplaceString'), (528, 'WindowsStringHasEmbeddedNull'), (529, 'WindowsSubstring'),
         (530, 'WindowsSubstringWithSpecifiedLength'), (531, 'WindowsTrimStringEnd'),
         (532, 'WindowsTrimStringStart')],
    ),
    'mscoree': (
        [(137, '_CorExeMain'), (138, '_CorExeMain2')],
        [(137, '_CorExeMain2'), (138, '_CorExeMain')],
    ),
    'oleaut32': (
        [(144, 'BSTR_UserFree64'), (301, 'DllCanUnloadNow'), (352, 'OACreateTypeLib2'),
         (380, 'VARIANT_UserSize64'), (381, 'VARIANT_UserUnmarshal64')],
        [(144, 'DllCanUnloadNow'), (301, 'OACreateTypeLib2')],
    ),
    'msftedit': ([(8, 'DisableOleinitCheck')], [(8, '_DisableOleinitCheck@0')]),   # Win11 x86 exports it stdcall-decorated
    'shell32': (
        [(366, 'SHELL32_CDBurn_IsBlankDisc'), (367, 'SHELL32_CDBurn_IsBlankDisc2'),
         (424, 'SHELL32_GetThumbnailAdornerFromFactory'), (425, 'SHELL32_GetThumbnailAdornerFromFactory2')],
        [(366, 'SHELL32_CDBurn_IsBlankDisc2'), (367, 'SHELL32_CDBurn_IsBlankDisc'),
         (424, 'SHELL32_GetThumbnailAdornerFromFactory2'), (425, 'SHELL32_GetThumbnailAdornerFromFactory')],
    ),
    'shlwapi': (
        [],
        [(500, 'AssocCreate'), (501, 'AssocGetPerceivedType'), (502, 'AssocIsDangerous'),
         (503, 'AssocQueryKeyA'), (504, 'AssocQueryKeyW')],
    ),
    'user32': (
        [(1504, 'ActivateKeyboardLayout')],
        [(1504, 'Wow64Transition')],
    ),
}
for spec in sorted(sys.argv[2:]):
    raw_dll = os.path.basename(spec)[:-5].lower()
    dlls = [raw_dll[:-4], raw_dll] if raw_dll.endswith('.drv') else [raw_dll]
    spec_rows = []
    for line in open(spec, encoding='utf-8', errors='replace'):
        line = line.split('#', 1)[0].strip()
        m = re.match(r'^(\d+)\s+(\S+)\s+(.*)$', line)
        if not m:
            continue
        ordinal, rest = int(m.group(1)), m.group(3)
        toks = [t for t in re.split(r'\s+', rest) if t and not t.startswith('-')]
        if not toks:
            continue
        name = re.split(r'[(\s]', toks[0])[0]
        if name == '@':
            m2 = re.match(r'^@\([^)]*\)\s+(\S+)', ' '.join(toks))
            if not m2:
                continue
            tgt = m2.group(1)
            if '.exe16.' in tgt or '.dll16.' in tgt or tgt.lower().startswith(raw_dll + '_'):
                continue
            name = tgt.rsplit('.', 1)[-1]
        if name == 'DllMain' and '-private' in rest:
            continue
        if not re.match(r'^[A-Za-z_][A-Za-z0-9_@?$]*$', name):
            continue
        spec_rows.append((ordinal, name))
    for dll in dlls:
        combined = {}
        for o, n in spec_rows:
            combined.setdefault(o, n)
        for o, n in EXTRA.get(dll, ()):
            if n is None:
                combined.pop(o, None)
            else:
                combined[o] = n
        arch = EXTRA_ARCH.get(dll)
        if arch:
            x64_rows, x86_rows = arch
            arch_ords = {o for o, _ in x64_rows} | {o for o, _ in x86_rows}
            for o in arch_ords:
                combined.pop(o, None)
            first_arch = min(arch_ords)
            inserted = False
            for o, n in sorted(combined.items()):
                if not inserted and o > first_arch:
                    rows.append((dll, None, (x64_rows, x86_rows)))
                    inserted = True
                rows.append((dll, o, n))
            if not inserted:
                rows.append((dll, None, (x64_rows, x86_rows)))
        else:
            rows.extend((dll, o, n) for o, n in sorted(combined.items()))

with open(out, 'w') as f:
    f.write('/* generated by gen/gen_ordinals.py - (dll, ordinal) -> export name; do not edit */\n')
    n_out = 0
    for dll, ordinal, name in rows:
        if ordinal is None:
            x64_rows, x86_rows = name
            if x64_rows and x86_rows:
                f.write('#ifdef __x86_64__\n')
                for o, n in x64_rows:
                    f.write(f'{{ "{dll}", {o}, "{n}" }},\n')
                f.write('#else\n')
                for o, n in x86_rows:
                    f.write(f'{{ "{dll}", {o}, "{n}" }},\n')
                f.write('#endif\n')
            elif x64_rows:
                f.write('#ifdef __x86_64__\n')
                for o, n in x64_rows:
                    f.write(f'{{ "{dll}", {o}, "{n}" }},\n')
                f.write('#endif\n')
            elif x86_rows:
                f.write('#ifndef __x86_64__\n')
                for o, n in x86_rows:
                    f.write(f'{{ "{dll}", {o}, "{n}" }},\n')
                f.write('#endif\n')
            n_out += max(len(x64_rows), len(x86_rows))
        else:
            f.write(f'{{ "{dll}", {ordinal}, "{name}" }},\n')
            n_out += 1
print(f'gen_ordinals: {n_out} ordinals from {len(sys.argv) - 2} DLLs')
