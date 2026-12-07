/* Topic 477: setupapi.dll 100% Wine .spec EAT closure (617/617) + SetupDi, DriverStore,
 * GetCurrentDriverSigningPolicy, CM, pSetup behavior + non-stub CheckSignatureInFile,
 * SystemFunction035, QueryWindows31FilesMigration, SynchronizeWindows31FilesAndWindowsNTRegistry,
 * NotifyBootConfigStatus, _CorImageUnloading + msacm32!acmMessage32. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setupapi.h>
#include <mmsystem.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: %s (err=%lu)\n", __FILE__, __LINE__, (msg), (unsigned long)GetLastError()); } \
} while (0)

static const char *const k_setupapi_all_617[] = {
    "AcquireSCMLock", "AddMiniIconToList", "AddTagToGroupOrderListEntry", "AppendStringToMultiSz",
    "AssertFail", "CMP_Init_Detection", "CMP_RegisterNotification", "CMP_Report_LogOn",
    "CMP_UnregisterNotification", "CMP_WaitNoPendingInstallEvents", "CMP_WaitServices", "CM_Add_Empty_Log_Conf",
    "CM_Add_Empty_Log_Conf_Ex", "CM_Add_IDA", "CM_Add_IDW", "CM_Add_ID_ExA",
    "CM_Add_ID_ExW", "CM_Add_Range", "CM_Add_Res_Des", "CM_Add_Res_Des_Ex",
    "CM_Connect_MachineA", "CM_Connect_MachineW", "CM_Create_DevNodeA", "CM_Create_DevNodeW",
    "CM_Create_DevNode_ExA", "CM_Create_DevNode_ExW", "CM_Create_Range_List", "CM_Delete_Class_Key",
    "CM_Delete_Class_Key_Ex", "CM_Delete_DevNode_Key", "CM_Delete_DevNode_Key_Ex", "CM_Delete_Range",
    "CM_Detect_Resource_Conflict", "CM_Detect_Resource_Conflict_Ex", "CM_Disable_DevNode", "CM_Disable_DevNode_Ex",
    "CM_Disconnect_Machine", "CM_Dup_Range_List", "CM_Enable_DevNode", "CM_Enable_DevNode_Ex",
    "CM_Enumerate_Classes", "CM_Enumerate_Classes_Ex", "CM_Enumerate_EnumeratorsA", "CM_Enumerate_EnumeratorsW",
    "CM_Enumerate_Enumerators_ExA", "CM_Enumerate_Enumerators_ExW", "CM_Find_Range", "CM_First_Range",
    "CM_Free_Log_Conf", "CM_Free_Log_Conf_Ex", "CM_Free_Log_Conf_Handle", "CM_Free_Range_List",
    "CM_Free_Res_Des", "CM_Free_Res_Des_Ex", "CM_Free_Res_Des_Handle", "CM_Get_Child",
    "CM_Get_Child_Ex", "CM_Get_Class_Key_NameA", "CM_Get_Class_Key_NameW", "CM_Get_Class_Key_Name_ExA",
    "CM_Get_Class_Key_Name_ExW", "CM_Get_Class_NameA", "CM_Get_Class_NameW", "CM_Get_Class_Name_ExA",
    "CM_Get_Class_Name_ExW", "CM_Get_Class_Registry_PropertyA", "CM_Get_Class_Registry_PropertyW", "CM_Get_Depth",
    "CM_Get_Depth_Ex", "CM_Get_DevNode_PropertyW", "CM_Get_DevNode_Property_ExW", "CM_Get_DevNode_Registry_PropertyA",
    "CM_Get_DevNode_Registry_PropertyW", "CM_Get_DevNode_Registry_Property_ExA", "CM_Get_DevNode_Registry_Property_ExW", "CM_Get_DevNode_Status",
    "CM_Get_DevNode_Status_Ex", "CM_Get_Device_IDA", "CM_Get_Device_IDW", "CM_Get_Device_ID_ExA",
    "CM_Get_Device_ID_ExW", "CM_Get_Device_ID_ListA", "CM_Get_Device_ID_ListW", "CM_Get_Device_ID_List_ExA",
    "CM_Get_Device_ID_List_ExW", "CM_Get_Device_ID_List_SizeA", "CM_Get_Device_ID_List_SizeW", "CM_Get_Device_ID_List_Size_ExA",
    "CM_Get_Device_ID_List_Size_ExW", "CM_Get_Device_ID_Size", "CM_Get_Device_ID_Size_Ex", "CM_Get_Device_Interface_AliasA",
    "CM_Get_Device_Interface_AliasW", "CM_Get_Device_Interface_Alias_ExA", "CM_Get_Device_Interface_Alias_ExW", "CM_Get_Device_Interface_ListA",
    "CM_Get_Device_Interface_ListW", "CM_Get_Device_Interface_List_ExA", "CM_Get_Device_Interface_List_ExW", "CM_Get_Device_Interface_List_SizeA",
    "CM_Get_Device_Interface_List_SizeW", "CM_Get_Device_Interface_List_Size_ExA", "CM_Get_Device_Interface_List_Size_ExW", "CM_Get_First_Log_Conf",
    "CM_Get_First_Log_Conf_Ex", "CM_Get_Global_State", "CM_Get_Global_State_Ex", "CM_Get_HW_Prof_FlagsA",
    "CM_Get_HW_Prof_FlagsW", "CM_Get_HW_Prof_Flags_ExA", "CM_Get_HW_Prof_Flags_ExW", "CM_Get_Hardware_Profile_InfoA",
    "CM_Get_Hardware_Profile_InfoW", "CM_Get_Hardware_Profile_Info_ExA", "CM_Get_Hardware_Profile_Info_ExW", "CM_Get_Log_Conf_Priority",
    "CM_Get_Log_Conf_Priority_Ex", "CM_Get_Next_Log_Conf", "CM_Get_Next_Log_Conf_Ex", "CM_Get_Next_Res_Des",
    "CM_Get_Next_Res_Des_Ex", "CM_Get_Parent", "CM_Get_Parent_Ex", "CM_Get_Res_Des_Data",
    "CM_Get_Res_Des_Data_Ex", "CM_Get_Res_Des_Data_Size", "CM_Get_Res_Des_Data_Size_Ex", "CM_Get_Sibling",
    "CM_Get_Sibling_Ex", "CM_Get_Version", "CM_Get_Version_Ex", "CM_Intersect_Range_List",
    "CM_Invert_Range_List", "CM_Is_Dock_Station_Present", "CM_Locate_DevNodeA", "CM_Locate_DevNodeW",
    "CM_Locate_DevNode_ExA", "CM_Locate_DevNode_ExW", "CM_Merge_Range_List", "CM_Modify_Res_Des",
    "CM_Modify_Res_Des_Ex", "CM_Move_DevNode", "CM_Move_DevNode_Ex", "CM_Next_Range",
    "CM_Open_Class_KeyA", "CM_Open_Class_KeyW", "CM_Open_Class_Key_ExA", "CM_Open_Class_Key_ExW",
    "CM_Open_DevNode_Key", "CM_Open_DevNode_Key_Ex", "CM_Query_And_Remove_SubTreeA", "CM_Query_And_Remove_SubTreeW",
    "CM_Query_And_Remove_SubTree_ExA", "CM_Query_And_Remove_SubTree_ExW", "CM_Query_Arbitrator_Free_Data", "CM_Query_Arbitrator_Free_Data_Ex",
    "CM_Query_Arbitrator_Free_Size", "CM_Query_Arbitrator_Free_Size_Ex", "CM_Query_Remove_SubTree", "CM_Query_Remove_SubTree_Ex",
    "CM_Reenumerate_DevNode", "CM_Reenumerate_DevNode_Ex", "CM_Register_Device_Driver", "CM_Register_Device_Driver_Ex",
    "CM_Register_Device_InterfaceA", "CM_Register_Device_InterfaceW", "CM_Register_Device_Interface_ExA", "CM_Register_Device_Interface_ExW",
    "CM_Remove_SubTree", "CM_Remove_SubTree_Ex", "CM_Remove_Unmarked_Children", "CM_Remove_Unmarked_Children_Ex",
    "CM_Request_Device_EjectA", "CM_Request_Device_EjectW", "CM_Request_Eject_PC", "CM_Reset_Children_Marks",
    "CM_Reset_Children_Marks_Ex", "CM_Run_Detection", "CM_Run_Detection_Ex", "CM_Set_Class_Registry_PropertyA",
    "CM_Set_Class_Registry_PropertyW", "CM_Set_DevNode_Problem", "CM_Set_DevNode_Problem_Ex", "CM_Set_DevNode_Registry_PropertyA",
    "CM_Set_DevNode_Registry_PropertyW", "CM_Set_DevNode_Registry_Property_ExA", "CM_Set_DevNode_Registry_Property_ExW", "CM_Set_HW_Prof",
    "CM_Set_HW_Prof_Ex", "CM_Set_HW_Prof_FlagsA", "CM_Set_HW_Prof_FlagsW", "CM_Set_HW_Prof_Flags_ExA",
    "CM_Set_HW_Prof_Flags_ExW", "CM_Setup_DevNode", "CM_Setup_DevNode_Ex", "CM_Test_Range_Available",
    "CM_Uninstall_DevNode", "CM_Uninstall_DevNode_Ex", "CM_Unregister_Device_InterfaceA", "CM_Unregister_Device_InterfaceW",
    "CM_Unregister_Device_Interface_ExA", "CM_Unregister_Device_Interface_ExW", "CaptureAndConvertAnsiArg", "CaptureStringArg",
    "CenterWindowRelativeToParent", "ConcatenatePaths", "DelayedMove", "DelimStringToMultiSz",
    "DestroyTextFileReadBuffer", "DoesUserHavePrivilege", "DriverStoreAddDriverPackageA", "DriverStoreAddDriverPackageW",
    "DriverStoreDeleteDriverPackageA", "DriverStoreDeleteDriverPackageW", "DriverStoreEnumDriverPackageA", "DriverStoreEnumDriverPackageW",
    "DriverStoreFindDriverPackageA", "DriverStoreFindDriverPackageW", "DuplicateString", "EnablePrivilege",
    "ExtensionPropSheetPageProc", "FileExists", "FreeStringArray", "GetCurrentDriverSigningPolicy",
    "GetNewInfName", "GetSetFileTimestamp", "GetVersionInfoFromImage", "InfIsFromOemLocation",
    "InstallCatalog", "InstallHinfSection", "InstallHinfSectionA", "InstallHinfSectionW",
    "InstallStop", "InstallStopEx", "IsUserAdmin", "LookUpStringInTable",
    "MemoryInitialize", "MultiByteToUnicode", "MultiSzFromSearchControl", "MyFree",
    "MyGetFileTitle", "MyMalloc", "MyRealloc", "OpenAndMapFileForRead",
    "OutOfMemory", "QueryMultiSzValueToArray", "QueryRegistryValue", "ReadAsciiOrUnicodeTextFile",
    "RegistryDelnode", "RetreiveFileSecurity", "RetrieveServiceConfig", "SearchForInfFile",
    "SetArrayToMultiSzValue", "SetupAddInstallSectionToDiskSpaceListA", "SetupAddInstallSectionToDiskSpaceListW", "SetupAddSectionToDiskSpaceListA",
    "SetupAddSectionToDiskSpaceListW", "SetupAddToDiskSpaceListA", "SetupAddToDiskSpaceListW", "SetupAddToSourceListA",
    "SetupAddToSourceListW", "SetupAdjustDiskSpaceListA", "SetupAdjustDiskSpaceListW", "SetupCancelTemporarySourceList",
    "SetupCloseFileQueue", "SetupCloseInfFile", "SetupCloseLog", "SetupCommitFileQueue",
    "SetupCommitFileQueueA", "SetupCommitFileQueueW", "SetupCopyErrorA", "SetupCopyErrorW",
    "SetupCopyOEMInfA", "SetupCopyOEMInfW", "SetupCreateDiskSpaceListA", "SetupCreateDiskSpaceListW",
    "SetupDecompressOrCopyFileA", "SetupDecompressOrCopyFileW", "SetupDefaultQueueCallback", "SetupDefaultQueueCallbackA",
    "SetupDefaultQueueCallbackW", "SetupDeleteErrorA", "SetupDeleteErrorW", "SetupDestroyDiskSpaceList",
    "SetupDiAskForOEMDisk", "SetupDiBuildClassInfoList", "SetupDiBuildClassInfoListExA", "SetupDiBuildClassInfoListExW",
    "SetupDiBuildDriverInfoList", "SetupDiCallClassInstaller", "SetupDiCancelDriverInfoSearch", "SetupDiChangeState",
    "SetupDiClassGuidsFromNameA", "SetupDiClassGuidsFromNameExA", "SetupDiClassGuidsFromNameExW", "SetupDiClassGuidsFromNameW",
    "SetupDiClassNameFromGuidA", "SetupDiClassNameFromGuidExA", "SetupDiClassNameFromGuidExW", "SetupDiClassNameFromGuidW",
    "SetupDiCreateDevRegKeyA", "SetupDiCreateDevRegKeyW", "SetupDiCreateDeviceInfoA", "SetupDiCreateDeviceInfoList",
    "SetupDiCreateDeviceInfoListExA", "SetupDiCreateDeviceInfoListExW", "SetupDiCreateDeviceInfoW", "SetupDiCreateDeviceInterfaceA",
    "SetupDiCreateDeviceInterfaceW", "SetupDiCreateDeviceInterfaceRegKeyA", "SetupDiCreateDeviceInterfaceRegKeyW", "SetupDiDeleteDevRegKey",
    "SetupDiDeleteDeviceInfo", "SetupDiDeleteDeviceInterfaceData", "SetupDiDeleteDeviceInterfaceRegKey", "SetupDiDeleteDeviceRegKey",
    "SetupDiDestroyClassImageList", "SetupDiDestroyDeviceInfoList", "SetupDiDestroyDriverInfoList", "SetupDiDrawMiniIcon",
    "SetupDiEnumDeviceInfo", "SetupDiEnumDeviceInterfaces", "SetupDiEnumDriverInfoA", "SetupDiEnumDriverInfoW",
    "SetupDiGetActualSectionToInstallA", "SetupDiGetActualSectionToInstallExA", "SetupDiGetActualSectionToInstallExW", "SetupDiGetActualSectionToInstallW",
    "SetupDiGetClassBitmapIndex", "SetupDiGetClassDescriptionA", "SetupDiGetClassDescriptionExA", "SetupDiGetClassDescriptionExW",
    "SetupDiGetClassDescriptionW", "SetupDiGetClassDevPropertySheetsA", "SetupDiGetClassDevPropertySheetsW", "SetupDiGetClassDevsA",
    "SetupDiGetClassDevsExA", "SetupDiGetClassDevsExW", "SetupDiGetClassDevsW", "SetupDiGetClassImageIndex",
    "SetupDiGetClassImageList", "SetupDiGetClassImageListExA", "SetupDiGetClassImageListExW", "SetupDiGetClassInstallParamsA",
    "SetupDiGetClassInstallParamsW", "SetupDiGetClassRegistryPropertyW", "SetupDiGetCustomDevicePropertyA", "SetupDiGetCustomDevicePropertyW",
    "SetupDiGetDeviceInfoListClass", "SetupDiGetDeviceInfoListDetailA", "SetupDiGetDeviceInfoListDetailW", "SetupDiGetDeviceInstallParamsA",
    "SetupDiGetDeviceInstallParamsW", "SetupDiGetDeviceInstanceIdA", "SetupDiGetDeviceInstanceIdW", "SetupDiGetDeviceInterfaceAlias",
    "SetupDiGetDeviceInterfaceDetailA", "SetupDiGetDeviceInterfaceDetailW", "SetupDiGetDeviceInterfacePropertyKeys", "SetupDiGetDeviceInterfacePropertyW",
    "SetupDiGetDevicePropertyKeys", "SetupDiGetDevicePropertyW", "SetupDiGetDeviceRegistryPropertyA", "SetupDiGetDeviceRegistryPropertyW",
    "SetupDiGetDriverInfoDetailA", "SetupDiGetDriverInfoDetailW", "SetupDiGetDriverInstallParamsA", "SetupDiGetDriverInstallParamsW",
    "SetupDiGetHwProfileFriendlyNameA", "SetupDiGetHwProfileFriendlyNameExA", "SetupDiGetHwProfileFriendlyNameExW", "SetupDiGetHwProfileFriendlyNameW",
    "SetupDiGetHwProfileList", "SetupDiGetHwProfileListExA", "SetupDiGetHwProfileListExW", "SetupDiGetINFClassA",
    "SetupDiGetINFClassW", "SetupDiGetSelectedDevice", "SetupDiGetSelectedDriverA", "SetupDiGetSelectedDriverW",
    "SetupDiGetWizardPage", "SetupDiInstallClassA", "SetupDiInstallClassExA", "SetupDiInstallClassExW",
    "SetupDiInstallClassW", "SetupDiInstallDevice", "SetupDiInstallDeviceInterfaces", "SetupDiInstallDriverFiles",
    "SetupDiLoadClassIcon", "SetupDiMoveDuplicateDevice", "SetupDiOpenClassRegKey", "SetupDiOpenClassRegKeyExA",
    "SetupDiOpenClassRegKeyExW", "SetupDiOpenDevRegKey", "SetupDiOpenDeviceInfoA", "SetupDiOpenDeviceInfoW",
    "SetupDiOpenDeviceInterfaceA", "SetupDiOpenDeviceInterfaceRegKey", "SetupDiOpenDeviceInterfaceW", "SetupDiRegisterCoDeviceInstallers",
    "SetupDiRegisterDeviceInfo", "SetupDiRemoveDevice", "SetupDiRemoveDeviceInterface", "SetupDiSelectBestCompatDrv",
    "SetupDiSelectDevice", "SetupDiSelectOEMDrv", "SetupDiSetClassInstallParamsA", "SetupDiSetClassInstallParamsW",
    "SetupDiSetDeviceInstallParamsA", "SetupDiSetDeviceInstallParamsW", "SetupDiSetDeviceInterfacePropertyW", "SetupDiSetDevicePropertyW",
    "SetupDiSetDeviceRegistryPropertyA", "SetupDiSetDeviceRegistryPropertyW", "SetupDiSetDriverInstallParamsA", "SetupDiSetDriverInstallParamsW",
    "SetupDiSetSelectedDevice", "SetupDiSetSelectedDriverA", "SetupDiSetSelectedDriverW", "SetupDiUnremoveDevice",
    "SetupDuplicateDiskSpaceListA", "SetupDuplicateDiskSpaceListW", "SetupEnumInfSectionsA", "SetupEnumInfSectionsW",
    "SetupFindFirstLineA", "SetupFindFirstLineW", "SetupFindNextLine", "SetupFindNextMatchLineA",
    "SetupFindNextMatchLineW", "SetupFreeSourceListA", "SetupFreeSourceListW", "SetupGetBackupInformationA",
    "SetupGetBackupInformationW", "SetupGetBinaryField", "SetupGetFieldCount", "SetupGetFileCompressionInfoA",
    "SetupGetFileCompressionInfoExA", "SetupGetFileCompressionInfoExW", "SetupGetFileCompressionInfoW", "SetupGetFileQueueCount",
    "SetupGetFileQueueFlags", "SetupGetInfDriverStoreLocationW", "SetupGetInfFileListA", "SetupGetInfFileListW",
    "SetupGetInfInformationA", "SetupGetInfInformationW", "SetupGetInfSections", "SetupGetIntField",
    "SetupGetLineByIndexA", "SetupGetLineByIndexW", "SetupGetLineCountA", "SetupGetLineCountW",
    "SetupGetLineTextA", "SetupGetLineTextW", "SetupGetMultiSzFieldA", "SetupGetMultiSzFieldW",
    "SetupGetNonInteractiveMode", "SetupGetSourceFileLocationA", "SetupGetSourceFileLocationW", "SetupGetSourceFileSizeA",
    "SetupGetSourceFileSizeW", "SetupGetSourceInfoA", "SetupGetSourceInfoW", "SetupGetStringFieldA",
    "SetupGetStringFieldW", "SetupGetTargetPathA", "SetupGetTargetPathW", "SetupInitDefaultQueueCallback",
    "SetupInitDefaultQueueCallbackEx", "SetupInitializeFileLogA", "SetupInitializeFileLogW", "SetupInstallFileA",
    "SetupInstallFileExA", "SetupInstallFileExW", "SetupInstallFileW", "SetupInstallFilesFromInfSectionA",
    "SetupInstallFilesFromInfSectionW", "SetupInstallFromInfSectionA", "SetupInstallFromInfSectionW", "SetupInstallServicesFromInfSectionA",
    "SetupInstallServicesFromInfSectionExA", "SetupInstallServicesFromInfSectionExW", "SetupInstallServicesFromInfSectionW", "SetupIterateCabinetA",
    "SetupIterateCabinetW", "SetupLogErrorA", "SetupLogErrorW", "SetupLogFileA",
    "SetupLogFileW", "SetupOpenAppendInfFileA", "SetupOpenAppendInfFileW", "SetupOpenFileQueue",
    "SetupOpenInfFileA", "SetupOpenInfFileW", "SetupOpenLog", "SetupOpenMasterInf",
    "SetupPromptForDiskA", "SetupPromptForDiskW", "SetupPromptReboot", "SetupQueryDrivesInDiskSpaceListA",
    "SetupQueryDrivesInDiskSpaceListW", "SetupQueryFileLogA", "SetupQueryFileLogW", "SetupQueryInfFileInformationA",
    "SetupQueryInfFileInformationW", "SetupQueryInfOriginalFileInformationA", "SetupQueryInfOriginalFileInformationW", "SetupQueryInfVersionInformationA",
    "SetupQueryInfVersionInformationW", "SetupQuerySourceListA", "SetupQuerySourceListW", "SetupQuerySpaceRequiredOnDriveA",
    "SetupQuerySpaceRequiredOnDriveW", "SetupQueueCopyA", "SetupQueueCopyIndirectA", "SetupQueueCopyIndirectW",
    "SetupQueueCopySectionA", "SetupQueueCopySectionW", "SetupQueueCopyW", "SetupQueueDefaultCopyA",
    "SetupQueueDefaultCopyW", "SetupQueueDeleteA", "SetupQueueDeleteSectionA", "SetupQueueDeleteSectionW",
    "SetupQueueDeleteW", "SetupQueueRenameA", "SetupQueueRenameSectionA", "SetupQueueRenameSectionW",
    "SetupQueueRenameW", "SetupRemoveFileLogEntryA", "SetupRemoveFileLogEntryW", "SetupRemoveFromDiskSpaceListA",
    "SetupRemoveFromDiskSpaceListW", "SetupRemoveFromSourceListA", "SetupRemoveFromSourceListW", "SetupRemoveInstallSectionFromDiskSpaceListA",
    "SetupRemoveInstallSectionFromDiskSpaceListW", "SetupRemoveSectionFromDiskSpaceListA", "SetupRemoveSectionFromDiskSpaceListW", "SetupRenameErrorA",
    "SetupRenameErrorW", "SetupScanFileQueue", "SetupScanFileQueueA", "SetupScanFileQueueW",
    "SetupSetDirectoryIdA", "SetupSetDirectoryIdExA", "SetupSetDirectoryIdExW", "SetupSetDirectoryIdW",
    "SetupSetFileQueueAlternatePlatformA", "SetupSetFileQueueAlternatePlatformW", "SetupSetFileQueueFlags", "SetupSetNonInteractiveMode",
    "SetupSetPlatformPathOverrideA", "SetupSetPlatformPathOverrideW", "SetupSetSourceListA", "SetupSetSourceListW",
    "SetupTermDefaultQueueCallback", "SetupTerminateFileLog", "SetupUninstallOEMInfA", "SetupUninstallOEMInfW",
    "ShouldDeviceBeExcluded", "StampFileSecurity", "StringTableAddString", "StringTableAddStringEx",
    "StringTableDestroy", "StringTableDuplicate", "StringTableEnum", "StringTableGetExtraData",
    "StringTableInitialize", "StringTableInitializeEx", "StringTableLookUpString", "StringTableLookUpStringEx",
    "StringTableSetExtraData", "StringTableStringFromId", "StringTableStringFromIdEx", "StringTableTrim",
    "TakeOwnershipOfFile", "UnicodeToMultiByte", "UnmapAndCloseFile", "VerifyCatalogFile",
    "VerifyFile", "pSetupAccessRunOnceNodeList", "pSetupAddMiniIconToList", "pSetupAddTagToGroupOrderListEntry",
    "pSetupAppendStringToMultiSz", "pSetupDestroyRunOnceNodeList", "pSetupDirectoryIdToPath", "pSetupFree",
    "pSetupGetField", "pSetupGetGlobalFlags", "pSetupGetOsLoaderDriveAndPath", "pSetupGetQueueFlags",
    "pSetupGetVersionDatum", "pSetupGuidFromString", "pSetupIsGuidNull", "pSetupInstallCatalog",
    "pSetupIsUserAdmin", "pSetupMakeSurePathExists", "pSetupMalloc", "pSetupRealloc",
    "pSetupSetGlobalFlags", "pSetupSetQueueFlags", "pSetupSetSystemSourceFlags", "pSetupStringFromGuid",
    "pSetupStringTableAddString", "pSetupStringTableAddStringEx", "pSetupStringTableDestroy", "pSetupStringTableDuplicate",
    "pSetupStringTableEnum", "pSetupStringTableGetExtraData", "pSetupStringTableInitialize", "pSetupStringTableInitializeEx",
    "pSetupStringTableLookUpString", "pSetupStringTableLookUpStringEx", "pSetupStringTableSetExtraData", "pSetupVerifyCatalogFile",
    "pSetupVerifyQueuedCatalogs",
};

static void test_setupapi_eat_617(HMODULE sa)
{
    int missing = 0;
    size_t n = sizeof(k_setupapi_all_617) / sizeof(k_setupapi_all_617[0]);
    for (size_t i = 0; i < n; i++) {
        if (!GetProcAddress(sa, k_setupapi_all_617[i])) {
            fprintf(stderr, "MISSING setupapi export: %s\n", k_setupapi_all_617[i]);
            missing++;
        }
    }
    CHECK(n == 617 && missing == 0, "setupapi.dll exports all 617 Wine .spec entries");
}

static int g_ds_enum_hits = 0;
static BOOL WINAPI ds_enum_cb_w(const WCHAR *inf_path, void *ctx)
{
    const WCHAR *needle = (const WCHAR *)ctx;
    if (inf_path && needle && wcsstr(inf_path, needle)) g_ds_enum_hits++;
    return TRUE;
}
static BOOL WINAPI ds_enum_cb_a(const char *inf_path, void *ctx)
{
    const char *needle = (const char *)ctx;
    if (inf_path && needle && strstr(inf_path, needle)) g_ds_enum_hits++;
    return TRUE;
}

static int g_st_enum_count = 0;
static DWORD g_st_enum_extra_sum = 0;
static BOOL WINAPI st_enum_cb(void *ht, DWORD id, const WCHAR *str, void *extra, DWORD extra_sz, LPARAM lp)
{
    (void)ht; (void)id;
    if (str && *str && lp == 0x1234) {
        g_st_enum_count++;
        if (extra && extra_sz >= sizeof(DWORD)) {
            DWORD v = 0;
            memcpy(&v, extra, sizeof(v));
            g_st_enum_extra_sum += v;
        }
    }
    return TRUE;
}

static void test_setupdi_apis(HMODULE sa)
{
    /* SetupDiGetClassImageListExW / A */
    typedef BOOL (WINAPI *gcil_ex_w_t)(SP_CLASSIMAGELIST_DATA *, const WCHAR *, void *);
    typedef BOOL (WINAPI *gcil_ex_a_t)(SP_CLASSIMAGELIST_DATA *, const char *, void *);
    typedef BOOL (WINAPI *dcil_t)(SP_CLASSIMAGELIST_DATA *);
    gcil_ex_w_t pGcilExW = (gcil_ex_w_t)GetProcAddress(sa, "SetupDiGetClassImageListExW");
    gcil_ex_a_t pGcilExA = (gcil_ex_a_t)GetProcAddress(sa, "SetupDiGetClassImageListExA");
    dcil_t pDcil = (dcil_t)GetProcAddress(sa, "SetupDiDestroyClassImageList");
    CHECK(pGcilExW && pGcilExA && pDcil, "ClassImageListEx exports");
    if (pGcilExW && pGcilExA && pDcil) {
        SP_CLASSIMAGELIST_DATA d = { 0 };
        d.cbSize = sizeof(d);
        CHECK(pGcilExW(&d, NULL, NULL) && d.ImageList != NULL, "SetupDiGetClassImageListExW local");
        CHECK(pDcil(&d), "SetupDiDestroyClassImageList W");
        memset(&d, 0, sizeof(d));
        d.cbSize = sizeof(d);
        CHECK(pGcilExA(&d, NULL, NULL) && d.ImageList != NULL, "SetupDiGetClassImageListExA local");
        CHECK(pDcil(&d), "SetupDiDestroyClassImageList A");
        CHECK(!pGcilExW(&d, L"\\NONEXISTENT_REMOTE_477", NULL), "ClassImageListExW rejects remote");
        CHECK(!pGcilExW(&d, NULL, (void *)1), "ClassImageListExW rejects non-NULL reserved");
        CHECK(!pGcilExW(NULL, NULL, NULL), "ClassImageListExW rejects NULL");
    }

    /* SetupDiGetHwProfileList / ExA / ExW + SetupDiGetHwProfileFriendlyName* */
    typedef BOOL (WINAPI *ghpl_t)(DWORD *, DWORD, DWORD *, DWORD *);
    typedef BOOL (WINAPI *ghpl_ex_w_t)(DWORD *, DWORD, DWORD *, DWORD *, const WCHAR *, void *);
    typedef BOOL (WINAPI *ghpl_ex_a_t)(DWORD *, DWORD, DWORD *, DWORD *, const char *, void *);
    typedef BOOL (WINAPI *ghpf_w_t)(DWORD, WCHAR *, DWORD, DWORD *);
    typedef BOOL (WINAPI *ghpf_a_t)(DWORD, char *, DWORD, DWORD *);
    typedef BOOL (WINAPI *ghpf_ex_w_t)(DWORD, WCHAR *, DWORD, DWORD *, const WCHAR *, void *);
    typedef BOOL (WINAPI *ghpf_ex_a_t)(DWORD, char *, DWORD, DWORD *, const char *, void *);
    ghpl_t pGhpl = (ghpl_t)GetProcAddress(sa, "SetupDiGetHwProfileList");
    ghpl_ex_w_t pGhplExW = (ghpl_ex_w_t)GetProcAddress(sa, "SetupDiGetHwProfileListExW");
    ghpl_ex_a_t pGhplExA = (ghpl_ex_a_t)GetProcAddress(sa, "SetupDiGetHwProfileListExA");
    ghpf_w_t pGhpfW = (ghpf_w_t)GetProcAddress(sa, "SetupDiGetHwProfileFriendlyNameW");
    ghpf_a_t pGhpfA = (ghpf_a_t)GetProcAddress(sa, "SetupDiGetHwProfileFriendlyNameA");
    ghpf_ex_w_t pGhpfExW = (ghpf_ex_w_t)GetProcAddress(sa, "SetupDiGetHwProfileFriendlyNameExW");
    ghpf_ex_a_t pGhpfExA = (ghpf_ex_a_t)GetProcAddress(sa, "SetupDiGetHwProfileFriendlyNameExA");
    CHECK(pGhpl && pGhplExW && pGhplExA && pGhpfW && pGhpfA && pGhpfExW && pGhpfExA, "HwProfile exports");
    if (pGhpl && pGhplExW && pGhplExA && pGhpfW && pGhpfA && pGhpfExW && pGhpfExA) {
        DWORD req = 0, active = 99, list[8] = { 0 };
        CHECK(!pGhpl(NULL, 0, &req, &active) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && req >= 1,
              "SetupDiGetHwProfileList size query");
        CHECK(pGhpl(list, 8, &req, &active) && req >= 1 && active < req && list[active] >= 1,
              "SetupDiGetHwProfileList fetch");
        CHECK(pGhplExW(list, 8, &req, &active, NULL, NULL), "SetupDiGetHwProfileListExW");
        CHECK(pGhplExA(list, 8, &req, &active, NULL, NULL), "SetupDiGetHwProfileListExA");
        CHECK(!pGhplExW(list, 8, &req, NULL, L"\\BADHOST_477", NULL), "HwProfileListExW bad machine");
        CHECK(!pGhpl(NULL, 0, NULL, NULL), "HwProfileList NULL req");

        WCHAR wname[128] = { 0 };
        char aname[128] = { 0 };
        DWORD wreq = 0, areq = 0;
        CHECK(!pGhpfW(0, NULL, 0, &wreq) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && wreq > 1,
              "HwProfileFriendlyNameW size query");
        CHECK(pGhpfW(0, wname, 128, &wreq) && wname[0] != 0, "HwProfileFriendlyNameW fetch");
        CHECK(pGhpfA(0, aname, 128, &areq) && aname[0] != 0, "HwProfileFriendlyNameA fetch");
        CHECK(pGhpfExW(list[active], wname, 128, &wreq, NULL, NULL), "HwProfileFriendlyNameExW");
        CHECK(pGhpfExA(list[active], aname, 128, &areq, NULL, NULL), "HwProfileFriendlyNameExA");
        CHECK(!pGhpfW(9999, wname, 128, &wreq), "HwProfileFriendlyNameW unknown profile fails");
    }

    /* Device info set + ChangeState + Unremove + MoveDuplicate + CancelDriverInfoSearch +
     * AskForOEMDisk + SelectOEMDrv + SelectDevice + DriverInstallParams + ClassDevPropertySheets */
    typedef HDEVINFO (WINAPI *cdil_t)(const GUID *, HWND);
    typedef BOOL (WINAPI *ddil_t)(HDEVINFO);
    typedef BOOL (WINAPI *cdi_w_t)(HDEVINFO, const WCHAR *, const GUID *, const WCHAR *, HWND, DWORD, SP_DEVINFO_DATA *);
    typedef BOOL (WINAPI *scip_w_t)(HDEVINFO, SP_DEVINFO_DATA *, const SP_CLASSINSTALL_HEADER *, DWORD);
    typedef BOOL (WINAPI *cs_t)(HDEVINFO, SP_DEVINFO_DATA *);
    typedef BOOL (WINAPI *cancel_t)(HDEVINFO);
    typedef BOOL (WINAPI *seloem_t)(HWND, HDEVINFO, SP_DEVINFO_DATA *);
    typedef BOOL (WINAPI *gcdps_w_t)(HDEVINFO, SP_DEVINFO_DATA *, void *, DWORD, DWORD *, DWORD);
    typedef HANDLE (WINAPI *gwp_t)(HDEVINFO, SP_DEVINFO_DATA *, SP_INSTALLWIZARD_DATA *, DWORD, DWORD);
    typedef BOOL (WINAPI *ic_ex_w_t)(HWND, const WCHAR *, DWORD, HSPFILEQ, const GUID *, void *, void *);
    typedef BOOL (WINAPI *epsp_t)(void *, void *, LPARAM);
    typedef BOOL (WINAPI *sde_t)(ULONG_PTR, HDEVINFO, SP_DEVINFO_DATA *);

    cdil_t pCdil = (cdil_t)GetProcAddress(sa, "SetupDiCreateDeviceInfoList");
    ddil_t pDdil = (ddil_t)GetProcAddress(sa, "SetupDiDestroyDeviceInfoList");
    cdi_w_t pCdiW = (cdi_w_t)GetProcAddress(sa, "SetupDiCreateDeviceInfoW");
    scip_w_t pScipW = (scip_w_t)GetProcAddress(sa, "SetupDiSetClassInstallParamsW");
    cs_t pChangeState = (cs_t)GetProcAddress(sa, "SetupDiChangeState");
    cs_t pUnremove = (cs_t)GetProcAddress(sa, "SetupDiUnremoveDevice");
    cs_t pMoveDup = (cs_t)GetProcAddress(sa, "SetupDiMoveDuplicateDevice");
    cs_t pAskOem = (cs_t)GetProcAddress(sa, "SetupDiAskForOEMDisk");
    cs_t pSelDev = (cs_t)GetProcAddress(sa, "SetupDiSelectDevice");
    cancel_t pCancel = (cancel_t)GetProcAddress(sa, "SetupDiCancelDriverInfoSearch");
    seloem_t pSelOem = (seloem_t)GetProcAddress(sa, "SetupDiSelectOEMDrv");
    gcdps_w_t pGcdpsW = (gcdps_w_t)GetProcAddress(sa, "SetupDiGetClassDevPropertySheetsW");
    gwp_t pGwp = (gwp_t)GetProcAddress(sa, "SetupDiGetWizardPage");
    ic_ex_w_t pIcExW = (ic_ex_w_t)GetProcAddress(sa, "SetupDiInstallClassExW");
    epsp_t pEpsp = (epsp_t)GetProcAddress(sa, "ExtensionPropSheetPageProc");
    sde_t pSde = (sde_t)GetProcAddress(sa, "ShouldDeviceBeExcluded");

    static const GUID cls_test = { 0x4d36e97d, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
    HDEVINFO hset = pCdil(&cls_test, NULL);
    CHECK(hset != INVALID_HANDLE_VALUE, "SetupDiCreateDeviceInfoList");
    SP_DEVINFO_DATA dev = { 0 };
    dev.cbSize = sizeof(dev);
    CHECK(pCdiW(hset, L"ROOT\\TEST477\\0000", &cls_test, L"Test477", NULL, 0, &dev),
          "SetupDiCreateDeviceInfoW");

    /* SetupDiChangeState requires DIF_PROPERTYCHANGE params */
    CHECK(!pChangeState(hset, &dev), "SetupDiChangeState fails without class install params");
    SP_PROPCHANGE_PARAMS pcp = { 0 };
    pcp.ClassInstallHeader.cbSize = sizeof(SP_CLASSINSTALL_HEADER);
    pcp.ClassInstallHeader.InstallFunction = DIF_PROPERTYCHANGE;
    pcp.StateChange = DICS_DISABLE;
    pcp.Scope = DICS_FLAG_GLOBAL;
    CHECK(pScipW(hset, &dev, &pcp.ClassInstallHeader, sizeof(pcp)), "SetClassInstallParams DIF_PROPERTYCHANGE");
    CHECK(pChangeState(hset, &dev), "SetupDiChangeState DICS_DISABLE");
    pcp.StateChange = DICS_ENABLE;
    CHECK(pScipW(hset, &dev, &pcp.ClassInstallHeader, sizeof(pcp)), "SetClassInstallParams DICS_ENABLE");
    CHECK(pChangeState(hset, &dev), "SetupDiChangeState DICS_ENABLE");

    /* Clear class install params before Unremove / MoveDuplicate */
    CHECK(pScipW(hset, &dev, NULL, 0), "Clear class install params");
    CHECK(pUnremove(hset, &dev), "SetupDiUnremoveDevice");
    CHECK(pMoveDup(hset, &dev), "SetupDiMoveDuplicateDevice");
    CHECK(pCancel(hset), "SetupDiCancelDriverInfoSearch");
    CHECK(!pCancel(INVALID_HANDLE_VALUE), "SetupDiCancelDriverInfoSearch invalid handle");
    CHECK(!pAskOem(hset, &dev) && GetLastError() == ERROR_CANCELLED, "SetupDiAskForOEMDisk cancelled");
    CHECK(!pSelOem(NULL, hset, &dev) && GetLastError() == ERROR_CANCELLED, "SetupDiSelectOEMDrv cancelled");
    CHECK(!pSelDev(hset, &dev) && GetLastError() == ERROR_CANCELLED, "SetupDiSelectDevice no drivers");

    /* SetupDiGetClassDevPropertySheetsW (M5: 72B x64 / 40B i386 minimum) */
    BYTE fake_psh[128];
    memset(fake_psh, 0, sizeof(fake_psh));
    DWORD min_psh = (sizeof(void *) == 8) ? 72u : 40u;
    DWORD too_small_psh = min_psh - 8u;
    memcpy(fake_psh, &too_small_psh, sizeof(too_small_psh));
    DWORD ps_req = 99;
    SetLastError(0);
    CHECK(!pGcdpsW(hset, &dev, fake_psh, 0, &ps_req, DIGCDP_FLAG_BASIC) && GetLastError() == ERROR_INVALID_USER_BUFFER,
          "SetupDiGetClassDevPropertySheetsW rejects truncated header");
    memcpy(fake_psh, &min_psh, sizeof(min_psh));
    CHECK(pGcdpsW(hset, &dev, fake_psh, 0, &ps_req, DIGCDP_FLAG_BASIC) && ps_req == 0,
          "SetupDiGetClassDevPropertySheetsW valid header");
    CHECK(!pGcdpsW(hset, &dev, NULL, 0, &ps_req, DIGCDP_FLAG_BASIC),
          "SetupDiGetClassDevPropertySheetsW NULL psh");

    /* H2: devinfo_node rejects unmapped non-NULL SP_DEVINFO_DATA* without crashing */
    SP_DEVINFO_DATA *bad_dev = (SP_DEVINFO_DATA *)(ULONG_PTR)0x1000;
    SetLastError(0);
    CHECK(!pChangeState(hset, bad_dev) && GetLastError() == ERROR_INVALID_USER_BUFFER,
          "SetupDiChangeState bad SP_DEVINFO_DATA*");
    SetLastError(0);
    CHECK(!pUnremove(hset, bad_dev) && GetLastError() == ERROR_INVALID_USER_BUFFER,
          "SetupDiUnremoveDevice bad SP_DEVINFO_DATA*");
    SetLastError(0);
    CHECK(!pAskOem(hset, bad_dev) && GetLastError() == ERROR_INVALID_USER_BUFFER,
          "SetupDiAskForOEMDisk bad SP_DEVINFO_DATA*");
    SetLastError(0);
    CHECK(!pSde(0, hset, bad_dev) && GetLastError() == ERROR_INVALID_USER_BUFFER,
          "ShouldDeviceBeExcluded bad SP_DEVINFO_DATA*");

    /* H1: guard-page unterminated input to SetupDiInstallClassExA/W does not fault */
    typedef BOOL (WINAPI *ic_ex_a_t)(HWND, const char *, DWORD, HSPFILEQ, const GUID *, void *, void *);
    ic_ex_a_t pIcExA = (ic_ex_a_t)GetProcAddress(sa, "SetupDiInstallClassExA");
    {
        SIZE_T total = 65536 + 4096;
        BYTE *mem = (BYTE *)VirtualAlloc(NULL, total, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(mem != NULL, "VirtualAlloc guard page for H1");
        if (mem) {
            DWORD oldp = 0;
            memset(mem, 'A', 65536);
            VirtualProtect(mem + 65536, 4096, PAGE_NOACCESS, &oldp);
            const char *unterm_a = (const char *)(mem + 65536 - 32768);
            const WCHAR *unterm_w = (const WCHAR *)(mem); /* 32768 WCHARs of 0x4141 before guard page */
            SetLastError(0);
            CHECK(!pIcExA(NULL, unterm_a, 0, NULL, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER,
                  "SetupDiInstallClassExA rejects unterminated guard-page string");
            SetLastError(0);
            CHECK(!pIcExW(NULL, unterm_w, 0, NULL, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_USER_BUFFER,
                  "SetupDiInstallClassExW rejects unterminated guard-page string");
            typedef const WCHAR *(WINAPI *ftitle_t)(const WCHAR *);
            ftitle_t pTitle = (ftitle_t)GetProcAddress(sa, "MyGetFileTitle");
            CHECK(pTitle && pTitle(unterm_w) == NULL, "MyGetFileTitle rejects unterminated guard-page string");
            VirtualFree(mem, 0, MEM_RELEASE);
        }
    }

    /* SetupDiGetWizardPage */
    SP_INSTALLWIZARD_DATA wiz = { 0 };
    wiz.ClassInstallHeader.cbSize = sizeof(SP_CLASSINSTALL_HEADER);
    CHECK(pGwp(hset, &dev, &wiz, SPWPT_SELECTDEVICE, 0) == NULL && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED,
          "SetupDiGetWizardPage");
    CHECK(pGwp(hset, &dev, NULL, SPWPT_SELECTDEVICE, 0) == NULL, "SetupDiGetWizardPage NULL");

    /* SetupDiInstallClassExW invalid args */
    CHECK(!pIcExW(NULL, NULL, 0, NULL, NULL, NULL, NULL), "SetupDiInstallClassExW both NULL fails");
    CHECK(!pIcExW(NULL, NULL, 0, NULL, &cls_test, (void *)1, NULL), "SetupDiInstallClassExW reserved1 fails");

    /* ExtensionPropSheetPageProc + ShouldDeviceBeExcluded */
    SP_PROPSHEETPAGE_REQUEST psr = { 0 };
    psr.cbSize = sizeof(psr);
    psr.PageRequested = SPPSR_ENUM_BASIC_DEVICE_PROPERTIES;
    psr.DeviceInfoSet = hset;
    psr.DeviceInfoData = &dev;
    CHECK(pEpsp(&psr, (void *)test_setupdi_apis, 0) == TRUE, "ExtensionPropSheetPageProc valid");
    CHECK(pEpsp(NULL, (void *)test_setupdi_apis, 0) == FALSE, "ExtensionPropSheetPageProc NULL");
    CHECK(pSde(0, hset, &dev) == FALSE, "ShouldDeviceBeExcluded returns FALSE");

    /* DriverInstallParams roundtrip with a temp INF */
    WCHAR tmp_dir[MAX_PATH], inf_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(inf_path, L"%s\\drv477.inf", tmp_dir);
    HANDLE hf = CreateFileW(inf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        static const char inf_txt[] =
            "[Version]\r\nSignature=\"$Windows NT$\"\r\nClass=System\r\n"
            "ClassGuid={4d36e97d-e325-11ce-bfc1-08002be10318}\r\nProvider=%Mfg%\r\n"
            "DriverVer=01/01/2025,1.0.0.0\r\n"
            "[Manufacturer]\r\n%Mfg%=Models\r\n"
            "[Models]\r\n%Desc%=Inst,ROOT\\TEST477\r\n"
            "[Inst]\r\nCopyFiles=FilesSec\r\n"
            "[FilesSec]\r\nfoo.sys\r\n"
            "[SourceDisksNames]\r\n1=\"Disk1\"\r\n"
            "[SourceDisksFiles]\r\nfoo.sys=1,,1234\r\n"
            "[Strings]\r\nMfg=\"Acme\"\r\nDesc=\"Test477 Drv\"\r\n";
        DWORD wr = 0;
        WriteFile(hf, inf_txt, (DWORD)(sizeof(inf_txt) - 1), &wr, NULL);
        CloseHandle(hf);
    }
    typedef BOOL (WINAPI *gdip_w_t)(HDEVINFO, SP_DEVINFO_DATA *, SP_DEVINSTALL_PARAMS_W *);
    typedef BOOL (WINAPI *sdip_w_t)(HDEVINFO, SP_DEVINFO_DATA *, SP_DEVINSTALL_PARAMS_W *);
    typedef BOOL (WINAPI *bdil_t)(HDEVINFO, SP_DEVINFO_DATA *, DWORD);
    typedef BOOL (WINAPI *edi_w_t)(HDEVINFO, SP_DEVINFO_DATA *, DWORD, DWORD, SP_DRVINFO_DATA_W *);
    typedef BOOL (WINAPI *gdrvip_w_t)(HDEVINFO, SP_DEVINFO_DATA *, SP_DRVINFO_DATA_W *, SP_DRVINSTALL_PARAMS *);
    typedef BOOL (WINAPI *sdrvip_w_t)(HDEVINFO, SP_DEVINFO_DATA *, SP_DRVINFO_DATA_W *, SP_DRVINSTALL_PARAMS *);
    gdip_w_t pGdipW = (gdip_w_t)GetProcAddress(sa, "SetupDiGetDeviceInstallParamsW");
    sdip_w_t pSdipW = (sdip_w_t)GetProcAddress(sa, "SetupDiSetDeviceInstallParamsW");
    bdil_t pBdil = (bdil_t)GetProcAddress(sa, "SetupDiBuildDriverInfoList");
    edi_w_t pEdiW = (edi_w_t)GetProcAddress(sa, "SetupDiEnumDriverInfoW");
    gdrvip_w_t pGdrvipW = (gdrvip_w_t)GetProcAddress(sa, "SetupDiGetDriverInstallParamsW");
    sdrvip_w_t pSdrvipW = (sdrvip_w_t)GetProcAddress(sa, "SetupDiSetDriverInstallParamsW");
    SP_DEVINSTALL_PARAMS_W ip = { 0 };
    ip.cbSize = sizeof(ip);
    if (pGdipW && pSdipW && pGdipW(hset, &dev, &ip)) {
        ip.Flags |= DI_ENUMSINGLEINF;
        lstrcpynW(ip.DriverPath, inf_path, MAX_PATH);
        pSdipW(hset, &dev, &ip);
        if (pBdil(hset, &dev, SPDIT_CLASSDRIVER)) {
            SP_DRVINFO_DATA_W drv = { 0 };
            drv.cbSize = sizeof(drv);
            if (pEdiW(hset, &dev, SPDIT_CLASSDRIVER, 0, &drv)) {
                SP_DRVINSTALL_PARAMS dip = { 0 };
                dip.cbSize = sizeof(dip);
                CHECK(pGdrvipW(hset, &dev, &drv, &dip), "SetupDiGetDriverInstallParamsW initial");
                dip.Rank = 0x42;
                dip.Flags = DNF_INF_IS_SIGNED;
                dip.PrivateData = 0x55AA;
                CHECK(pSdrvipW(hset, &dev, &drv, &dip), "SetupDiSetDriverInstallParamsW");
                SP_DRVINSTALL_PARAMS dip2 = { 0 };
                dip2.cbSize = sizeof(dip2);
                CHECK(pGdrvipW(hset, &dev, &drv, &dip2) && dip2.Rank == 0x42 &&
                      dip2.Flags == DNF_INF_IS_SIGNED && dip2.PrivateData == 0x55AA,
                      "SetupDiGetDriverInstallParamsW roundtrip");
                CHECK(pSelDev(hset, &dev), "SetupDiSelectDevice selects built driver");
            }
        }
    }
    DeleteFileW(inf_path);
    pDdil(hset);
}

static void test_cm_and_setup_inf_apis(HMODULE sa)
{
    /* CM_* / CMP_* via setupapi.dll */
    typedef DWORD (WINAPI *wait_svc_t)(HANDLE);
    typedef DWORD (WINAPI *reg_n_t)(HANDLE, void *, DWORD, HANDLE *, DWORD, DWORD);
    typedef DWORD (WINAPI *unreg_n_t)(HANDLE);
    typedef DWORD (WINAPI *cm_mark_t)(DWORD, DWORD);
    wait_svc_t pWaitSvc = (wait_svc_t)GetProcAddress(sa, "CMP_WaitServices");
    reg_n_t pRegN = (reg_n_t)GetProcAddress(sa, "CMP_RegisterNotification");
    unreg_n_t pUnregN = (unreg_n_t)GetProcAddress(sa, "CMP_UnregisterNotification");
    cm_mark_t pRemUnm = (cm_mark_t)GetProcAddress(sa, "CM_Remove_Unmarked_Children");
    cm_mark_t pRstMrk = (cm_mark_t)GetProcAddress(sa, "CM_Reset_Children_Marks");
    CHECK(pWaitSvc && pWaitSvc(NULL) == 0 && pWaitSvc((HANDLE)1) != 0, "CMP_WaitServices");
    if (pRegN && pUnregN) {
        DWORD filter[4] = { 16, 5, 0, 0 };
        HANDLE hnot = NULL;
        CHECK(pRegN(NULL, filter, 0, &hnot, 0, 0) == 0 && hnot != NULL, "CMP_RegisterNotification");
        CHECK(pUnregN(hnot) == 0, "CMP_UnregisterNotification");
        CHECK(pUnregN(hnot) != 0, "CMP_UnregisterNotification double fails");
        CHECK(pRegN(NULL, NULL, 0, &hnot, 0, 0) != 0, "CMP_RegisterNotification NULL filter");
    }
    CHECK(pRemUnm && pRemUnm(0, 0) != 0, "CM_Remove_Unmarked_Children invalid devinst");
    CHECK(pRstMrk && pRstMrk(0, 0) != 0, "CM_Reset_Children_Marks invalid devinst");

    /* GetCurrentDriverSigningPolicy */
    typedef BYTE (WINAPI *gdsp_t)(BOOL);
    gdsp_t pGdsp = (gdsp_t)GetProcAddress(sa, "GetCurrentDriverSigningPolicy");
    CHECK(pGdsp && pGdsp(TRUE) <= 2, "GetCurrentDriverSigningPolicy valid policy");

    /* SetupGetInfSections + SetupGetSourceFileSizeA/W + SetupSetDirectoryIdExW + DriverStoreEnumDriverPackage */
    WCHAR tmp_dir[MAX_PATH], inf_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(inf_path, L"%s\\sec477.inf", tmp_dir);
    HANDLE hf = CreateFileW(inf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        static const char txt[] =
            "[Version]\r\nSignature=\"$Windows NT$\"\r\n"
            "[SourceDisksNames]\r\n1=\"D\"\r\n"
            "[SourceDisksFiles]\r\na.bin=1,,1500\r\n"
            "[MySec477]\r\na.bin\r\n";
        DWORD wr = 0;
        WriteFile(hf, txt, (DWORD)(sizeof(txt) - 1), &wr, NULL);
        CloseHandle(hf);
    }
    typedef HINF (WINAPI *oif_w_t)(const WCHAR *, const WCHAR *, DWORD, UINT *);
    typedef void (WINAPI *cif_t)(HINF);
    typedef BOOL (WINAPI *gis_t)(HINF, WCHAR *, UINT, UINT *);
    typedef BOOL (WINAPI *gsfs_w_t)(HINF, INFCONTEXT *, const WCHAR *, const WCHAR *, DWORD *, UINT);
    typedef BOOL (WINAPI *sdid_ex_w_t)(HINF, DWORD, const WCHAR *, DWORD, DWORD, void *);
    typedef BOOL (WINAPI *sppo_w_t)(const WCHAR *);
    oif_w_t pOifW = (oif_w_t)GetProcAddress(sa, "SetupOpenInfFileW");
    cif_t pCif = (cif_t)GetProcAddress(sa, "SetupCloseInfFile");
    gis_t pGis = (gis_t)GetProcAddress(sa, "SetupGetInfSections");
    gsfs_w_t pGsfsW = (gsfs_w_t)GetProcAddress(sa, "SetupGetSourceFileSizeW");
    sdid_ex_w_t pSdidExW = (sdid_ex_w_t)GetProcAddress(sa, "SetupSetDirectoryIdExW");
    sppo_w_t pSppoW = (sppo_w_t)GetProcAddress(sa, "SetupSetPlatformPathOverrideW");

    HINF hinf = pOifW(inf_path, NULL, INF_STYLE_WIN4, NULL);
    CHECK(hinf != INVALID_HANDLE_VALUE, "SetupOpenInfFileW for sec477.inf");
    if (hinf != INVALID_HANDLE_VALUE) {
        UINT req = 0;
        CHECK(pGis(hinf, NULL, 0, &req) && req > 10, "SetupGetInfSections size query");
        WCHAR sbuf[256] = { 0 };
        CHECK(pGis(hinf, sbuf, 256, &req), "SetupGetInfSections fetch");
        int found_mysec = 0;
        for (const WCHAR *p = sbuf; *p; p += lstrlenW(p) + 1) {
            if (lstrcmpiW(p, L"MySec477") == 0) found_mysec = 1;
        }
        CHECK(found_mysec, "SetupGetInfSections contains MySec477");

        DWORD fsz = 0;
        CHECK(pGsfsW(hinf, NULL, L"a.bin", NULL, &fsz, 0) && fsz == 1500, "SetupGetSourceFileSizeW exact");
        CHECK(pGsfsW(hinf, NULL, L"a.bin", NULL, &fsz, 1024) && fsz == 2048, "SetupGetSourceFileSizeW rounded");
        CHECK(pGsfsW(hinf, NULL, NULL, L"MySec477", &fsz, 512) && fsz == 1536, "SetupGetSourceFileSizeW section");
        CHECK(pSdidExW(hinf, 0x8000, L"C:\\temp", 0, 0, NULL), "SetupSetDirectoryIdExW");
        CHECK(!pSdidExW(hinf, 0x8000, L"C:\\temp", 0, 1, NULL), "SetupSetDirectoryIdExW rejects reserved1");
        pCif(hinf);
    }
    CHECK(pSppoW(L"C:\\alt") && pSppoW(NULL), "SetupSetPlatformPathOverrideW");

    /* DriverStoreAdd + DriverStoreEnumDriverPackageW/A + DriverStoreDelete */
    typedef LONG (WINAPI *ds_add_w_t)(const WCHAR *, void *, void *, WORD, WCHAR *, DWORD *);
    typedef LONG (WINAPI *ds_del_w_t)(const WCHAR *, void *, void *);
    typedef LONG (WINAPI *ds_enum_w_t)(BOOL (WINAPI *)(const WCHAR *, void *), void *);
    typedef LONG (WINAPI *ds_enum_a_t)(BOOL (WINAPI *)(const char *, void *), void *);
    ds_add_w_t pDsAddW = (ds_add_w_t)GetProcAddress(sa, "DriverStoreAddDriverPackageW");
    ds_del_w_t pDsDelW = (ds_del_w_t)GetProcAddress(sa, "DriverStoreDeleteDriverPackageW");
    ds_enum_w_t pDsEnumW = (ds_enum_w_t)GetProcAddress(sa, "DriverStoreEnumDriverPackageW");
    ds_enum_a_t pDsEnumA = (ds_enum_a_t)GetProcAddress(sa, "DriverStoreEnumDriverPackageA");
    CHECK(pDsEnumW && pDsEnumW(NULL, NULL) != 0, "DriverStoreEnumDriverPackageW rejects NULL cb");
    if (pDsAddW && pDsDelW && pDsEnumW && pDsEnumA) {
        WCHAR staged[MAX_PATH * 2] = { 0 };
        DWORD slen = MAX_PATH * 2;
        WORD arch = (sizeof(void *) == 8) ? 9 : 0;
        if (pDsAddW(inf_path, NULL, NULL, arch, staged, &slen) == 0) {
            g_ds_enum_hits = 0;
            CHECK(pDsEnumW(ds_enum_cb_w, (void *)L"sec477.inf") == 0 && g_ds_enum_hits >= 1,
                  "DriverStoreEnumDriverPackageW finds staged package");
            g_ds_enum_hits = 0;
            CHECK(pDsEnumA(ds_enum_cb_a, (void *)"sec477.inf") == 0 && g_ds_enum_hits >= 1,
                  "DriverStoreEnumDriverPackageA finds staged package");
            pDsDelW(staged, NULL, NULL);
        }
    }
    DeleteFileW(inf_path);

    /* Utility pSetup* helpers: ConcatenatePaths, MyGetFileTitle, pSetupGuid*, StringTableEnum */
    typedef BOOL (WINAPI *catp_t)(WCHAR *, const WCHAR *, DWORD, DWORD *);
    typedef const WCHAR *(WINAPI *ftitle_t)(const WCHAR *);
    typedef DWORD (WINAPI *gfs_t)(const WCHAR *, GUID *);
    typedef DWORD (WINAPI *sfg_t)(const GUID *, WCHAR *, DWORD);
    typedef BOOL (WINAPI *ign_t)(const GUID *);
    typedef void *(WINAPI *sti_ex_t)(DWORD, DWORD);
    typedef DWORD (WINAPI *sta_ex_t)(void *, const WCHAR *, DWORD, void *, DWORD);
    typedef BOOL (WINAPI *ste_t)(void *, void *, DWORD, BOOL (WINAPI *)(void *, DWORD, const WCHAR *, void *, DWORD, LPARAM), LPARAM);
    typedef void (WINAPI *std_t)(void *);

    catp_t pCat = (catp_t)GetProcAddress(sa, "ConcatenatePaths");
    ftitle_t pTitle = (ftitle_t)GetProcAddress(sa, "MyGetFileTitle");
    gfs_t pGfs = (gfs_t)GetProcAddress(sa, "pSetupGuidFromString");
    sfg_t pSfg = (sfg_t)GetProcAddress(sa, "pSetupStringFromGuid");
    ign_t pIgn = (ign_t)GetProcAddress(sa, "pSetupIsGuidNull");
    sti_ex_t pSti = (sti_ex_t)GetProcAddress(sa, "StringTableInitializeEx");
    sta_ex_t pSta = (sta_ex_t)GetProcAddress(sa, "StringTableAddStringEx");
    ste_t pSte = (ste_t)GetProcAddress(sa, "StringTableEnum");
    std_t pStd = (std_t)GetProcAddress(sa, "StringTableDestroy");

    WCHAR pbuf[128] = L"C:\\dir\\";
    DWORD preq = 0;
    CHECK(pCat(pbuf, L"\\sub\\file.txt", 128, &preq) && lstrcmpW(pbuf, L"C:\\dir\\sub\\file.txt") == 0,
          "ConcatenatePaths normalizes slash");
    CHECK(lstrcmpW(pTitle(L"C:\\a\\b\\foo.dll"), L"foo.dll") == 0, "MyGetFileTitle");

    GUID g = { 0 }, gzero = { 0 };
    WCHAR gstr[64] = { 0 };
    CHECK(pIgn(&gzero) == TRUE, "pSetupIsGuidNull true");
    CHECK(pGfs(L"{12345678-1234-5678-9ABC-DEF012345678}", &g) == 0 && !pIgn(&g), "pSetupGuidFromString");
    CHECK(pSfg(&g, gstr, 64) == 0 && lstrcmpiW(gstr, L"{12345678-1234-5678-9ABC-DEF012345678}") == 0,
          "pSetupStringFromGuid roundtrip");

    void *st = pSti(sizeof(DWORD), 0);
    if (st) {
        DWORD v1 = 10, v2 = 25, ex = 0;
        pSta(st, L"alpha", 1, &v1, sizeof(v1));
        pSta(st, L"beta", 1, &v2, sizeof(v2));
        g_st_enum_count = 0;
        g_st_enum_extra_sum = 0;
        CHECK(pSte(st, &ex, sizeof(ex), st_enum_cb, 0x1234) && g_st_enum_count == 2 && g_st_enum_extra_sum == 35,
              "StringTableEnum enumerates entries and extra data");
        pStd(st);
    }

    /* C1: TEXTFILE_READ_BUFFER exact 12B (i386) / 24B (x64) layout without stack smash + embedded NUL */
    typedef struct {
        const WCHAR *TextBuffer;
        DWORD TextBufferSize;
        HANDLE FileHandle;
    } TEXTFILE_READ_BUFFER_TEST;
    typedef DWORD (WINAPI *raut_t)(HANDLE, TEXTFILE_READ_BUFFER_TEST *);
    typedef BOOL (WINAPI *dtfrb_t)(TEXTFILE_READ_BUFFER_TEST *);
    raut_t pRaut = (raut_t)GetProcAddress(sa, "ReadAsciiOrUnicodeTextFile");
    dtfrb_t pDtfrb = (dtfrb_t)GetProcAddress(sa, "DestroyTextFileReadBuffer");
    CHECK(sizeof(TEXTFILE_READ_BUFFER_TEST) == (sizeof(void *) == 8 ? 24u : 12u), "TEXTFILE_READ_BUFFER ABI size");
    if (pRaut && pDtfrb) {
        WCHAR tf[MAX_PATH];
        wsprintfW(tf, L"%s\\txt477.txt", tmp_dir);
        HANDLE htf = CreateFileW(tf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (htf != INVALID_HANDLE_VALUE) {
            static const char payload[7] = { 'A', 'B', '\0', 'C', 'D', 'E', 'F' };
            DWORD w = 0;
            WriteFile(htf, payload, sizeof(payload), &w, NULL);
            CloseHandle(htf);
        }
        HANDLE hr = CreateFileW(tf, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hr != INVALID_HANDLE_VALUE) {
            struct {
                BYTE guard_before[16];
                TEXTFILE_READ_BUFFER_TEST rb;
                BYTE guard_after[16];
            } frame;
            memset(&frame, 0xA5, sizeof(frame));
            DWORD rc = pRaut(hr, &frame.rb);
            int intact = 1;
            for (int i = 0; i < 16; i++) {
                if (frame.guard_before[i] != 0xA5 || frame.guard_after[i] != 0xA5) intact = 0;
            }
            CHECK(rc == 0 && intact && frame.rb.TextBuffer != NULL && frame.rb.TextBufferSize == 7 &&
                  frame.rb.TextBuffer[0] == L'A' && frame.rb.TextBuffer[2] == 0 && frame.rb.TextBuffer[6] == L'F',
                  "ReadAsciiOrUnicodeTextFile exact struct size + embedded NUL");
            CHECK(pDtfrb(&frame.rb) == TRUE, "DestroyTextFileReadBuffer");
            for (int i = 0; i < 16; i++) {
                if (frame.guard_before[i] != 0xA5 || frame.guard_after[i] != 0xA5) intact = 0;
            }
            CHECK(intact && frame.rb.TextBuffer == NULL, "DestroyTextFileReadBuffer preserves adjacent stack");
            CloseHandle(hr);
        }
        DeleteFileW(tf);
    }

    /* H4: DelimStringToMultiSz compacts consecutive/leading delimiters and writes explicit double-NUL */
    typedef DWORD (WINAPI *dsm_t)(WCHAR *, DWORD, WCHAR);
    dsm_t pDsm = (dsm_t)GetProcAddress(sa, "DelimStringToMultiSz");
    if (pDsm) {
        WCHAR dbuf[16];
        for (int i = 0; i < 16; i++) dbuf[i] = 0x5555;
        lstrcpyW(dbuf, L";a;;bc;");
        DWORD cnt = pDsm(dbuf, 16, L';');
        /* Expected compacted MULTI_SZ: "a\0bc\0\0" */
        CHECK(cnt == 2 && dbuf[0] == L'a' && dbuf[1] == 0 && dbuf[2] == L'b' &&
              dbuf[3] == L'c' && dbuf[4] == 0 && dbuf[5] == 0,
              "DelimStringToMultiSz compacts delimiters + double-NUL terminates");
        WCHAR tiny[2] = { L'a', 0 };
        CHECK(pDsm(tiny, 1, L';') == 0, "DelimStringToMultiSz rejects size < 2");
        CHECK(pDsm(tiny, 2, L';') == 0, "DelimStringToMultiSz rejects buffer too small for double-NUL");

        /* R2-H1: unsigned-underflow canary test (token 1 leaves w == str_size - 1, token 2 must NOT OOB write) */
        struct {
            WCHAR buf[5];
            WCHAR canary[4];
        } uflow = { { L'a', L'b', L'c', L';', L'd' }, { 0xCAFE, 0xCAFE, 0xCAFE, 0xCAFE } };
        CHECK(pDsm(uflow.buf, 5, L';') == 0 &&
              uflow.canary[0] == 0xCAFE && uflow.canary[1] == 0xCAFE &&
              uflow.canary[2] == 0xCAFE && uflow.canary[3] == 0xCAFE &&
              uflow.buf[4] == 0,
              "DelimStringToMultiSz prevents unsigned underflow OOB write");
    }

    /* M1 + R2-L1: pSetupMakeSurePathExists normalizes forward slashes, allows C:\foo.txt, denies Z:\ host writes */
    typedef DWORD (WINAPI *mspe_t)(const WCHAR *);
    mspe_t pMspe = (mspe_t)GetProcAddress(sa, "pSetupMakeSurePathExists");
    if (pMspe) {
        CHECK(pMspe(L"Z:\\tmp\\must_not_create_477\\f.txt") == ERROR_ACCESS_DENIED,
              "pSetupMakeSurePathExists denies Z:\\ write");
        CHECK(pMspe(L"Z:\\foo.txt") == ERROR_ACCESS_DENIED,
              "pSetupMakeSurePathExists denies Z:\\foo.txt");
        CHECK(pMspe(L"C:\\foo.txt") == 0,
              "pSetupMakeSurePathExists allows root-level C:\\foo.txt");
        CHECK(pMspe(L"C:/windows/temp/mspe_477_fwd/sub/file.txt") == 0,
              "pSetupMakeSurePathExists handles forward slashes on C:");
        DWORD attr = GetFileAttributesW(L"C:\\windows\\temp\\mspe_477_fwd\\sub");
        CHECK(attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY),
              "pSetupMakeSurePathExists created forward-slash directory");
        RemoveDirectoryW(L"C:\\windows\\temp\\mspe_477_fwd\\sub");
        RemoveDirectoryW(L"C:\\windows\\temp\\mspe_477_fwd");
    }
}

static void test_part2_stubs_and_msacm(void)
{
    /* CheckSignatureInFile & SystemFunction035 */
    HMODULE adv = LoadLibraryA("advapi32.dll");
    HMODULE csp = LoadLibraryA("cryptsp.dll");
    CHECK(adv && csp, "load advapi32 + cryptsp");
    typedef BOOL (WINAPI *csig_t)(const char *);
    csig_t pCsig = (csig_t)GetProcAddress(csp, "CheckSignatureInFile");
    csig_t pSf35 = (csig_t)GetProcAddress(adv, "SystemFunction035");
    CHECK(pCsig && pSf35, "CheckSignatureInFile + SystemFunction035 exported");
    if (pCsig && pSf35) {
        SetLastError(0);
        CHECK(!pCsig(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "CheckSignatureInFile NULL");
        SetLastError(0);
        CHECK(!pSf35("") && GetLastError() == ERROR_INVALID_PARAMETER, "SystemFunction035 empty");
        SetLastError(0);
        CHECK(!pSf35("C:\\definitely_missing_477.dll") && GetLastError() == ERROR_FILE_NOT_FOUND,
              "SystemFunction035 missing file");
        char self[MAX_PATH] = { 0 };
        GetModuleFileNameA(NULL, self, MAX_PATH);
        CHECK(pCsig(self) == TRUE, "CheckSignatureInFile on own PE succeeds");
        CHECK(pSf35("C:\\windows\\system32\\rsaenh.dll") == TRUE, "SystemFunction035 on system32 rsaenh.dll");

        /* Non-PE garbage & ASCII '0...' text fail with ERROR_INVALID_DATA; valid PKCS#7 DER succeeds */
        char tdir[MAX_PATH], badf[MAX_PATH], zerof[MAX_PATH], catf[MAX_PATH];
        GetTempPathA(MAX_PATH, tdir);
        wsprintfA(badf, "%s\\bad477.bin", tdir);
        wsprintfA(zerof, "%s\\zero477.txt", tdir);
        wsprintfA(catf, "%s\\ok477.cat", tdir);
        HANDLE hb = CreateFileA(badf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hb != INVALID_HANDLE_VALUE) {
            DWORD w = 0; WriteFile(hb, "NOT_A_PE_OR_CAT", 15, &w, NULL); CloseHandle(hb);
        }
        SetLastError(0);
        CHECK(!pCsig(badf) && GetLastError() == ERROR_INVALID_DATA, "CheckSignatureInFile rejects garbage");
        HANDLE hz = CreateFileA(zerof, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hz != INVALID_HANDLE_VALUE) {
            DWORD w = 0; WriteFile(hz, "0123456789", 10, &w, NULL); CloseHandle(hz);
        }
        SetLastError(0);
        CHECK(!pCsig(zerof) && GetLastError() == ERROR_INVALID_DATA, "CheckSignatureInFile rejects ASCII '0' text");
        HANDLE hc = CreateFileA(catf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hc != INVALID_HANDLE_VALUE) {
            /* Minimal PKCS#7 ContentInfo DER SEQUENCE + OID 1.2.840.113549.1.7.2 (signedData) */
            BYTE der[13] = { 0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02 };
            DWORD w = 0; WriteFile(hc, der, sizeof(der), &w, NULL); CloseHandle(hc);
        }
        CHECK(pCsig(catf) == TRUE, "CheckSignatureInFile accepts valid PKCS#7 DER catalog");
        DeleteFileA(badf);
        DeleteFileA(zerof);
        DeleteFileA(catf);
    }

    /* QueryWindows31FilesMigration + SynchronizeWindows31FilesAndWindowsNTRegistry (H3: DWORD_PTR) */
    typedef BOOL (WINAPI *qw31_t)(DWORD);
    typedef BOOL (WINAPI *sw31_t)(DWORD, DWORD, DWORD_PTR, DWORD_PTR);
    qw31_t pQw31 = (qw31_t)GetProcAddress(adv, "QueryWindows31FilesMigration");
    sw31_t pSw31 = (sw31_t)GetProcAddress(adv, "SynchronizeWindows31FilesAndWindowsNTRegistry");
    CHECK(pQw31 && pSw31, "Win31 migration exports");
    if (pQw31 && pSw31) {
        SetLastError(0);
        CHECK(!pQw31(0) && GetLastError() == ERROR_INVALID_PARAMETER, "QueryWindows31FilesMigration(0) invalid");
        SetLastError(0);
        CHECK(!pQw31(0x10) && GetLastError() == ERROR_INVALID_PARAMETER, "QueryWindows31FilesMigration bad flag");
        SetLastError(99);
        CHECK(!pQw31(1) && GetLastError() == 0, "QueryWindows31FilesMigration(1) clean FALSE");
        SetLastError(0);
        CHECK(!pSw31(0xFFFF, 0, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "SyncWin31 invalid action");
        CHECK(pSw31(1, 0, 0, 0) == TRUE, "SyncWin31 valid args");
        /* H3: opaque integer context and >4GiB 64-bit DWORD_PTR values must succeed */
        DWORD_PTR hi_ctx = (sizeof(void *) == 8) ? (DWORD_PTR)0x123456789ULL : (DWORD_PTR)0x12345u;
        CHECK(pSw31(1, 0, hi_ctx, (DWORD_PTR)0x42u) == TRUE, "SyncWin31 accepts DWORD_PTR + opaque context");
    }

    /* SaferiIsExecutableFileType guard-page unterminated wide string (scan-safe-strnlen.md) */
    typedef BOOL (WINAPI *saferi_t)(const WCHAR *, BOOLEAN);
    saferi_t pSaferi = (saferi_t)GetProcAddress(adv, "SaferiIsExecutableFileType");
    if (pSaferi) {
        BYTE *mem = (BYTE *)VirtualAlloc(NULL, 65536 + 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (mem) {
            DWORD oldp = 0;
            WCHAR *wp = (WCHAR *)mem;
            for (int i = 0; i < 32767; i++) wp[i] = L'x';
            wp[32767] = L'.'; /* ends with '.' abutting guard page */
            VirtualProtect(mem + 65536, 4096, PAGE_NOACCESS, &oldp);
            CHECK(pSaferi(wp, FALSE) == FALSE, "SaferiIsExecutableFileType guard-page unterminated '.' safe");
            VirtualFree(mem, 0, MEM_RELEASE);
        }
    }

    /* NotifyBootConfigStatus */
    typedef BOOL (WINAPI *nbcs_t)(BOOL);
    nbcs_t pNbcs = (nbcs_t)GetProcAddress(adv, "NotifyBootConfigStatus");
    CHECK(pNbcs != NULL, "NotifyBootConfigStatus exported");
    if (pNbcs) {
        SetLastError(0);
        CHECK(!pNbcs(TRUE) && GetLastError() == ERROR_BOOT_ALREADY_ACCEPTED, "NotifyBootConfigStatus(TRUE)");
        SetLastError(0);
        CHECK(!pNbcs(FALSE) && GetLastError() == ERROR_BOOT_ALREADY_ACCEPTED, "NotifyBootConfigStatus(FALSE)");
    }

    /* mscoree!_CorValidateImage + _CorImageUnloading */
    int created_markers = 0;
    const char *fdir = (sizeof(void *) == 8)
        ? "C:\\windows\\Microsoft.NET\\Framework64\\v4.0.30319"
        : "C:\\windows\\Microsoft.NET\\Framework\\v4.0.30319";
    char m1[MAX_PATH], m2[MAX_PATH];
    wsprintfA(m1, "%s\\mscoreei.dll", fdir);
    wsprintfA(m2, "%s\\clr.dll", fdir);
    if (GetFileAttributesA(m1) == INVALID_FILE_ATTRIBUTES || GetFileAttributesA(m2) == INVALID_FILE_ATTRIBUTES) {
        CreateDirectoryA("C:\\windows\\Microsoft.NET", NULL);
        CreateDirectoryA((sizeof(void *) == 8) ? "C:\\windows\\Microsoft.NET\\Framework64"
                                               : "C:\\windows\\Microsoft.NET\\Framework", NULL);
        CreateDirectoryA(fdir, NULL);
        HANDLE h1 = CreateFileA(m1, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h1 != INVALID_HANDLE_VALUE) { CloseHandle(h1); created_markers |= 1; }
        HANDLE h2 = CreateFileA(m2, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h2 != INVALID_HANDLE_VALUE) { CloseHandle(h2); created_markers |= 2; }
    }
    HMODULE ms = LoadLibraryA("mscoree.dll");
    CHECK(ms != NULL, "mscoree.dll loaded");
    if (ms) {
        typedef LONG (WINAPI *cvi_t)(void **, const WCHAR *);
        typedef void (WINAPI *ciu_t)(void *);
        cvi_t pCvi = (cvi_t)GetProcAddress(ms, "_CorValidateImage");
        ciu_t pCiu = (ciu_t)GetProcAddress(ms, "_CorImageUnloading");
        CHECK(pCvi && pCiu, "_CorValidateImage + _CorImageUnloading exported");
        if (pCvi && pCiu) {
            void *base = GetModuleHandleA(NULL);
            void *none = NULL;
            CHECK(pCvi(&base, L"test.exe") == 0, "_CorValidateImage valid base");
            CHECK(pCvi(&none, L"test.exe") != 0, "_CorValidateImage NULL *base");
            CHECK(pCvi(NULL, NULL) != 0, "_CorValidateImage NULL ptr");
            pCiu(base);
            pCiu(NULL);
            pCiu((void *)(ULONG_PTR)0x1000); /* safely probes unmapped pointer */
            CHECK(1, "_CorImageUnloading valid/NULL/unmapped safe");
        }
        FreeLibrary(ms);
    }
    if (created_markers & 1) DeleteFileA(m1);
    if (created_markers & 2) DeleteFileA(m2);

    /* msacm32!acmMessage32 */
    HMODULE acm = LoadLibraryA("msacm32.dll");
    CHECK(acm != NULL, "load msacm32.dll");
    if (acm) {
        typedef DWORD (WINAPI *acm_msg32_t)(DWORD_PTR, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR, DWORD_PTR);
        acm_msg32_t pMsg32 = (acm_msg32_t)GetProcAddress(acm, "acmMessage32");
        CHECK(pMsg32 != NULL, "msacm32!acmMessage32 exported");
        if (pMsg32) {
            CHECK(pMsg32(0, 0, 0, 0, 0, 0) == MMSYSERR_INVALPARAM, "acmMessage32 msg=0 -> INVALPARAM");
            CHECK(pMsg32(0, 1, 0, 0, 0, 0) == MMSYSERR_NOTSUPPORTED, "acmMessage32 null handle -> NOTSUPPORTED");
            CHECK(pMsg32((DWORD_PTR)0x123456, 8, 0, 0, 0, 0) == MMSYSERR_INVALHANDLE, "acmMessage32 bad handle -> INVALHANDLE");
        }
        FreeLibrary(acm);
    }
    FreeLibrary(csp);
    FreeLibrary(adv);
}

int main(void)
{
    HMODULE sa = LoadLibraryA("setupapi.dll");
    CHECK(sa != NULL, "LoadLibraryA(setupapi.dll)");
    if (sa) {
        test_setupapi_eat_617(sa);
        test_setupdi_apis(sa);
        test_cm_and_setup_inf_apis(sa);
        FreeLibrary(sa);
    }
    test_part2_stubs_and_msacm();
    printf("setupapi_and_stubs_477: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("SETUPAPI_AND_STUBS_477 OK\n");
    return g_fail ? 1 : 0;
}
