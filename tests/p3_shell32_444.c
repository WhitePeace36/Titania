/*
 * Comprehensive Win32 test for Topic 444 (P3-4 shell32 100% REAL-Wine closure):
 * exercises PIDLs, IShellFolder/IShellFolder2, SHBindTo*, IShellItem/IShellItem2/IShellItemArray,
 * CIDA IDataObject, temporary properties, environment substitution, escapes, drives/dirs/paths,
 * recycle bin, FindExecutable/command template/UNC, SHReg*, SHPropStg*, COM/moniker,
 * icons/IImageList, DAD_*, Shell_MergeMenus, context menu & shell view, PropSheetExtArray,
 * IEnumAssocHandlers, SHChangeNotification_Lock/Unlock, settings/cabinet/policies/localized names,
 * unread mail, SHGetNewLinkInfo, printers, shlwapi forwarders, and 202-export resolution.
 */
#define _WIN32_IE 0x0A00
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <shlobj.h>
#include <shellapi.h>
#include <shlwapi.h>
#include <commoncontrols.h>
#include <stdio.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, msg, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%d]: " msg "\n", __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

/* ------------------------------------------------------------------ 1. All 202 exports resolve */
static void test_export_resolution(HMODULE sh32)
{
    static const char *const kNames[] = {
        "CDefFolderMenu_Create2", "CIDLData_CreateFromIDArray",
        "DAD_AutoScroll", "DAD_DragEnterEx", "DAD_DragLeave", "DAD_DragMove",
        "DAD_SetDragImage", "DAD_ShowDragImage",
        "DoEnvironmentSubst", "DoEnvironmentSubstA", "DoEnvironmentSubstW",
        "DriveType", "DuplicateIcon",
        "ExtractAssociatedIconA", "ExtractAssociatedIconExA", "ExtractAssociatedIconExW", "ExtractAssociatedIconW",
        "ExtractIconEx", "ExtractVersionResource16W",
        "FindExecutableA", "FindExecutableW", "FreeIconList", "GetFileNameFromBrowse",
        "ILAppendID", "ILCloneFirst", "ILCombine", "ILCreateFromPath",
        "ILFindChild", "ILGetNext", "ILIsParent", "ILRemoveLastID", "ILSaveToStream",
        "InitNetworkAddressControl", "IsLFNDrive", "IsLFNDriveA", "IsLFNDriveW", "IsNetDrive",
        "PathCleanupSpec", "PathGetShortPath", "PathIsExe", "PathMakeUniqueName",
        "PathQualify", "PathResolve", "PathYetAnotherMakeUniqueName",
        "PickIconDlg", "Printer_LoadIconsW", "Printers_RegisterWindowW", "Printers_UnregisterWindow",
        "ReadCabinetState", "RealDriveType", "RegenerateUserEnvironment", "RestartDialog",
        "SHAddFromPropSheetExtArray", "SHAlloc", "SHAssocEnumHandlers", "SHAssocEnumHandlersForProtocolByApplication",
        "SHBindToFolderIDListParent", "SHBindToObject", "SHBindToParent", "SHBrowseForFolder",
        "SHCLSIDFromString", "SHChangeNotification_Lock", "SHChangeNotification_Unlock",
        "SHCloneSpecialIDList", "SHCoCreateInstance", "SHCreateDataObject", "SHCreateDefaultContextMenu",
        "SHCreateFileExtractIconW", "SHCreateItemFromRelativeName", "SHCreateItemInKnownFolder",
        "SHCreateItemWithParent", "SHCreatePropSheetExtArray", "SHCreateQueryCancelAutoPlayMoniker",
        "SHCreateShellFolderView", "SHCreateShellFolderViewEx", "SHCreateShellItem",
        "SHCreateShellItemArray", "SHCreateShellItemArrayFromDataObject",
        "SHCreateShellItemArrayFromIDLists", "SHCreateShellItemArrayFromShellItem",
        "SHCreateStdEnumFmtEtc", "SHDefExtractIconA", "SHDefExtractIconW",
        "SHDestroyPropSheetExtArray", "SHDoDragDrop",
        "SHEmptyRecycleBinA", "SHEmptyRecycleBinW", "SHEnumerateUnreadMailAccountsW",
        "SHEvaluateSystemCommandTemplate", "SHFindFiles", "SHFind_InitMenuPopup",
        "SHFlushSFCache", "SHFormatDrive", "SHFree",
        "SHGetDataFromIDListA", "SHGetDataFromIDListW", "SHGetFileInfo",
        "SHGetFolderLocation", "SHGetFolderPathEx", "SHGetIconOverlayIndexA", "SHGetIconOverlayIndexW",
        "SHGetImageList", "SHGetItemFromDataObject", "SHGetItemFromObject",
        "SHGetKnownFolderIDList", "SHGetKnownFolderItem", "SHGetLocalizedName", "SHGetNameFromIDList",
        "SHGetNewLinkInfo", "SHGetNewLinkInfoA", "SHGetNewLinkInfoW", "SHGetPathFromIDList",
        "SHGetPropertyStoreFromParsingName", "SHGetRealIDL", "SHGetSetFolderCustomSettings",
        "SHGetSetSettings", "SHGetSettings", "SHHandleUpdateImage",
        "SHHelpShortcuts_RunDLL", "SHHelpShortcuts_RunDLLA", "SHHelpShortcuts_RunDLLW",
        "SHILCreateFromPath", "SHIsFileAvailableOffline", "SHLimitInputEdit", "SHLoadInProc",
        "SHLoadNonloadedIconOverlayIdentifiers", "SHMapPIDLToSystemImageListIndex",
        "SHMultiFileProperties", "SHObjectProperties", "SHPathPrepareForWriteA", "SHPathPrepareForWriteW",
        "SHPropStgCreate", "SHPropStgReadMultiple", "SHPropStgWriteMultiple",
        "SHQueryRecycleBinA", "SHQueryRecycleBinW",
        "SHRegCloseKey", "SHRegDeleteKeyW", "SHRegOpenKeyA", "SHRegOpenKeyW",
        "SHRegQueryValueA", "SHRegQueryValueExA", "SHRegQueryValueExW", "SHRegQueryValueW",
        "SHRemoveLocalizedName", "SHReplaceFromPropSheetExtArray", "SHRestricted",
        "SHSetLocalizedName", "SHSetTemporaryPropertyForItem", "SHSetUnreadMailCountW",
        "SHShellFolderView_Message", "SHSimpleIDListFromPath",
        "SHUpdateImageA", "SHUpdateImageW", "SHUpdateRecycleBinIcon", "SHValidateUNC",
        "SheChangeDirA", "SheChangeDirW", "SheGetDirA", "SheGetDirW",
        "ShellAboutA", "ShellAboutW",
        "ShellExec_RunDLL", "ShellExec_RunDLLA", "ShellExec_RunDLLW", "ShellExecuteEx",
        "ShellHookProc", "Shell_GetCachedImageIndex", "Shell_GetCachedImageIndexA",
        "Shell_GetCachedImageIndexW", "Shell_GetImageLists", "Shell_MergeMenus",
        "SignalFileOpen",
        "StrChrA", "StrChrIA", "StrChrIW", "StrCmpNA", "StrCmpNIA", "StrCmpNIW", "StrCmpNW",
        "StrCpyNW", "StrRChrA", "StrRChrIA", "StrRChrIW", "StrRChrW", "StrRStrIA",
        "StrStrA", "StrStrIA", "StrStrW",
        "Win32DeleteFile", "CheckEscapesA", "CheckEscapesW",
        "Control_FillCache_RunDLL", "Control_FillCache_RunDLLA", "Control_FillCache_RunDLLW",
        "Control_RunDLL", "Control_RunDLLA", "Control_RunDLLW",
        "OpenAs_RunDLL", "OpenAs_RunDLLA", "OpenAs_RunDLLW",
        "WOWShellExecute",
    };
    int n = (int)(sizeof(kNames) / sizeof(kNames[0]));
    for (int i = 0; i < n; i++) {
        FARPROC p = GetProcAddress(sh32, kNames[i]);
        CHECK(p != NULL, "missing shell32 export: %s", kNames[i]);
    }
    /* Key ordinal lookups */
    static const WORD kOrds[] = { 17, 19, 23, 24, 25, 27, 28, 64, 67, 71, 74, 75, 83, 89, 100, 153, 154, 171, 195, 196, 524, 644, 645, 654, 701, 727 };
    for (size_t i = 0; i < sizeof(kOrds) / sizeof(kOrds[0]); i++) {
        FARPROC p = GetProcAddress(sh32, MAKEINTRESOURCEA(kOrds[i]));
        CHECK(p != NULL, "missing shell32 ordinal #%u", (unsigned)kOrds[i]);
    }
}

/* ------------------------------------------------------------------ 2. PIDLs, IShellFolder, IShellItem, CIDA */
static void test_pidl_and_items(HMODULE sh32, const WCHAR *tmpDir, const WCHAR *tmpFile)
{
    typedef void *(WINAPI *shalloc_t)(SIZE_T);
    typedef void (WINAPI *shfree_t)(void *);
    typedef LPITEMIDLIST (WINAPI *il_append_t)(LPITEMIDLIST, LPCSHITEMID, BOOL);
    typedef LPITEMIDLIST (WINAPI *il_clonefirst_t)(LPCITEMIDLIST);
    typedef LPITEMIDLIST (WINAPI *il_combine_t)(LPCITEMIDLIST, LPCITEMIDLIST);
    typedef LPITEMIDLIST (WINAPI *il_findchild_t)(LPCITEMIDLIST, LPCITEMIDLIST);
    typedef LPITEMIDLIST (WINAPI *il_getnext_t)(LPCITEMIDLIST);
    typedef BOOL (WINAPI *il_isparent_t)(LPCITEMIDLIST, LPCITEMIDLIST, BOOL);
    typedef BOOL (WINAPI *il_removelast_t)(LPITEMIDLIST);
    typedef HRESULT (WINAPI *il_save_t)(IStream *, LPCITEMIDLIST);
    typedef HRESULT (WINAPI *shil_create_t)(LPCWSTR, LPITEMIDLIST *, DWORD *);
    typedef LPITEMIDLIST (WINAPI *shsimple_t)(LPCWSTR);

    shalloc_t pSHAlloc = (shalloc_t)GetProcAddress(sh32, "SHAlloc");
    shfree_t pSHFree = (shfree_t)GetProcAddress(sh32, "SHFree");
    il_append_t pILAppendID = (il_append_t)GetProcAddress(sh32, "ILAppendID");
    il_clonefirst_t pILCloneFirst = (il_clonefirst_t)GetProcAddress(sh32, "ILCloneFirst");
    il_combine_t pILCombine = (il_combine_t)GetProcAddress(sh32, "ILCombine");
    il_findchild_t pILFindChild = (il_findchild_t)GetProcAddress(sh32, "ILFindChild");
    il_getnext_t pILGetNext = (il_getnext_t)GetProcAddress(sh32, "ILGetNext");
    il_isparent_t pILIsParent = (il_isparent_t)GetProcAddress(sh32, "ILIsParent");
    il_removelast_t pILRemoveLastID = (il_removelast_t)GetProcAddress(sh32, "ILRemoveLastID");
    il_save_t pILSaveToStream = (il_save_t)GetProcAddress(sh32, "ILSaveToStream");
    shil_create_t pSHILCreateFromPath = (shil_create_t)GetProcAddress(sh32, "SHILCreateFromPath");
    shsimple_t pSHSimpleIDListFromPath = (shsimple_t)GetProcAddress(sh32, "SHSimpleIDListFromPath");

    void *mem = pSHAlloc(64);
    CHECK(mem != NULL, "SHAlloc(64)");
    pSHFree(mem);

    /* Multi-item synthetic PIDLs + ILAppendID standalone SHITEMID (no trailing 0!) */
    BYTE raw1[6] = { 6, 0, 'A', 'B', 'C', 'D' };
    BYTE raw2[8] = { 8, 0, '1', '2', '3', '4', '5', '6' };
    LPITEMIDLIST p1 = pILAppendID(NULL, (LPCSHITEMID)raw1, TRUE);
    CHECK(p1 != NULL && ILGetSize(p1) == 8, "ILAppendID(NULL, raw1) size=%u", p1 ? ILGetSize(p1) : 0);
    LPITEMIDLIST p12 = pILAppendID(ILClone(p1), (LPCSHITEMID)raw2, TRUE);
    CHECK(p12 != NULL && ILGetSize(p12) == 16, "ILAppendID append size=%u", p12 ? ILGetSize(p12) : 0);
    LPITEMIDLIST p21 = pILAppendID(ILClone(p1), (LPCSHITEMID)raw2, FALSE);
    CHECK(p21 != NULL && p21->mkid.cb == 8, "ILAppendID prepend cb=%u", p21 ? p21->mkid.cb : 0);

    LPITEMIDLIST next = pILGetNext(p12);
    CHECK(next != NULL && next->mkid.cb == 8, "ILGetNext");
    LPITEMIDLIST first = pILCloneFirst(p12);
    CHECK(first != NULL && ILGetSize(first) == 8 && first->mkid.cb == 6, "ILCloneFirst");
    CHECK(pILIsParent(p1, p12, TRUE), "ILIsParent immediate");
    CHECK(pILIsParent(p12, p12, FALSE), "ILIsParent equal non-immediate is TRUE on Win11");
    CHECK(!pILIsParent(p12, p12, TRUE), "ILIsParent equal immediate is FALSE");
    LPITEMIDLIST child = pILFindChild(p1, p12);
    CHECK(child != NULL && child->mkid.cb == 8, "ILFindChild");

    LPITEMIDLIST combined = pILCombine(p1, child);
    CHECK(combined != NULL && ILGetSize(combined) == 16 && memcmp(combined, p12, 16) == 0, "ILCombine");
    CHECK(pILRemoveLastID(combined) && ILGetSize(combined) == 8, "ILRemoveLastID #1");
    CHECK(pILRemoveLastID(combined) && ILGetSize(combined) == 2, "ILRemoveLastID #2 -> desktop");
    CHECK(!pILRemoveLastID(combined), "ILRemoveLastID on desktop returns FALSE");

    /* ILSaveToStream */
    IStream *stm = NULL;
    CHECK(SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) && stm != NULL, "CreateStreamOnHGlobal");
    if (stm) {
        CHECK(SUCCEEDED(pILSaveToStream(stm, p12)), "ILSaveToStream");
        LARGE_INTEGER z = { { 0 } };
        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
        USHORT saved_len = 0;
        ULONG rd = 0;
        IStream_Read(stm, &saved_len, 2, &rd);
        CHECK(rd == 2 && saved_len == 16, "ILSaveToStream length=%u", (unsigned)saved_len);
        IStream_Release(stm);
    }
    pSHFree(p1); pSHFree(p12); pSHFree(p21); pSHFree(first); pSHFree(combined);

    /* Path-based PIDLs & SHGetDesktopFolder & SHBindTo* */
    DWORD attrs = SFGAO_FILESYSTEM | SFGAO_FOLDER;
    LPITEMIDLIST pidlDir = NULL, pidlFile = NULL;
    CHECK(SUCCEEDED(pSHILCreateFromPath(tmpDir, &pidlDir, &attrs)), "SHILCreateFromPath(dir)");
    CHECK((attrs & SFGAO_FOLDER) != 0, "SHILCreateFromPath folder attr");
    CHECK(SUCCEEDED(pSHILCreateFromPath(tmpFile, &pidlFile, NULL)), "SHILCreateFromPath(file)");
    CHECK(pILIsParent(pidlDir, pidlFile, TRUE), "ILIsParent(dir, file)");

    LPITEMIDLIST simp = pSHSimpleIDListFromPath(L"C:\\nonexistent_444_dir\\ghost.txt");
    CHECK(simp != NULL, "SHSimpleIDListFromPath");
    if (simp) {
        WCHAR buf[MAX_PATH] = { 0 };
        CHECK(SHGetPathFromIDListW(simp, buf) && wcsstr(buf, L"ghost.txt") != NULL, "SHSimpleIDListFromPath path");
        pSHFree(simp);
    }

    IShellFolder *desktop = NULL;
    CHECK(SUCCEEDED(SHGetDesktopFolder(&desktop)) && desktop != NULL, "SHGetDesktopFolder");
    if (desktop) {
        IShellFolder *bound = NULL;
        CHECK(SUCCEEDED(SHBindToObject(desktop, pidlDir, NULL, &IID_IShellFolder, (void **)&bound)) && bound != NULL, "SHBindToObject");
        if (bound) {
            WIN32_FIND_DATAW fdw = { 0 };
            CHECK(SUCCEEDED(SHGetDataFromIDListW(desktop, pidlFile, SHGDFIL_FINDDATA, &fdw, sizeof(fdw))), "SHGetDataFromIDListW");
            CHECK(wcsstr(fdw.cFileName, L"test444.txt") != NULL, "SHGetDataFromIDListW filename");
            WIN32_FIND_DATAA fda = { 0 };
            CHECK(SUCCEEDED(SHGetDataFromIDListA(desktop, pidlFile, SHGDFIL_FINDDATA, &fda, sizeof(fda))), "SHGetDataFromIDListA");
            CHECK(strstr(fda.cFileName, "test444.txt") != NULL, "SHGetDataFromIDListA filename");
            SHDESCRIPTIONID did = { 0 };
            CHECK(SUCCEEDED(SHGetDataFromIDListW(desktop, pidlFile, SHGDFIL_DESCRIPTIONID, &did, sizeof(did))), "SHGetDataFromIDListW DESCID");
            CHECK(did.dwDescriptionId == SHDID_FS_FILE, "SHDID_FS_FILE");
            /* Small buffer must fail */
            CHECK(FAILED(SHGetDataFromIDListW(desktop, pidlFile, SHGDFIL_FINDDATA, &fdw, 4)), "SHGetDataFromIDListW small buf fails");

            IShellFolder *parent = NULL;
            LPCITEMIDLIST last = NULL;
            CHECK(SUCCEEDED(SHBindToParent(pidlFile, &IID_IShellFolder, (void **)&parent, &last)) && parent != NULL && last != NULL, "SHBindToParent");
            if (parent) IShellFolder_Release(parent);

            LPITEMIDLIST realIdl = NULL;
            CHECK(SUCCEEDED(SHGetRealIDL(desktop, pidlFile, &realIdl)) && realIdl != NULL, "SHGetRealIDL");
            if (realIdl) pSHFree(realIdl);
            IShellFolder_Release(bound);
        }
        IShellFolder_Release(desktop);
    }

    WCHAR *dispName = NULL;
    CHECK(SUCCEEDED(SHGetNameFromIDList(pidlFile, SIGDN_FILESYSPATH, &dispName)) && dispName != NULL, "SHGetNameFromIDList");
    if (dispName) {
        CHECK(wcsstr(dispName, L"test444.txt") != NULL, "SHGetNameFromIDList content");
        CoTaskMemFree(dispName);
    }

    /* Known/Special folder PIDLs & Items */
    LPITEMIDLIST kfPidl = NULL;
    CHECK(SUCCEEDED(SHGetKnownFolderIDList(&FOLDERID_Desktop, 0, NULL, &kfPidl)) && kfPidl != NULL, "SHGetKnownFolderIDList");
    if (kfPidl) pSHFree(kfPidl);
    IShellItem *kfItem = NULL;
    CHECK(SUCCEEDED(SHGetKnownFolderItem(&FOLDERID_Documents, 0, NULL, &IID_IShellItem, (void **)&kfItem)) && kfItem != NULL, "SHGetKnownFolderItem");
    if (kfItem) IShellItem_Release(kfItem);
    LPITEMIDLIST sfLoc = NULL;
    CHECK(SUCCEEDED(SHGetFolderLocation(NULL, CSIDL_DESKTOP, NULL, 0, &sfLoc)) && sfLoc != NULL, "SHGetFolderLocation");
    if (sfLoc) pSHFree(sfLoc);
    LPITEMIDLIST sfClone = SHCloneSpecialIDList(NULL, CSIDL_PERSONAL, TRUE);
    CHECK(sfClone != NULL, "SHCloneSpecialIDList");
    if (sfClone) pSHFree(sfClone);

    typedef HRESULT (WINAPI *sgfpe_t)(REFKNOWNFOLDERID, DWORD, HANDLE, LPWSTR, DWORD);
    sgfpe_t pSHGetFolderPathEx = (sgfpe_t)GetProcAddress(sh32, "SHGetFolderPathEx");
    WCHAR kfBuf[MAX_PATH] = { 0 };
    CHECK(SUCCEEDED(pSHGetFolderPathEx(&FOLDERID_Documents, 0, NULL, kfBuf, MAX_PATH)) && kfBuf[0] != 0, "SHGetFolderPathEx");
    CHECK(FAILED(pSHGetFolderPathEx(&FOLDERID_Documents, 0, NULL, kfBuf, 2)), "SHGetFolderPathEx small buf fails");

    /* IShellItem / IShellItemArray / CIDA IDataObject / Temp PropertyStore */
    IShellItem *itDir = NULL, *itFile = NULL, *itRel = NULL;
    CHECK(SUCCEEDED(SHCreateShellItem(NULL, NULL, pidlDir, &itDir)) && itDir != NULL, "SHCreateShellItem(dir)");
    CHECK(SUCCEEDED(SHCreateItemWithParent(NULL, NULL, pidlFile, &IID_IShellItem, (void **)&itFile)) && itFile != NULL, "SHCreateItemWithParent");
    CHECK(SUCCEEDED(SHCreateItemFromRelativeName(itDir, L"test444.txt", NULL, &IID_IShellItem, (void **)&itRel)) && itRel != NULL, "SHCreateItemFromRelativeName");

    IShellItem *fromObj = NULL;
    CHECK(SUCCEEDED(SHGetItemFromObject((IUnknown *)itFile, &IID_IShellItem, (void **)&fromObj)) && fromObj != NULL, "SHGetItemFromObject");
    if (fromObj) IShellItem_Release(fromObj);

    IShellItemArray *arr1 = NULL, *arr2 = NULL;
    CHECK(SUCCEEDED(SHCreateShellItemArrayFromShellItem(itFile, &IID_IShellItemArray, (void **)&arr1)) && arr1 != NULL, "SHCreateShellItemArrayFromShellItem");
    if (arr1) {
        DWORD cnt = 0;
        CHECK(SUCCEEDED(IShellItemArray_GetCount(arr1, &cnt)) && cnt == 1, "arr1 count==1");
        IShellItemArray_Release(arr1);
    }
    LPCITEMIDLIST idls[2] = { pidlDir, pidlFile };
    CHECK(SUCCEEDED(SHCreateShellItemArrayFromIDLists(2, idls, &arr2)) && arr2 != NULL, "SHCreateShellItemArrayFromIDLists");
    if (arr2) {
        DWORD cnt = 0;
        CHECK(SUCCEEDED(IShellItemArray_GetCount(arr2, &cnt)) && cnt == 2, "arr2 count==2");
        IShellItemArray_Release(arr2);
    }

    IDataObject *dto = NULL;
    CHECK(SUCCEEDED(SHCreateDataObject(NULL, 2, idls, NULL, &IID_IDataObject, (void **)&dto)) && dto != NULL, "SHCreateDataObject");
    if (dto) {
        IShellItemArray *arr3 = NULL;
        CHECK(SUCCEEDED(SHCreateShellItemArrayFromDataObject(dto, &IID_IShellItemArray, (void **)&arr3)) && arr3 != NULL, "SHCreateShellItemArrayFromDataObject");
        if (arr3) {
            DWORD cnt = 0;
            CHECK(SUCCEEDED(IShellItemArray_GetCount(arr3, &cnt)) && cnt == 2, "arr3 count==2");
            IShellItemArray_Release(arr3);
        }
        IShellItem *single = NULL;
        CHECK(FAILED(SHGetItemFromDataObject(dto, DOGIF_ONLY_IF_ONE, &IID_IShellItem, (void **)&single)), "DOGIF_ONLY_IF_ONE rejects 2 items");
        CHECK(SUCCEEDED(SHGetItemFromDataObject(dto, DOGIF_DEFAULT, &IID_IShellItem, (void **)&single)) && single != NULL, "SHGetItemFromDataObject");
        if (single) IShellItem_Release(single);
        IDataObject_Release(dto);
    }

    /* Temporary property round-trip via SHSetTemporaryPropertyForItem + SHGetPropertyStoreFromParsingName */
    typedef HRESULT (WINAPI *set_temp_t)(IShellItem *, REFPROPERTYKEY, REFPROPVARIANT);
    set_temp_t pSHSetTemp = (set_temp_t)GetProcAddress(sh32, "SHSetTemporaryPropertyForItem");
    PROPERTYKEY pk = { { 0x11111111, 0x2222, 0x3333, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb } }, 42 };
    PROPVARIANT pvIn;
    memset(&pvIn, 0, sizeof(pvIn));
    pvIn.vt = VT_UI4;
    pvIn.ulVal = 0xCAFEBABEu;
    CHECK(SUCCEEDED(pSHSetTemp(itFile, &pk, &pvIn)), "SHSetTemporaryPropertyForItem");
    IPropertyStore *ps = NULL;
    CHECK(SUCCEEDED(SHGetPropertyStoreFromParsingName(tmpFile, NULL, GPS_DEFAULT, &IID_IPropertyStore, (void **)&ps)) && ps != NULL, "SHGetPropertyStoreFromParsingName");
    if (ps) {
        PROPVARIANT pvOut;
        memset(&pvOut, 0, sizeof(pvOut));
        CHECK(SUCCEEDED(IPropertyStore_GetValue(ps, &pk, &pvOut)) && pvOut.vt == VT_UI4 && pvOut.ulVal == 0xCAFEBABEu, "Temp prop value roundtrip");
        IPropertyStore_Release(ps);
    }

    /* SHCreateStdEnumFmtEtc */
    FORMATETC fmts[2] = {
        { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL },
        { CF_UNICODETEXT, NULL, DVASPECT_CONTENT, -1, TYMED_HGLOBAL }
    };
    IEnumFORMATETC *ef = NULL;
    CHECK(SUCCEEDED(SHCreateStdEnumFmtEtc(2, fmts, &ef)) && ef != NULL, "SHCreateStdEnumFmtEtc");
    if (ef) {
        FORMATETC out[2];
        ULONG got = 0;
        CHECK(IEnumFORMATETC_Next(ef, 2, out, &got) == S_OK && got == 2 && out[1].cfFormat == CF_UNICODETEXT, "IEnumFORMATETC::Next");
        CHECK(IEnumFORMATETC_Reset(ef) == S_OK, "IEnumFORMATETC::Reset");
        IEnumFORMATETC_Release(ef);
    }

    /* C3: a list that is no item list of Windows' must not crash or give a path */
    BYTE badItem[10] = { 8, 0, 'T', 'T', 'P', '1', 'X', 0, 0, 0 };
    WCHAR badOut[MAX_PATH] = { 0 };
    CHECK(!SHGetPathFromIDListW((LPCITEMIDLIST)badItem, badOut) && badOut[0] == 0, "C3 unknown item");

    /* H2: Huge cidl 32-bit size_t overflow rejected cleanly */
    IDataObject *badDto = NULL;
    CHECK(FAILED(CIDLData_CreateFromIDArray(NULL, 0x40000001u, (LPCITEMIDLIST *)&pidlDir, &badDto)) && badDto == NULL,
          "H2 CIDLData_CreateFromIDArray overflow rejected");

    /* H4: Relative child PIDL resolved via subfolder psf, not CWD */
    IShellFolder *desktop2 = NULL;
    if (SUCCEEDED(SHGetDesktopFolder(&desktop2)) && desktop2) {
        IShellFolder *subSf = NULL;
        if (SUCCEEDED(SHBindToObject(desktop2, pidlDir, NULL, &IID_IShellFolder, (void **)&subSf)) && subSf) {
            LPITEMIDLIST relChild = NULL;
            WCHAR relName[] = L"test444.txt";
            if (SUCCEEDED(IShellFolder_ParseDisplayName(subSf, NULL, NULL, relName, NULL, &relChild, NULL)) && relChild) {
                WIN32_FIND_DATAW rfd = { 0 };
                CHECK(SUCCEEDED(SHGetDataFromIDListW(subSf, relChild, SHGDFIL_FINDDATA, &rfd, sizeof(rfd))) &&
                      rfd.nFileSizeLow == 8, "H4 SHGetDataFromIDListW relative child size=%lu", (unsigned long)rfd.nFileSizeLow);
                pSHFree(relChild);
            }
            IShellFolder_Release(subSf);
        }
        IShellFolder_Release(desktop2);
    }

    /* H3 + L6: SHCreateItemFromParsingName returns IShellItem2 & GetCLSID/GetInt32 clear PROPVARIANT */
    IShellItem2 *it2 = NULL;
    CHECK(SUCCEEDED(SHCreateItemFromParsingName(tmpFile, NULL, &IID_IShellItem2, (void **)&it2)) && it2 != NULL,
          "L6 SHCreateItemFromParsingName -> IShellItem2");
    if (it2) {
        PROPERTYKEY pkGuid = { { 0x22222222, 0x3333, 0x4444, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc } }, 7 };
        GUID wantGuid = { 0xDEADBEEF, 0x1234, 0x5678, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        PROPVARIANT pvG;
        memset(&pvG, 0, sizeof(pvG));
        pvG.vt = VT_CLSID;
        pvG.puuid = &wantGuid;
        CHECK(SUCCEEDED(pSHSetTemp((IShellItem *)it2, &pkGuid, &pvG)), "H3 set VT_CLSID temp prop");
        GUID gotGuid = { 0 };
        CHECK(SUCCEEDED(IShellItem2_GetCLSID(it2, &pkGuid, &gotGuid)) &&
              memcmp(&gotGuid, &wantGuid, sizeof(GUID)) == 0, "H3 IShellItem2::GetCLSID");
        int dummyInt = 0;
        CHECK(FAILED(IShellItem2_GetInt32(it2, &pkGuid, &dummyInt)), "H3 GetInt32 type mismatch fails cleanly");
        IShellItem2_Release(it2);
    }

    if (itDir) IShellItem_Release(itDir);
    if (itFile) IShellItem_Release(itFile);
    if (itRel) IShellItem_Release(itRel);
    pSHFree(pidlDir);
    pSHFree(pidlFile);
}

/* ------------------------------------------------------------------ 3. Env, Drives, Paths, RecycleBin, Reg, PropStg, Moniker */
static void test_fs_and_reg(HMODULE sh32, const WCHAR *tmpDir, const WCHAR *tmpFile)
{
    /* DoEnvironmentSubstW / A */
    SetEnvironmentVariableW(L"TT444_VAR", L"Hello444");
    WCHAR ew[64] = L"%TT444_VAR%_end";
    DWORD er = DoEnvironmentSubstW(ew, 64);
    CHECK(HIWORD(er) == TRUE && wcscmp(ew, L"Hello444_end") == 0, "DoEnvironmentSubstW: %ls", ew);
    WCHAR esmall[16] = L"%TT444_VAR%";
    er = DoEnvironmentSubstW(esmall, 6);
    CHECK(HIWORD(er) == FALSE, "DoEnvironmentSubstW small buffer fails");

    char ea[64] = "%TT444_VAR%_A";
    er = DoEnvironmentSubstA(ea, 64);
    CHECK(HIWORD(er) == TRUE && strcmp(ea, "Hello444_A") == 0, "DoEnvironmentSubstA: %s", ea);

    /* CheckEscapesW / A */
    typedef DWORD (WINAPI *cew_t)(LPWSTR, DWORD);
    typedef DWORD (WINAPI *cea_t)(LPSTR, DWORD);
    cew_t pCheckEscW = (cew_t)GetProcAddress(sh32, "CheckEscapesW");
    cea_t pCheckEscA = (cea_t)GetProcAddress(sh32, "CheckEscapesA");
    WCHAR escW[32] = L"a b";
    CHECK(pCheckEscW(escW, 32) == 5 && wcscmp(escW, L"\"a b\"") == 0, "CheckEscapesW");
    char escA[32] = "plain";
    CHECK(pCheckEscA(escA, 32) == 5 && strcmp(escA, "plain") == 0, "CheckEscapesA plain");

    /* Drives & Dirs */
    CHECK(DriveType(2) == DRIVE_FIXED, "DriveType(C)");
    CHECK(RealDriveType(2, FALSE) == DRIVE_FIXED, "RealDriveType(C)");
    CHECK(IsNetDrive(2) == 0, "IsNetDrive(C)==0");
    CHECK(IsLFNDriveW(L"C:\\"), "IsLFNDriveW(C:)");
    CHECK(IsLFNDriveA("C:\\"), "IsLFNDriveA(C:)");

    typedef DWORD (WINAPI *shegetw_t)(DWORD, LPWSTR);
    typedef DWORD (WINAPI *shechgw_t)(LPWSTR);
    shegetw_t pSheGetDirW = (shegetw_t)GetProcAddress(sh32, "SheGetDirW");
    shechgw_t pSheChgDirW = (shechgw_t)GetProcAddress(sh32, "SheChangeDirW");
    WCHAR origCwd[MAX_PATH] = { 0 }, curCwd[MAX_PATH] = { 0 };
    CHECK(pSheGetDirW(0, origCwd) == 0 && origCwd[0] != 0, "SheGetDirW(0)");
    CHECK(pSheChgDirW((LPWSTR)tmpDir) == 0, "SheChangeDirW(tmpDir)");
    CHECK(pSheGetDirW(0, curCwd) == 0 && wcsstr(curCwd, L"tt444") != NULL, "SheGetDirW after chdir");
    /* H6: SheGetDirW(3) queries C: without mutating process CWD */
    WCHAR drvCwd[MAX_PATH] = { 0 };
    CHECK(pSheGetDirW(3, drvCwd) == 0 && (drvCwd[0] == L'C' || drvCwd[0] == L'c') && drvCwd[1] == L':', "H6 SheGetDirW(C:)");
    pSheChgDirW(origCwd);

    /* PathCleanupSpec / PathIsExe / PathYetAnotherMakeUniqueName / PathResolve / SHPathPrepareForWrite
     * Win11 26100 (sweep105 fuzz.s105_user32_gdi_shell steps 019/024/039/040): removes illegal chars
     * on LFN drives and returns PCS_REMOVEDCHAR (0x2), not PCS_REPLACEDCHAR. */
    WCHAR badSpec[64] = L"bad:name*?.txt";
    int pcs = PathCleanupSpec(tmpDir, badSpec);
    CHECK((pcs & PCS_REMOVEDCHAR) != 0 && !(pcs & PCS_REPLACEDCHAR) && wcscmp(badSpec, L"badname.txt") == 0,
          "PathCleanupSpec: pcs=%d %ls", pcs, badSpec);
    CHECK(PathIsExe(L"C:\\foo\\bar.EXE"), "PathIsExe(.EXE)");
    CHECK(!PathIsExe(L"C:\\foo\\bar.txt"), "!PathIsExe(.txt)");

    WCHAR uniq[MAX_PATH] = { 0 };
    CHECK(PathYetAnotherMakeUniqueName(uniq, tmpDir, NULL, L"test444.txt"), "PathYetAnotherMakeUniqueName");
    CHECK(wcsstr(uniq, L"test444 (2).txt") != NULL, "unique name: %ls", uniq);

    WCHAR subDir[MAX_PATH];
    swprintf(subDir, MAX_PATH, L"%ls\\prep_sub", tmpDir);
    CHECK(SHPathPrepareForWriteW(NULL, NULL, subDir, SHPPFW_DIRCREATE) == S_OK, "SHPathPrepareForWriteW DIRCREATE");
    CHECK(GetFileAttributesW(subDir) != INVALID_FILE_ATTRIBUTES, "prep_sub created");
    RemoveDirectoryW(subDir);

    /* H7: SHPPFW_IGNOREFILENAME strips filename BEFORE dir creation / attribute check */
    WCHAR ignFile[MAX_PATH], ignDir[MAX_PATH];
    swprintf(ignDir, MAX_PATH, L"%ls\\ign_sub", tmpDir);
    swprintf(ignFile, MAX_PATH, L"%ls\\ign_sub\\leaf.txt", tmpDir);
    CHECK(SHPathPrepareForWriteW(NULL, NULL, ignFile, SHPPFW_IGNOREFILENAME | SHPPFW_DIRCREATE) == S_OK,
          "H7 SHPathPrepareForWriteW IGNOREFILENAME|DIRCREATE");
    CHECK((GetFileAttributesW(ignDir) & FILE_ATTRIBUTE_DIRECTORY) != 0, "H7 parent dir created");
    CHECK(GetFileAttributesW(ignFile) == INVALID_FILE_ATTRIBUTES, "H7 leaf file NOT created as dir");
    RemoveDirectoryW(ignDir);
    CHECK(SHPathPrepareForWriteW(NULL, NULL, tmpFile, SHPPFW_IGNOREFILENAME) == S_OK,
          "H7 SHPathPrepareForWriteW IGNOREFILENAME on existing file returns S_OK");

    /* Recycle Bin (exact ABI size check + safe prefix query + C2 invalid pointer rejection) */
    SHQUERYRBINFO rbi;
    memset(&rbi, 0, sizeof(rbi));
    rbi.cbSize = sizeof(rbi);
#ifdef _WIN64
    CHECK(sizeof(rbi) == 24, "SHQUERYRBINFO x64 size==24");
#else
    CHECK(sizeof(rbi) == 20, "SHQUERYRBINFO i386 size==20");
#endif
    CHECK(SHQueryRecycleBinW(tmpDir, &rbi) == S_OK, "SHQueryRecycleBinW");
    CHECK(FAILED(SHQueryRecycleBinW((LPCWSTR)(uintptr_t)0x1234, &rbi)), "C2 SHQueryRecycleBinW rejects bad root ptr");
    CHECK(FAILED(SHEmptyRecycleBinW(NULL, (LPCWSTR)(uintptr_t)0x1234, 0)), "C2 SHEmptyRecycleBinW rejects bad root ptr");
    rbi.cbSize = 4;
    CHECK(FAILED(SHQueryRecycleBinW(tmpDir, &rbi)), "SHQueryRecycleBinW bad cbSize fails");

    /* SHEvaluateSystemCommandTemplate & SHValidateUNC */
    typedef HRESULT (WINAPI *eval_t)(PCWSTR, PWSTR *, PWSTR *, PWSTR *);
    eval_t pEval = (eval_t)GetProcAddress(sh32, "SHEvaluateSystemCommandTemplate");
    WCHAR *eApp = NULL, *eCmd = NULL, *ePar = NULL;
    CHECK(SUCCEEDED(pEval(L"\"C:\\Windows\\notepad.exe\" /p foo.txt", &eApp, &eCmd, &ePar)), "SHEvaluateSystemCommandTemplate");
    CHECK(eApp && wcscmp(eApp, L"C:\\Windows\\notepad.exe") == 0, "eApp=%ls", eApp ? eApp : L"(null)");
    CHECK(ePar && wcscmp(ePar, L"/p foo.txt") == 0, "ePar=%ls", ePar ? ePar : L"(null)");
    CoTaskMemFree(eApp); CoTaskMemFree(eCmd); CoTaskMemFree(ePar);
    CHECK(!SHValidateUNC(NULL, (LPWSTR)L"C:\\local", 0), "SHValidateUNC rejects non-UNC");

    /* SHReg* round-trip */
    typedef LONG (WINAPI *shro_t)(HKEY, LPCWSTR, PHKEY);
    typedef LONG (WINAPI *shrq_t)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
    typedef LONG (WINAPI *shrd_t)(HKEY, LPCWSTR);
    typedef LONG (WINAPI *shrc_t)(HKEY);
    shro_t pSHRegOpenW = (shro_t)GetProcAddress(sh32, "SHRegOpenKeyW");
    shrq_t pSHRegQExW = (shrq_t)GetProcAddress(sh32, "SHRegQueryValueExW");
    shrd_t pSHRegDelW = (shrd_t)GetProcAddress(sh32, "SHRegDeleteKeyW");
    shrc_t pSHRegClose = (shrc_t)GetProcAddress(sh32, "SHRegCloseKey");
    HKEY hkCreate = NULL, hkOpen = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest444", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hkCreate, NULL) == 0) {
        DWORD val = 12345;
        RegSetValueExW(hkCreate, L"Num", 0, REG_DWORD, (const BYTE *)&val, sizeof(val));
        RegCloseKey(hkCreate);
        CHECK(pSHRegOpenW(HKEY_CURRENT_USER, L"Software\\TitaniaTest444", &hkOpen) == 0 && hkOpen != NULL, "SHRegOpenKeyW");
        if (hkOpen) {
            DWORD out = 0, sz = sizeof(out), ty = 0;
            CHECK(pSHRegQExW(hkOpen, L"Num", NULL, &ty, (BYTE *)&out, &sz) == 0 && out == 12345, "SHRegQueryValueExW");
            CHECK(pSHRegClose(hkOpen) == 0, "SHRegCloseKey");
        }
        CHECK(pSHRegDelW(HKEY_CURRENT_USER, L"Software\\TitaniaTest444") == 0, "SHRegDeleteKeyW");
    }

    /* SHCLSIDFromString & SHCreateQueryCancelAutoPlayMoniker */
    GUID g = { 0 };
    CHECK(SUCCEEDED(SHCLSIDFromString(L"{331F1768-05A9-4DDD-B86E-DAE34DDC998A}", &g)) && g.Data1 == 0x331F1768u, "SHCLSIDFromString");
    IMoniker *mk = NULL;
    CHECK(SUCCEEDED(SHCreateQueryCancelAutoPlayMoniker(&mk)) && mk != NULL, "SHCreateQueryCancelAutoPlayMoniker");
    if (mk) {
        DWORD mksys = 0;
        CHECK(SUCCEEDED(IMoniker_IsSystemMoniker(mk, &mksys)) && mksys == MKSYS_CLASSMONIKER, "MKSYS_CLASSMONIKER");
        WCHAR *dn = NULL;
        CHECK(SUCCEEDED(IMoniker_GetDisplayName(mk, NULL, NULL, &dn)) && dn != NULL && wcsstr(dn, L"331F1768") != NULL, "Moniker DisplayName");
        if (dn) CoTaskMemFree(dn);
        IMoniker_Release(mk);
    }

    (void)tmpFile;
}

/* ------------------------------------------------------------------ 4. Icons, Menus, Views, ChangeNotify Lock, Settings, Links, Str* */
static BOOL g_got_new_delivery = FALSE;
static LONG g_new_delivery_ev = 0;
static WCHAR g_new_delivery_path[MAX_PATH] = { 0 };
static BOOL g_got_async_dword = FALSE;
static void *g_async_dw0 = NULL;
static HMODULE g_sh32_for_wnd = NULL;

static LRESULT CALLBACK shcn_wndproc(HWND h, UINT msg, WPARAM wParam, LPARAM lParam)
{
    if (msg == WM_APP + 44) {
        typedef HANDLE (WINAPI *lock_t)(HANDLE, DWORD, LPITEMIDLIST **, LONG *);
        typedef BOOL (WINAPI *unlock_t)(HANDLE);
        lock_t pLock = (lock_t)GetProcAddress(g_sh32_for_wnd, "SHChangeNotification_Lock");
        unlock_t pUnlock = (unlock_t)GetProcAddress(g_sh32_for_wnd, "SHChangeNotification_Unlock");
        LPITEMIDLIST *pidls = NULL;
        LONG ev = 0;
        HANDLE hLock = pLock((HANDLE)wParam, (DWORD)lParam, &pidls, &ev);
        if (hLock && pidls) {
            if (ev == SHCNE_CREATE && pidls[0]) {
                g_got_new_delivery = TRUE;
                g_new_delivery_ev = ev;
                SHGetPathFromIDListW(pidls[0], g_new_delivery_path);
            } else if (ev == SHCNE_FREESPACE) {
                g_got_async_dword = TRUE;
                g_async_dw0 = (void *)pidls[0];
            }
            pUnlock(hLock);
        }
        return 0;
    }
    return DefWindowProcW(h, msg, wParam, lParam);
}

static void test_ui_and_misc(HMODULE sh32, const WCHAR *tmpDir, const WCHAR *tmpFile)
{
    /* System ImageLists & SHGetImageList */
    HIMAGELIST hLarge = NULL, hSmall = NULL;
    CHECK(Shell_GetImageLists(&hLarge, &hSmall) && hLarge != NULL && hSmall != NULL, "Shell_GetImageLists");
    static const GUID kIID_IImageList  = { 0x46eb5926, 0x582e, 0x4017, { 0x9f, 0xdf, 0xe8, 0x99, 0x8d, 0xaa, 0x09, 0x50 } };
    static const GUID kIID_IImageList2 = { 0x192b9d83, 0x50fc, 0x457b, { 0x90, 0xa0, 0x2b, 0x82, 0xa8, 0xb5, 0xda, 0xe1 } };
    IImageList *il = NULL;
    CHECK(SUCCEEDED(SHGetImageList(SHIL_LARGE, &kIID_IImageList, (void **)&il)) && il != NULL, "SHGetImageList(LARGE)");
    if (il) {
        int cx = 0, cy = 0;
        CHECK(SUCCEEDED(IImageList_GetIconSize(il, &cx, &cy)) && cx == 32 && cy == 32, "IImageList size=%dx%d", cx, cy);
        CHECK(FAILED(IImageList_GetIconSize(il, NULL, &cy)), "L3 GetIconSize NULL rejected");
        IImageList *cloned = NULL;
        CHECK(SUCCEEDED(IImageList_Clone(il, &kIID_IImageList, (void **)&cloned)) && cloned != NULL, "H9 IImageList::Clone");
        if (cloned) IImageList_Release(cloned);
        IImageList_Release(il);
    }
    /* C1: IImageList2 extended vtable methods */
    IImageList2 *il2 = NULL;
    CHECK(SUCCEEDED(SHGetImageList(SHIL_LARGE, &kIID_IImageList2, (void **)&il2)) && il2 != NULL, "C1 SHGetImageList(IImageList2)");
    if (il2) {
        int ox = 0, oy = 0;
        CHECK(SUCCEEDED(IImageList2_GetOriginalSize(il2, 0, 0, &ox, &oy)) && ox == 32 && oy == 32, "C1 IImageList2::GetOriginalSize");
        IMAGELISTSTATS stats = { sizeof(stats), 0, 0, 0 };
        CHECK(SUCCEEDED(IImageList2_GetStatistics(il2, &stats)), "C1 IImageList2::GetStatistics");
        IImageList2_Release(il2);
    }
    IImageList *ilXL = NULL;
    CHECK(SUCCEEDED(SHGetImageList(SHIL_EXTRALARGE, &kIID_IImageList, (void **)&ilXL)) && ilXL != NULL, "SHGetImageList(EXTRALARGE)");
    if (ilXL) {
        int cx = 0, cy = 0;
        CHECK(SUCCEEDED(IImageList_GetIconSize(ilXL, &cx, &cy)) && cx == 48 && cy == 48, "IImageList XL size=%dx%d", cx, cy);
        IImageList_Release(ilXL);
    }

    int cidx = Shell_GetCachedImageIndexW(tmpFile, 0, 0);
    CHECK(cidx >= 0, "Shell_GetCachedImageIndexW=%d", cidx);
    HICON hi = LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION);
    HICON hdup = DuplicateIcon(NULL, hi);
    CHECK(hdup != NULL, "DuplicateIcon");
    if (hdup) DestroyIcon(hdup);

    /* Shell_MergeMenus */
    HMENU m1 = CreatePopupMenu(), m2 = CreatePopupMenu();
    AppendMenuW(m1, MF_STRING, 10, L"One");
    AppendMenuW(m2, MF_STRING, 1, L"Two");
    AppendMenuW(m2, MF_STRING, 2, L"Three");
    UINT maxId = Shell_MergeMenus(m1, m2, 1, 100, 200, MM_ADDSEPARATOR);
    CHECK(maxId == 103 && GetMenuItemCount(m1) == 4, "Shell_MergeMenus maxId=%u count=%d", maxId, GetMenuItemCount(m1));
    DestroyMenu(m1); DestroyMenu(m2);

    /* SHCreateShellFolderView & SHCreateDefaultContextMenu */
    IShellFolder *desktop = NULL;
    CHECK(SUCCEEDED(SHGetDesktopFolder(&desktop)) && desktop != NULL, "SHGetDesktopFolder for view");
    if (desktop) {
        SFV_CREATE sfvc = { sizeof(sfvc), desktop, NULL, NULL };
        IShellView *sv = NULL;
        CHECK(SUCCEEDED(SHCreateShellFolderView(&sfvc, &sv)) && sv != NULL, "SHCreateShellFolderView");
        if (sv) {
            FOLDERSETTINGS fs = { 0 };
            CHECK(SUCCEEDED(IShellView_GetCurrentInfo(sv, &fs)), "IShellView::GetCurrentInfo");
            IShellView_Release(sv);
        }
        DEFCONTEXTMENU dcm = { 0 };
        dcm.psf = desktop;
        IContextMenu *cm = NULL;
        CHECK(SUCCEEDED(SHCreateDefaultContextMenu(&dcm, &IID_IContextMenu, (void **)&cm)) && cm != NULL, "SHCreateDefaultContextMenu");
        if (cm) {
            CMINVOKECOMMANDINFO badCi;
            memset(&badCi, 0, sizeof(badCi));
            badCi.cbSize = 4;
            CHECK(FAILED(IContextMenu_InvokeCommand(cm, &badCi)), "H10 InvokeCommand small cbSize rejected");
            IContextMenu_Release(cm);
        }
        CSFV badCsfv;
        memset(&badCsfv, 0, sizeof(badCsfv));
        badCsfv.cbSize = 4;
        badCsfv.pshf = desktop;
        IShellView *badSv = NULL;
        CHECK(FAILED(SHCreateShellFolderViewEx(&badCsfv, &badSv)) && badSv == NULL, "L1 SHCreateShellFolderViewEx bad cbSize rejected");
        IShellFolder_Release(desktop);
    }

    /* PropSheetExtArray & SHAssocEnumHandlers */
    HPSXA psxa = SHCreatePropSheetExtArray(HKEY_CLASSES_ROOT, L"*", 8);
    CHECK(psxa != NULL, "SHCreatePropSheetExtArray");
    SHDestroyPropSheetExtArray(psxa);

    IEnumAssocHandlers *eah = NULL;
    CHECK(SUCCEEDED(SHAssocEnumHandlers(L".txt", ASSOC_FILTER_NONE, &eah)) && eah != NULL, "SHAssocEnumHandlers");
    if (eah) IEnumAssocHandlers_Release(eah);

    /* SHChangeNotifyRegister(SHCNRF_NewDelivery) -> SHChangeNotify -> SHChangeNotification_Lock/Unlock */
    g_sh32_for_wnd = sh32;
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = shcn_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TT444_SHCN_CLS";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"", 0, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW for SHCN");
    if (hw) {
        SHChangeNotifyEntry entry = { NULL, TRUE };
        ULONG regId = SHChangeNotifyRegister(hw, SHCNRF_ShellLevel | SHCNRF_NewDelivery, SHCNE_CREATE | SHCNE_FREESPACE, WM_APP + 44, 1, &entry);
        CHECK(regId != 0, "SHChangeNotifyRegister NewDelivery");
        SHChangeNotify(SHCNE_CREATE, SHCNF_PATHW | SHCNF_FLUSH, tmpFile, NULL);
        CHECK(g_got_new_delivery && g_new_delivery_ev == SHCNE_CREATE && wcsstr(g_new_delivery_path, L"test444.txt") != NULL,
              "SHChangeNotification_Lock roundtrip ev=0x%lx path=%ls", g_new_delivery_ev, g_new_delivery_path);
        /* H8: async SHCNRF_NewDelivery with SHCNF_DWORD preserves payload and unlocks/frees cleanly */
        SHChangeNotify(SHCNE_FREESPACE, SHCNF_DWORD, (void *)(uintptr_t)0x1234, (void *)(uintptr_t)0x5678);
        MSG m;
        while (PeekMessageW(&m, hw, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        CHECK(g_got_async_dword && g_async_dw0 == (void *)(uintptr_t)0x1234, "H8 async SHCNF_DWORD delivery");
        CHECK(SHChangeNotifyDeregister(regId), "SHChangeNotifyDeregister");
        DestroyWindow(hw);
    }

    /* ReadCabinetState, SHGetSettings/SHGetSetSettings, SHRestricted, FolderCustomSettings, LocalizedName, UnreadMail */
    CABINETSTATE cs = { 0 };
    CHECK(ReadCabinetState(&cs, sizeof(cs)) && cs.cLength == sizeof(cs), "ReadCabinetState");
    /* H1: SHELLFLAGSTATE / SHELLSTATE exact bitfield verification */
    SHELLFLAGSTATE sfs = { 0 };
    SHGetSettings(&sfs, SSF_SHOWEXTENSIONS | SSF_SHOWINFOTIP);
    CHECK(sfs.fShowInfoTip != 0, "H1 SHGetSettings default fShowInfoTip=%d", (int)sfs.fShowInfoTip);
    SHELLSTATE ssSet = { 0 }, ssGet = { 0 };
    ssSet.fShowExtensions = 1;
    ssSet.fDontPrettyPath = 1;
    ssSet.fShowCompColor = 1;
    ssSet.fHideIcons = 1;
    ssSet.fShowSysFiles = 1;
    ssSet.fMapNetDrvBtn = 1;
    DWORD ssMask = SSF_SHOWEXTENSIONS | SSF_DONTPRETTYPATH | SSF_SHOWCOMPCOLOR | SSF_HIDEICONS | SSF_SHOWSYSFILES | SSF_MAPNETDRVBUTTON;
    SHGetSetSettings(&ssSet, ssMask, TRUE);
    SHGetSetSettings(&ssGet, ssMask, FALSE);
    CHECK(ssGet.fShowExtensions && ssGet.fDontPrettyPath && ssGet.fShowCompColor && ssGet.fHideIcons && ssGet.fShowSysFiles && ssGet.fMapNetDrvBtn,
          "H1 SHGetSetSettings bitfields roundtrip");
    memset(&ssSet, 0, sizeof(ssSet));
    SHGetSetSettings(&ssSet, ssMask, TRUE);

    CHECK(SHRestricted(REST_NORUN) == 0, "SHRestricted(REST_NORUN)==0");

    SHFOLDERCUSTOMSETTINGS fcs = { 0 };
    fcs.dwSize = sizeof(fcs);
    fcs.dwMask = FCSM_INFOTIP;
    fcs.pszInfoTip = (LPWSTR)L"Tip444";
    CHECK(FAILED(SHGetSetFolderCustomSettings(&fcs, tmpDir, 0)), "L2 SHGetSetFolderCustomSettings rw==0 rejected");
    CHECK(SUCCEEDED(SHGetSetFolderCustomSettings(&fcs, tmpDir, FCS_FORCEWRITE)), "SHGetSetFolderCustomSettings write");
    WCHAR tipOut[64] = { 0 };
    fcs.pszInfoTip = tipOut;
    fcs.cchInfoTip = 64;
    CHECK(SUCCEEDED(SHGetSetFolderCustomSettings(&fcs, tmpDir, FCS_READ)) && wcscmp(tipOut, L"Tip444") == 0, "SHGetSetFolderCustomSettings read: %ls", tipOut);

    typedef HRESULT (WINAPI *setloc_t)(LPCWSTR, LPCWSTR, int);
    typedef HRESULT (WINAPI *getloc_t)(LPCWSTR, LPWSTR, UINT, int *);
    typedef HRESULT (WINAPI *remloc_t)(LPCWSTR);
    setloc_t pSetLoc = (setloc_t)GetProcAddress(sh32, "SHSetLocalizedName");
    getloc_t pGetLoc = (getloc_t)GetProcAddress(sh32, "SHGetLocalizedName");
    remloc_t pRemLoc = (remloc_t)GetProcAddress(sh32, "SHRemoveLocalizedName");
    CHECK(SUCCEEDED(pSetLoc(tmpDir, L"%SystemRoot%\\system32\\shell32.dll", 21770)), "SHSetLocalizedName");
    WCHAR locMod[260] = { 0 };
    int locId = 0;
    CHECK(SUCCEEDED(pGetLoc(tmpDir, locMod, 260, &locId)) && locId == 21770 && wcsstr(locMod, L"shell32.dll") != NULL, "SHGetLocalizedName id=%d", locId);
    CHECK(SUCCEEDED(pRemLoc(tmpDir)), "SHRemoveLocalizedName");
    CHECK(FAILED(pGetLoc(tmpDir, locMod, 260, &locId)), "SHGetLocalizedName after remove fails");

    /* SHSetUnreadMailCountW / SHEnumerateUnreadMailAccountsW */
    CHECK(SUCCEEDED(SHSetUnreadMailCountW(L"test444@example.com", 3, L"mail.exe")), "SHSetUnreadMailCountW");
    WCHAR acct[128] = { 0 };
    BOOL foundAcct = FALSE;
    for (DWORD i = 0; SUCCEEDED(SHEnumerateUnreadMailAccountsW(NULL, i, acct, 128)); i++) {
        if (wcscmp(acct, L"test444@example.com") == 0) { foundAcct = TRUE; break; }
    }
    CHECK(foundAcct, "SHEnumerateUnreadMailAccountsW found account");
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\UnreadMail\\test444@example.com");

    /* SHGetNewLinkInfoW */
    WCHAR linkOut[MAX_PATH] = { 0 };
    BOOL mustCopy = TRUE;
    CHECK(SHGetNewLinkInfoW(tmpFile, tmpDir, linkOut, &mustCopy, SHGNLI_PREFIXNAME), "SHGetNewLinkInfoW");
    CHECK(!mustCopy && wcsstr(linkOut, L"Shortcut to test444.lnk") != NULL, "SHGetNewLinkInfoW out=%ls", linkOut);

    /* shlwapi Str* forwarders via shell32.dll */
    typedef LPSTR (WINAPI *strstra_t)(LPCSTR, LPCSTR);
    typedef LPWSTR (WINAPI *strchrw_t)(LPCWSTR, WCHAR);
    typedef int (WINAPI *strcmpnia_t)(LPCSTR, LPCSTR, int);
    strstra_t pStrStrA = (strstra_t)GetProcAddress(sh32, "StrStrA");
    strchrw_t pStrChrIW = (strchrw_t)GetProcAddress(sh32, "StrChrIW");
    strcmpnia_t pStrCmpNIA = (strcmpnia_t)GetProcAddress(sh32, "StrCmpNIA");
    CHECK(pStrStrA && strcmp(pStrStrA("hello world", "wor"), "world") == 0, "shell32!StrStrA");
    CHECK(pStrChrIW && wcscmp(pStrChrIW(L"AbCdEf", L'd'), L"dEf") == 0, "shell32!StrChrIW");
    CHECK(pStrCmpNIA && pStrCmpNIA("Alpha1", "alpha2", 5) == 0, "shell32!StrCmpNIA");
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    CHECK(sh32 != NULL, "LoadLibraryA(shell32.dll)");
    if (!sh32) return 1;

    WCHAR tmpRoot[MAX_PATH] = { 0 }, tmpDir[MAX_PATH] = { 0 }, tmpFile[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmpRoot);
    swprintf(tmpDir, MAX_PATH, L"%lstt444_dir_%lu", tmpRoot, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(tmpDir, NULL);
    swprintf(tmpFile, MAX_PATH, L"%ls\\test444.txt", tmpDir);
    HANDLE hf = CreateFileW(tmpFile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "hello444", 8, &wr, NULL);
        CloseHandle(hf);
    }

    test_export_resolution(sh32);
    test_pidl_and_items(sh32, tmpDir, tmpFile);
    test_fs_and_reg(sh32, tmpDir, tmpFile);
    test_ui_and_misc(sh32, tmpDir, tmpFile);

    /* Cleanup temp files */
    WCHAR iniFile[MAX_PATH];
    swprintf(iniFile, MAX_PATH, L"%ls\\desktop.ini", tmpDir);
    DeleteFileW(iniFile);
    DeleteFileW(tmpFile);
    RemoveDirectoryW(tmpDir);
    CoUninitialize();

    if (g_failures == 0) {
        printf("P3_SHELL32_444 OK\n");
        return 0;
    }
    printf("P3_SHELL32_444 FAILED (%d failures)\n", g_failures);
    return 1;
}
