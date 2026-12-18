/* Topic 440 (P2-3 Part 1): setupapi remaining 73 exports, updspapi (74 exports),
 * advpack (all 81 exports + real NeedReboot), sfc/sfc_os (incl. real SfcIsKeyProtected
 * and SRSetRestorePoint), and difxapi (all 12 exports).
 * Prints P2_INST_440 OK. */
#include <windows.h>
#include <setupapi.h>
#include <advpub.h>
#include <sfc.h>
#include <srrestoreptapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static void write_text_file(const char *path, const char *text)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(h, text, (DWORD)strlen(text), &wr, NULL);
        CloseHandle(h);
    }
}

static int read_text_file(const char *path, char *buf, size_t cap)
{
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    DWORD rd = 0;
    BOOL ok = ReadFile(h, buf, (DWORD)(cap - 1), &rd, NULL);
    CloseHandle(h);
    if (!ok) return -1;
    buf[rd] = 0;
    return (int)rd;
}

static char g_base[MAX_PATH];
static WCHAR g_baseW[MAX_PATH];

/* ------------------------------------------------------------------ 1. setupapi */

struct scan_ctx {
    int count;
    int signer_count;
    int abort_at;
    char last_target[MAX_PATH];
};

static UINT WINAPI scan_cb_a(PVOID ctx, UINT notif, UINT_PTR p1, UINT_PTR p2)
{
    struct scan_ctx *sc = (struct scan_ctx *)ctx;
    (void)p2;
    if (notif == SPFILENOTIFY_QUEUESCAN && p1) {
        sc->count++;
        strncpy(sc->last_target, (const char *)p1, MAX_PATH - 1);
        sc->last_target[MAX_PATH - 1] = 0;
        if (sc->abort_at && sc->count >= sc->abort_at) return ERROR_CANCELLED;
    } else if (notif == SPFILENOTIFY_QUEUESCAN_EX && p1) {
        FILEPATHS_A *fp = (FILEPATHS_A *)p1;
        sc->count++;
        if (fp->Target) {
            strncpy(sc->last_target, fp->Target, MAX_PATH - 1);
            sc->last_target[MAX_PATH - 1] = 0;
        }
    } else if (notif == SPFILENOTIFY_QUEUESCAN_SIGNERINFO && p1) {
        FILEPATHS_SIGNERINFO_A *fp = (FILEPATHS_SIGNERINFO_A *)p1;
        sc->count++;
        sc->signer_count++;
        if (fp->Target) {
            strncpy(sc->last_target, fp->Target, MAX_PATH - 1);
            sc->last_target[MAX_PATH - 1] = 0;
        }
    }
    return NO_ERROR;
}

struct st_layout {
    char *data;
    ULONG nextoffset;
    ULONG allocated;
    DWORD_PTR unk[2];
    ULONG max_extra_size;
    LCID lcid;
};

static void test_setupapi(void)
{
    HMODULE sp = LoadLibraryA("setupapi.dll");
    CHECK(sp != NULL);
    if (!sp) return;

    /* Memory & string helpers */
    void *(WINAPI *pMyMalloc)(DWORD) = (void *)GetProcAddress(sp, "MyMalloc");
    void *(WINAPI *pMyRealloc)(void *, DWORD) = (void *)GetProcAddress(sp, "MyRealloc");
    void  (WINAPI *pMyFree)(void *) = (void *)GetProcAddress(sp, "MyFree");
    void *(WINAPI *ppSetupMalloc)(DWORD) = (void *)GetProcAddress(sp, "pSetupMalloc");
    void *(WINAPI *ppSetupRealloc)(void *, DWORD) = (void *)GetProcAddress(sp, "pSetupRealloc");
    void  (WINAPI *ppSetupFree)(void *) = (void *)GetProcAddress(sp, "pSetupFree");
    LPWSTR (WINAPI *pDupStr)(LPCWSTR) = (void *)GetProcAddress(sp, "DuplicateString");
    LPWSTR (WINAPI *pMB2U)(LPCSTR, UINT) = (void *)GetProcAddress(sp, "MultiByteToUnicode");
    LPSTR  (WINAPI *pU2MB)(LPCWSTR, UINT) = (void *)GetProcAddress(sp, "UnicodeToMultiByte");
    DWORD  (WINAPI *pCapW)(LPCWSTR, LPWSTR *) = (void *)GetProcAddress(sp, "CaptureStringArg");
    DWORD  (WINAPI *pCapA)(LPCSTR, LPWSTR *) = (void *)GetProcAddress(sp, "CaptureAndConvertAnsiArg");
    CHECK(pMyMalloc && pMyRealloc && pMyFree && ppSetupMalloc && ppSetupRealloc && ppSetupFree);
    CHECK(pDupStr && pMB2U && pU2MB && pCapW && pCapA);

    char *mem = (char *)pMyMalloc(32);
    CHECK(mem != NULL);
    strcpy(mem, "hello-setup");
    mem = (char *)pMyRealloc(mem, 128);
    CHECK(mem != NULL && strcmp(mem, "hello-setup") == 0);
    pMyFree(mem);
    pMyFree(NULL);

    LPWSTR dw = pDupStr(L"Titania440");
    CHECK(dw && wcscmp(dw, L"Titania440") == 0);
    pMyFree(dw);
    CHECK(pDupStr(NULL) == NULL);

    LPWSTR uw = pMB2U("AnsiToWide440", CP_ACP);
    CHECK(uw && wcscmp(uw, L"AnsiToWide440") == 0);
    LPSTR ua = pU2MB(uw, CP_ACP);
    CHECK(ua && strcmp(ua, "AnsiToWide440") == 0);
    pMyFree(uw);
    pMyFree(ua);

    LPWSTR cap = NULL;
    CHECK(pCapW(L"CapturedW", &cap) == ERROR_SUCCESS && cap && wcscmp(cap, L"CapturedW") == 0);
    pMyFree(cap);
    CHECK(pCapW(NULL, &cap) == ERROR_INVALID_PARAMETER && cap == NULL);
    CHECK(pCapA("CapturedA", &cap) == ERROR_SUCCESS && cap && wcscmp(cap, L"CapturedA") == 0);
    pMyFree(cap);
    CHECK(pCapA("x", NULL) == ERROR_INVALID_PARAMETER);

    /* StringTable & pSetupStringTable* */
    void *(WINAPI *pSTInit)(void) = (void *)GetProcAddress(sp, "StringTableInitialize");
    void *(WINAPI *pSTInitEx)(DWORD, DWORD) = (void *)GetProcAddress(sp, "StringTableInitializeEx");
    void  (WINAPI *pSTDestroy)(void *) = (void *)GetProcAddress(sp, "StringTableDestroy");
    void *(WINAPI *pSTDup)(void *) = (void *)GetProcAddress(sp, "StringTableDuplicate");
    DWORD (WINAPI *pSTAdd)(void *, LPWSTR, DWORD) = (void *)GetProcAddress(sp, "StringTableAddString");
    DWORD (WINAPI *pSTAddEx)(void *, LPWSTR, DWORD, void *, DWORD) = (void *)GetProcAddress(sp, "StringTableAddStringEx");
    DWORD (WINAPI *pSTLook)(void *, LPWSTR, DWORD) = (void *)GetProcAddress(sp, "StringTableLookUpString");
    DWORD (WINAPI *pSTLookEx)(void *, LPWSTR, DWORD, void *, DWORD) = (void *)GetProcAddress(sp, "StringTableLookUpStringEx");
    BOOL  (WINAPI *pSTGetEx)(void *, DWORD, void *, DWORD) = (void *)GetProcAddress(sp, "StringTableGetExtraData");
    BOOL  (WINAPI *pSTSetEx)(void *, DWORD, void *, DWORD) = (void *)GetProcAddress(sp, "StringTableSetExtraData");
    LPWSTR (WINAPI *pSTFromId)(void *, DWORD) = (void *)GetProcAddress(sp, "StringTableStringFromId");
    BOOL  (WINAPI *pSTFromIdEx)(void *, DWORD, LPWSTR, DWORD *) = (void *)GetProcAddress(sp, "StringTableStringFromIdEx");
    void  (WINAPI *pSTTrim)(void *) = (void *)GetProcAddress(sp, "StringTableTrim");
    CHECK(pSTInit && pSTInitEx && pSTDestroy && pSTDup && pSTAdd && pSTAddEx && pSTLook && pSTLookEx);
    CHECK(pSTGetEx && pSTSetEx && pSTFromId && pSTFromIdEx && pSTTrim);
    CHECK(GetProcAddress(sp, "pSetupStringTableInitialize") != NULL);
    CHECK(GetProcAddress(sp, "pSetupStringTableLookUpStringEx") != NULL);

    void *st = pSTInitEx(8, 0);
    CHECK(st != NULL);
    struct st_layout *lay = (struct st_layout *)st;
    CHECK(lay->data != NULL && lay->nextoffset == 509 * sizeof(DWORD) && lay->max_extra_size == 8);

    DWORD ex1[2] = { 0x11223344, 0x55667788 };
    DWORD id1 = pSTAddEx(st, (LPWSTR)L"Alpha", 0, ex1, 8);
    CHECK(id1 != (DWORD)-1);
    DWORD id1b = pSTAdd(st, (LPWSTR)L"ALPHA", 0);
    CHECK(id1b == id1); /* case-insensitive dedup */
    DWORD id2 = pSTAdd(st, (LPWSTR)L"ALPHA", 1 /* case sensitive */);
    CHECK(id2 != (DWORD)-1 && id2 != id1);

    DWORD got[2] = { 0, 0 };
    CHECK(pSTLookEx(st, (LPWSTR)L"alpha", 0, got, 8) == id1);
    CHECK(got[0] == 0x11223344 && got[1] == 0x55667788);
    DWORD ex2[2] = { 0xAABBCCDD, 0x12345678 };
    CHECK(pSTSetEx(st, id1, ex2, 8));
    memset(got, 0, sizeof(got));
    CHECK(pSTGetEx(st, id1, got, 8) && got[0] == 0xAABBCCDD && got[1] == 0x12345678);

    LPWSTR s_from_id = pSTFromId(st, id1);
    CHECK(s_from_id && _wcsicmp(s_from_id, L"alpha") == 0);
    WCHAR sbuf[32] = { 0 };
    DWORD sblen = sizeof(sbuf);
    CHECK(pSTFromIdEx(st, id1, sbuf, &sblen) && _wcsicmp(sbuf, L"alpha") == 0 && sblen == 6 * sizeof(WCHAR));
    sblen = 4;
    CHECK(!pSTFromIdEx(st, id1, sbuf, &sblen) && sblen == 6 * sizeof(WCHAR));

    void *st2 = pSTDup(st);
    CHECK(st2 != NULL && pSTLook(st2, (LPWSTR)L"alpha", 0) == id1);
    pSTTrim(st);
    CHECK(pSTLook(st, (LPWSTR)L"alpha", 0) == id1);
    pSTDestroy(st);
    pSTDestroy(st2);

    /* Queue indirect, scan, alt platform, rename error, pSetup* flags/field */
    BOOL (WINAPI *pQCopyIndA)(PSP_FILE_COPY_PARAMS_A) = (void *)GetProcAddress(sp, "SetupQueueCopyIndirectA");
    BOOL (WINAPI *pQScanA)(HSPFILEQ, DWORD, HWND, PSP_FILE_CALLBACK_A, PVOID, PDWORD) = (void *)GetProcAddress(sp, "SetupScanFileQueueA");
    BOOL (WINAPI *pSetAltW)(HSPFILEQ, PSP_ALTPLATFORM_INFO, PCWSTR) = (void *)GetProcAddress(sp, "SetupSetFileQueueAlternatePlatformW");
    UINT (WINAPI *pRenErrA)(HWND, PCSTR, PCSTR, PCSTR, UINT, DWORD) = (void *)GetProcAddress(sp, "SetupRenameErrorA");
    DWORD (WINAPI *pGetGF)(void) = (void *)GetProcAddress(sp, "pSetupGetGlobalFlags");
    void  (WINAPI *pSetGF)(DWORD) = (void *)GetProcAddress(sp, "pSetupSetGlobalFlags");
    DWORD (WINAPI *pGetQF)(HSPFILEQ) = (void *)GetProcAddress(sp, "pSetupGetQueueFlags");
    BOOL  (WINAPI *pSetQF)(HSPFILEQ, DWORD) = (void *)GetProcAddress(sp, "pSetupSetQueueFlags");
    LPCWSTR (WINAPI *pGetFld)(PINFCONTEXT, DWORD) = (void *)GetProcAddress(sp, "pSetupGetField");
    CHECK(pQCopyIndA && pQScanA && pSetAltW && pRenErrA && pGetGF && pSetGF && pGetQF && pSetQF && pGetFld);
    CHECK(GetProcAddress(sp, "SetupCommitFileQueue") != NULL);
    CHECK(GetProcAddress(sp, "InstallHinfSection") != NULL);

    pSetGF(0x1234);
    CHECK(pGetGF() == 0x1234);
    pSetGF(0);

    char src_file[MAX_PATH], dst_dir[MAX_PATH], dst_file[MAX_PATH];
    snprintf(src_file, sizeof(src_file), "%s\\qsrc.txt", g_base);
    snprintf(dst_dir, sizeof(dst_dir), "%s\\qdst", g_base);
    snprintf(dst_file, sizeof(dst_file), "%s\\qdst\\qout.txt", g_base);
    CreateDirectoryA(dst_dir, NULL);
    write_text_file(src_file, "queue-indirect-payload");

    HSPFILEQ fq = SetupOpenFileQueue();
    CHECK(fq != INVALID_HANDLE_VALUE);
    CHECK(pSetQF(fq, 0x5) && pGetQF(fq) == 0x5);

    SP_ALTPLATFORM_INFO_V2 alt;
    memset(&alt, 0, sizeof(alt));
    alt.cbSize = sizeof(alt);
    alt.Platform = VER_PLATFORM_WIN32_NT;
    alt.MajorVersion = 10;
    alt.MinorVersion = 0;
    CHECK(pSetAltW(fq, &alt, L"test.cat"));
    CHECK(pSetAltW(fq, NULL, NULL));
    alt.cbSize = 999;
    CHECK(!pSetAltW(fq, &alt, NULL));

    SP_FILE_COPY_PARAMS_A fcp;
    memset(&fcp, 0, sizeof(fcp));
    fcp.cbSize = sizeof(fcp);
    fcp.QueueHandle = fq;
    fcp.SourceRootPath = g_base;
    fcp.SourceFilename = "qsrc.txt";
    fcp.TargetDirectory = dst_dir;
    fcp.TargetFilename = "qout.txt";
    CHECK(pQCopyIndA(&fcp));
    fcp.cbSize = 12;
    CHECK(!pQCopyIndA(&fcp));

    struct scan_ctx sc = { 0, 0, 0, "" };
    DWORD scan_res = 99;
    CHECK(pQScanA(fq, SPQ_SCAN_USE_CALLBACK, NULL, scan_cb_a, &sc, &scan_res));
    CHECK(sc.count == 1 && strstr(sc.last_target, "qout.txt") != NULL);

    /* SPQ_SCAN_USE_CALLBACK_SIGNERINFO dispatches FILEPATHS_SIGNERINFO_A */
    CHECK(sizeof(FILEPATHS_SIGNERINFO_A) == (sizeof(void *) == 8 ? 48 : 28));
    memset(&sc, 0, sizeof(sc));
    CHECK(pQScanA(fq, SPQ_SCAN_USE_CALLBACK_SIGNERINFO, NULL, scan_cb_a, &sc, &scan_res));
    CHECK(sc.count == 1 && sc.signer_count == 1 && strstr(sc.last_target, "qout.txt") != NULL);

    sc.count = 0; sc.signer_count = 0; sc.abort_at = 1;
    CHECK(!pQScanA(fq, SPQ_SCAN_USE_CALLBACK, NULL, scan_cb_a, &sc, &scan_res));
    CHECK(scan_res == ERROR_CANCELLED);

    /* Commit via SetupCommitFileQueueA and verify file copied, then scan presence == 1 */
    PVOID defcb = SetupInitDefaultQueueCallback(NULL);
    CHECK(SetupCommitFileQueueA(NULL, fq, SetupDefaultQueueCallbackA, defcb));
    SetupTermDefaultQueueCallback(defcb);
    char rbuf[64] = "";
    CHECK(read_text_file(dst_file, rbuf, sizeof(rbuf)) > 0 && strcmp(rbuf, "queue-indirect-payload") == 0);
    CHECK(pQScanA(fq, SPQ_SCAN_FILE_PRESENCE | SPQ_SCAN_PRUNE_COPY_QUEUE, NULL, NULL, NULL, &scan_res) && scan_res == 1);
    UINT rem_cnt = 99;
    CHECK(SetupGetFileQueueCount(fq, FILEOP_COPY, &rem_cnt) && rem_cnt == 0);
    SetupCloseFileQueue(fq);

    CHECK(pRenErrA(NULL, "t", "s", "d", ERROR_FILE_NOT_FOUND, 0) == DPROMPT_SKIPFILE);

    /* FileExists, OpenAndMapFileForRead, UnmapAndCloseFile */
    BOOL (WINAPI *pFileExists)(LPCWSTR, WIN32_FIND_DATAW *) = (void *)GetProcAddress(sp, "FileExists");
    DWORD (WINAPI *pOpenMap)(LPCWSTR, DWORD *, HANDLE *, HANDLE *, void **) = (void *)GetProcAddress(sp, "OpenAndMapFileForRead");
    BOOL (WINAPI *pUnmapClose)(HANDLE, HANDLE, void *) = (void *)GetProcAddress(sp, "UnmapAndCloseFile");
    CHECK(pFileExists && pOpenMap && pUnmapClose);

    WCHAR src_fileW[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, src_file, -1, src_fileW, MAX_PATH);
    WIN32_FIND_DATAW fd;
    memset(&fd, 0, sizeof(fd));
    CHECK(pFileExists(src_fileW, &fd) && fd.nFileSizeLow == 22);
    CHECK(!pFileExists(L"C:\\nonexistent_440_file.xyz", NULL));

    DWORD fsz = 0; HANDLE hf = NULL, hm = NULL; void *fbuf = NULL;
    CHECK(pOpenMap(src_fileW, &fsz, &hf, &hm, &fbuf) == ERROR_SUCCESS);
    CHECK(fsz == 22 && fbuf && memcmp(fbuf, "queue-indirect-payload", 22) == 0);
    CHECK(pUnmapClose(hf, hm, fbuf));

    /* IsUserAdmin, DoesUserHavePrivilege, EnablePrivilege */
    BOOL (WINAPI *pIsAdmin)(void) = (void *)GetProcAddress(sp, "IsUserAdmin");
    BOOL (WINAPI *pHasPriv)(LPCWSTR) = (void *)GetProcAddress(sp, "DoesUserHavePrivilege");
    BOOL (WINAPI *pEnPriv)(LPCWSTR, BOOL) = (void *)GetProcAddress(sp, "EnablePrivilege");
    CHECK(pIsAdmin && pHasPriv && pEnPriv);
    (void)pIsAdmin();
    CHECK(!pHasPriv(L"SeNoSuchPrivilege440"));
    CHECK(!pEnPriv(L"SeNoSuchPrivilege440", TRUE));

    /* QueryRegistryValue & RegistryDelnode */
    LONG (WINAPI *pQReg)(HKEY, LPCWSTR, BYTE **, DWORD *, DWORD *) = (void *)GetProcAddress(sp, "QueryRegistryValue");
    BOOL (WINAPI *pRegDel)(HKEY, LPCWSTR) = (void *)GetProcAddress(sp, "RegistryDelnode");
    CHECK(pQReg && pRegDel);
    HKEY hk = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest440\\Sub", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS);
    DWORD v42 = 0x4400440;
    CHECK(RegSetValueExW(hk, L"Val", 0, REG_DWORD, (const BYTE *)&v42, sizeof(v42)) == ERROR_SUCCESS);
    BYTE *qdata = NULL; DWORD qtype = 0, qsz = 0;
    CHECK(pQReg(hk, L"Val", &qdata, &qtype, &qsz) == ERROR_SUCCESS && qtype == REG_DWORD && qsz == 4 && *(DWORD *)qdata == v42);
    pMyFree(qdata);
    RegCloseKey(hk);
    CHECK(pRegDel(HKEY_CURRENT_USER, L"Software\\TitaniaTest440"));
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest440", 0, KEY_READ, &hk) != ERROR_SUCCESS);

    /* RetreiveFileSecurity, StampFileSecurity, TakeOwnershipOfFile */
    DWORD (WINAPI *pRetSec)(LPCWSTR, void **) = (void *)GetProcAddress(sp, "RetreiveFileSecurity");
    DWORD (WINAPI *pStampSec)(LPCWSTR, void *) = (void *)GetProcAddress(sp, "StampFileSecurity");
    DWORD (WINAPI *pTakeOwn)(LPCWSTR) = (void *)GetProcAddress(sp, "TakeOwnershipOfFile");
    CHECK(pRetSec && pStampSec && pTakeOwn);
    void *sd = NULL;
    if (pRetSec(src_fileW, &sd) == ERROR_SUCCESS && sd) {
        (void)pStampSec(src_fileW, sd);
        pMyFree(sd);
    }
    (void)pTakeOwn(src_fileW);

    /* InstallCatalog & pSetupInstallCatalog */
    DWORD (WINAPI *pInstCatA)(LPCSTR, LPCSTR, LPSTR) = (void *)GetProcAddress(sp, "InstallCatalog");
    DWORD (WINAPI *pInstCatW)(LPCWSTR, LPCWSTR, LPWSTR) = (void *)GetProcAddress(sp, "pSetupInstallCatalog");
    CHECK(pInstCatA && pInstCatW);
    char cat_src[MAX_PATH], cat_full[MAX_PATH] = "";
    snprintf(cat_src, sizeof(cat_src), "%s\\test440.cat", g_base);
    write_text_file(cat_src, "dummy-cat-data");
    CHECK(pInstCatA(cat_src, "titania_test440.cat", cat_full) == ERROR_SUCCESS && strstr(cat_full, "titania_test440.cat") != NULL);
    DeleteFileA(cat_full);
    /* Reject dot/dotdot/colon catalog names */
    CHECK(pInstCatA(cat_src, "..", cat_full) == ERROR_INVALID_PARAMETER);
    CHECK(pInstCatA(cat_src, ".", cat_full) == ERROR_INVALID_PARAMETER);
    CHECK(pInstCatA(cat_src, "a:b.cat", cat_full) == ERROR_INVALID_PARAMETER);

    /* DriverStore + SetupUninstallOEMInf + pSetupGetField */
    char inf_path[MAX_PATH];
    snprintf(inf_path, sizeof(inf_path), "%s\\drv440.inf", g_base);
    write_text_file(inf_path,
        "[Version]\r\n"
        "Signature=\"$Windows NT$\"\r\n"
        "Class=System\r\n"
        "Provider=%Mfg%\r\n"
        "[Strings]\r\n"
        "Mfg=\"TitaniaTest\"\r\n"
        "[TestSec]\r\n"
        "Key1=Val1,Val2\r\n");

    HINF hinf = SetupOpenInfFileA(inf_path, NULL, INF_STYLE_WIN4, NULL);
    CHECK(hinf != INVALID_HANDLE_VALUE);
    INFCONTEXT ic;
    CHECK(SetupFindFirstLineA(hinf, "TestSec", "Key1", &ic));
    LPCWSTR f1 = pGetFld(&ic, 1);
    CHECK(f1 && wcscmp(f1, L"Val1") == 0);
    SetupCloseInfFile(hinf);

    /* CopyOEMInf + UninstallOEMInf */
    BOOL (WINAPI *pUninstOemA)(PCSTR, DWORD, PVOID) = (void *)GetProcAddress(sp, "SetupUninstallOEMInfA");
    CHECK(pUninstOemA != NULL);
    char oem_dest[MAX_PATH] = "";
    char *oem_comp = NULL;
    CHECK(SetupCopyOEMInfA(inf_path, NULL, SPOST_PATH, 0, oem_dest, sizeof(oem_dest), NULL, &oem_comp));
    CHECK(oem_comp && strstr(oem_comp, "oem") != NULL);
    CHECK(pUninstOemA(oem_comp, 0, NULL));
    CHECK(!pUninstOemA("oem99999.inf", 0, NULL) && GetLastError() == ERROR_FILE_NOT_FOUND);

    /* DriverStoreAdd/Find/Delete */
    HRESULT (WINAPI *pDSAddA)(PCSTR, void *, void *, WORD, PSTR, DWORD *) = (void *)GetProcAddress(sp, "DriverStoreAddDriverPackageA");
    HRESULT (WINAPI *pDSFindA)(PCSTR, void *, void *, WORD, void *, PSTR, DWORD *) = (void *)GetProcAddress(sp, "DriverStoreFindDriverPackageA");
    HRESULT (WINAPI *pDSDelA)(PCSTR, void *, void *) = (void *)GetProcAddress(sp, "DriverStoreDeleteDriverPackageA");
    CHECK(pDSAddA && pDSFindA && pDSDelA);
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    char ds_out[MAX_PATH] = "";
    DWORD ds_len = sizeof(ds_out);
    CHECK(pDSAddA(inf_path, NULL, NULL, si.wProcessorArchitecture, ds_out, &ds_len) == S_OK);
    CHECK(strstr(ds_out, "drv440.inf") != NULL && GetFileAttributesA(ds_out) != INVALID_FILE_ATTRIBUTES);

    char ds_found[MAX_PATH] = "";
    DWORD ds_flen = sizeof(ds_found);
    CHECK(pDSFindA(inf_path, NULL, NULL, si.wProcessorArchitecture, NULL, ds_found, &ds_flen) == S_OK);
    CHECK(strcmp(ds_out, ds_found) == 0);
    /* Wrong arch -> E_INVALIDARG */
    ds_flen = sizeof(ds_found);
    CHECK(pDSFindA(inf_path, NULL, NULL, (WORD)(si.wProcessorArchitecture ^ 1), NULL, ds_found, &ds_flen) == E_INVALIDARG);
    /* Delete & verify gone */
    CHECK(pDSDelA(inf_path, NULL, NULL) == S_OK);
    ds_flen = sizeof(ds_found);
    CHECK(FAILED(pDSFindA(inf_path, NULL, NULL, si.wProcessorArchitecture, NULL, ds_found, &ds_flen)));

    FreeLibrary(sp);
}

/* ------------------------------------------------------------------ 2. updspapi */

static void test_updspapi(void)
{
    HMODULE u = LoadLibraryA("updspapi.dll");
    CHECK(u != NULL);
    if (!u) return;

    static const char *const kUpdExports[] = {
        "UpdSpCloseFileQueue", "UpdSpCloseInfFile", "UpdSpCommitFileQueueA", "UpdSpCommitFileQueueW",
        "UpdSpCopyErrorA", "UpdSpCopyErrorW", "UpdSpDecompressOrCopyFileA", "UpdSpDecompressOrCopyFileW",
        "UpdSpDefaultQueueCallbackA", "UpdSpDefaultQueueCallbackW", "UpdSpDeleteErrorA", "UpdSpDeleteErrorW",
        "UpdSpEnumInfSectionsA", "UpdSpEnumInfSectionsW", "UpdSpFindFirstLineA", "UpdSpFindFirstLineW",
        "UpdSpFindNextLine", "UpdSpFindNextMatchLineA", "UpdSpFindNextMatchLineW", "UpdSpGetBinaryField",
        "UpdSpGetFieldCount", "UpdSpGetIntField", "UpdSpGetLineByIndexA", "UpdSpGetLineByIndexW",
        "UpdSpGetLineCountA", "UpdSpGetLineCountW", "UpdSpGetLineTextA", "UpdSpGetLineTextW",
        "UpdSpGetMultiSzFieldA", "UpdSpGetMultiSzFieldW", "UpdSpGetSourceFileLocationA", "UpdSpGetSourceFileLocationW",
        "UpdSpGetSourceInfoA", "UpdSpGetSourceInfoW", "UpdSpGetStringFieldA", "UpdSpGetStringFieldW",
        "UpdSpGetTargetPathA", "UpdSpGetTargetPathW", "UpdSpInitDefaultQueueCallback", "UpdSpInitDefaultQueueCallbackEx",
        "UpdSpInstallFilesFromInfSectionA", "UpdSpInstallFilesFromInfSectionW",
        "UpdSpInstallFromInfSectionA", "UpdSpInstallFromInfSectionW", "UpdSpIterateCabinetA", "UpdSpIterateCabinetW",
        "UpdSpOpenAppendInfFileA", "UpdSpOpenAppendInfFileW", "UpdSpOpenFileQueue",
        "UpdSpOpenInfFileA", "UpdSpOpenInfFileW", "UpdSpPromptForDiskA", "UpdSpPromptForDiskW",
        "UpdSpQueueCopyA", "UpdSpQueueCopySectionA", "UpdSpQueueCopySectionW", "UpdSpQueueCopyW",
        "UpdSpQueueDeleteA", "UpdSpQueueDeleteSectionA", "UpdSpQueueDeleteSectionW", "UpdSpQueueDeleteW",
        "UpdSpScanFileQueueA", "UpdSpScanFileQueueW", "UpdSpSetDirectoryIdA", "UpdSpSetDirectoryIdW",
        "UpdSpSetDynamicStringA", "UpdSpStringTableAddString", "UpdSpStringTableAddStringEx",
        "UpdSpStringTableDestroy", "UpdSpStringTableInitialize", "UpdSpStringTableInitializeEx",
        "UpdSpStringTableLookUpString", "UpdSpStringTableLookUpStringEx", "UpdSpTermDefaultQueueCallback"
    };
    for (size_t i = 0; i < sizeof(kUpdExports) / sizeof(kUpdExports[0]); i++) {
        CHECK(GetProcAddress(u, kUpdExports[i]) != NULL);
    }

    HINF (WINAPI *uOpenA)(PCSTR, PCSTR, DWORD, PUINT) = (void *)GetProcAddress(u, "UpdSpOpenInfFileA");
    void (WINAPI *uClose)(HINF) = (void *)GetProcAddress(u, "UpdSpCloseInfFile");
    DWORD (WINAPI *uSetDyn)(HINF, LPCSTR, LPCSTR) = (void *)GetProcAddress(u, "UpdSpSetDynamicStringA");
    BOOL (WINAPI *uFindA)(HINF, PCSTR, PCSTR, PINFCONTEXT) = (void *)GetProcAddress(u, "UpdSpFindFirstLineA");
    BOOL (WINAPI *uGetStrA)(PINFCONTEXT, DWORD, PSTR, DWORD, PDWORD) = (void *)GetProcAddress(u, "UpdSpGetStringFieldA");

    char uinf[MAX_PATH];
    snprintf(uinf, sizeof(uinf), "%s\\upd440.inf", g_base);
    write_text_file(uinf, "[Version]\r\nSignature=\"$Windows NT$\"\r\n[Data]\r\nItem=%DynKey%\r\n");
    HINF hi = uOpenA(uinf, NULL, INF_STYLE_WIN4, NULL);
    CHECK(hi != INVALID_HANDLE_VALUE);
    CHECK(uSetDyn(hi, "DynKey", "DynamicValue440") == 1);
    INFCONTEXT ic;
    CHECK(uFindA(hi, "Data", "Item", &ic));
    char val[64] = "";
    CHECK(uGetStrA(&ic, 1, val, sizeof(val), NULL) && strcmp(val, "DynamicValue440") == 0);
    uClose(hi);

    FreeLibrary(u);
}

/* ------------------------------------------------------------------ 3. advpack */

static void test_advpack(void)
{
    HMODULE ap = LoadLibraryA("advpack.dll");
    CHECK(ap != NULL);
    if (!ap) return;

    static const char *const kAdvExports[] = {
        "AddDelBackupEntry", "AddDelBackupEntryA", "AddDelBackupEntryW",
        "AdvInstallFile", "AdvInstallFileA", "AdvInstallFileW", "CloseINFEngine",
        "DelNode", "DelNodeA", "DelNodeW", "DelNodeRunDLL32", "DelNodeRunDLL32A", "DelNodeRunDLL32W",
        "DoInfInstall", "ExecuteCab", "ExecuteCabA", "ExecuteCabW",
        "ExtractFiles", "ExtractFilesA", "ExtractFilesW",
        "FileSaveMarkNotExist", "FileSaveMarkNotExistA", "FileSaveMarkNotExistW",
        "FileSaveRestore", "FileSaveRestoreA", "FileSaveRestoreW",
        "FileSaveRestoreOnINF", "FileSaveRestoreOnINFA", "FileSaveRestoreOnINFW",
        "GetVersionFromFile", "GetVersionFromFileA", "GetVersionFromFileW",
        "GetVersionFromFileEx", "GetVersionFromFileExA", "GetVersionFromFileExW",
        "IsNTAdmin", "LaunchINFSection", "LaunchINFSectionA", "LaunchINFSectionW",
        "LaunchINFSectionEx", "LaunchINFSectionExA", "LaunchINFSectionExW",
        "NeedReboot", "NeedRebootInit", "OpenINFEngine", "OpenINFEngineA", "OpenINFEngineW",
        "RebootCheckOnInstall", "RebootCheckOnInstallA", "RebootCheckOnInstallW",
        "RegInstall", "RegInstallA", "RegInstallW", "RegRestoreAll", "RegRestoreAllA", "RegRestoreAllW",
        "RegSaveRestore", "RegSaveRestoreA", "RegSaveRestoreW",
        "RegSaveRestoreOnINF", "RegSaveRestoreOnINFA", "RegSaveRestoreOnINFW",
        "RegisterOCX", "RunSetupCommand", "RunSetupCommandA", "RunSetupCommandW",
        "SetPerUserSecValues", "SetPerUserSecValuesA", "SetPerUserSecValuesW",
        "TranslateInfString", "TranslateInfStringA", "TranslateInfStringW",
        "TranslateInfStringEx", "TranslateInfStringExA", "TranslateInfStringExW",
        "UserInstStubWrapper", "UserInstStubWrapperA", "UserInstStubWrapperW",
        "UserUnInstStubWrapper", "UserUnInstStubWrapperA", "UserUnInstStubWrapperW"
    };
    for (size_t i = 0; i < sizeof(kAdvExports) / sizeof(kAdvExports[0]); i++) {
        CHECK(GetProcAddress(ap, kAdvExports[i]) != NULL);
    }

    /* OpenINFEngine / TranslateInfString / TranslateInfStringEx / CloseINFEngine */
    HRESULT (WINAPI *pOpenInfA)(PCSTR, PCSTR, DWORD, HINF *, PVOID) = (void *)GetProcAddress(ap, "OpenINFEngineA");
    HRESULT (WINAPI *pCloseInf)(HINF) = (void *)GetProcAddress(ap, "CloseINFEngine");
    HRESULT (WINAPI *pTransA)(PCSTR, PCSTR, PCSTR, PCSTR, PSTR, DWORD, PDWORD, PVOID) = (void *)GetProcAddress(ap, "TranslateInfStringA");
    HRESULT (WINAPI *pTransExA)(HINF, PCSTR, PCSTR, PCSTR, PSTR, DWORD, PDWORD, PVOID) = (void *)GetProcAddress(ap, "TranslateInfStringExA");
    char ainf[MAX_PATH];
    snprintf(ainf, sizeof(ainf), "%s\\adv440.inf", g_base);
    write_text_file(ainf,
        "[Version]\r\nSignature=\"$Chicago$\"\r\n"
        "[DefaultInstall]\r\nCustomDestination=CustDest\r\n"
        "[CustDest]\r\n49000=MyDestSec,1\r\n"
        "[MyDestSec]\r\n\"HKLM\",\"Software\\NoSuch440\",\"NoVal\",\"\",\"C:\\Fallback440\"\r\n"
        "[Strings]\r\nGreeting=\"HelloAdv440\"\r\n"
        "[MySec]\r\nPath=\"%49000%\\sub\"\r\nMsg=\"%Greeting%\"\r\n");

    char out[256] = "";
    DWORD req = 0;
    CHECK(pTransA(ainf, "DefaultInstall", "MySec", "Msg", out, sizeof(out), &req, NULL) == S_OK);
    CHECK(strcmp(out, "HelloAdv440") == 0);
    CHECK(pTransA(ainf, "DefaultInstall", "MySec", "Path", out, sizeof(out), &req, NULL) == S_OK);
    CHECK(strcmp(out, "C:\\Fallback440\\sub") == 0);
    /* Too-small buffer */
    CHECK(pTransA(ainf, "DefaultInstall", "MySec", "Msg", out, 4, &req, NULL) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));

    HINF eh = NULL;
    CHECK(pOpenInfA(ainf, "DefaultInstall", 0, &eh, NULL) == S_OK && eh != NULL);
    CHECK(pTransExA(eh, ainf, "MySec", "Msg", out, sizeof(out), &req, NULL) == S_OK && strcmp(out, "HelloAdv440") == 0);
    CHECK(pCloseInf(eh) == S_OK);
    CHECK(pCloseInf(NULL) == E_INVALIDARG);

    /* Real NeedRebootInit / NeedReboot tracking */
    DWORD (WINAPI *pNRInit)(void) = (void *)GetProcAddress(ap, "NeedRebootInit");
    BOOL  (WINAPI *pNR)(DWORD) = (void *)GetProcAddress(ap, "NeedReboot");
    DWORD tok1 = pNRInit();
    CHECK(!pNR(tok1));
    /* Add a pending file rename operation in Session Manager, verify NeedReboot(tok1) becomes TRUE! */
    HKEY hsm = NULL;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager",
                        0, NULL, 0, KEY_ALL_ACCESS, NULL, &hsm, NULL) == ERROR_SUCCESS) {
        BYTE orig[4096]; DWORD orig_sz = sizeof(orig), orig_type = 0;
        BOOL had_orig = (RegQueryValueExW(hsm, L"PendingFileRenameOperations", NULL, &orig_type, orig, &orig_sz) == ERROR_SUCCESS);
        static const WCHAR pending[] = L"\\??\\C:\\t440_a.tmp\0\\??\\C:\\t440_b.tmp\0";
        CHECK(RegSetValueExW(hsm, L"PendingFileRenameOperations", 0, REG_MULTI_SZ,
                             (const BYTE *)pending, sizeof(pending)) == ERROR_SUCCESS);
        CHECK(pNR(tok1) == TRUE);
        DWORD tok2 = pNRInit();
        CHECK(pNR(tok2) == FALSE);
        if (had_orig) RegSetValueExW(hsm, L"PendingFileRenameOperations", 0, orig_type, orig, orig_sz);
        else RegDeleteValueW(hsm, L"PendingFileRenameOperations");
        RegCloseKey(hsm);
    }

    /* AdvInstallFile + DelNode + DelNodeRunDLL32 */
    HRESULT (WINAPI *pAdvInstA)(HWND, LPCSTR, LPCSTR, LPCSTR, LPCSTR, DWORD, DWORD) = (void *)GetProcAddress(ap, "AdvInstallFileA");
    HRESULT (WINAPI *pDelNodeA)(LPCSTR, DWORD) = (void *)GetProcAddress(ap, "DelNodeA");
    HRESULT (WINAPI *pDelNodeRD)(HWND, HINSTANCE, LPSTR, INT) = (void *)GetProcAddress(ap, "DelNodeRunDLL32A");
    char adir[MAX_PATH], asrc[MAX_PATH], adst[MAX_PATH];
    snprintf(adir, sizeof(adir), "%s\\advcopy", g_base);
    CreateDirectoryA(adir, NULL);
    snprintf(asrc, sizeof(asrc), "%s\\a1.txt", g_base);
    snprintf(adst, sizeof(adst), "%s\\a2.txt", adir);
    write_text_file(asrc, "adv-v1");
    CHECK(pAdvInstA(NULL, g_base, "a1.txt", adir, "a2.txt", AIF_QUIET, 0) == S_OK);
    char rbuf[64] = "";
    CHECK(read_text_file(adst, rbuf, sizeof(rbuf)) > 0 && strcmp(rbuf, "adv-v1") == 0);
    /* Missing source with AIF_QUIET must abort cleanly (no infinite retry) and
     * with AIF_FORCE_FILE_IN_USE must NOT stage a pending rename or mark reboot needed */
    {
        DWORD tok_aif = pNRInit();
        CHECK(FAILED(pAdvInstA(NULL, g_base, "no_such_src_440.txt", adir, "out.txt", AIF_QUIET, 0)));
        CHECK(FAILED(pAdvInstA(NULL, g_base, "no_such_src_440.txt", adir, "out.txt", AIF_QUIET | AIF_FORCE_FILE_IN_USE, 0)));
        CHECK(!pNR(tok_aif));
    }
    /* ADN_DEL_IF_EMPTY fails on non-empty dir */
    CHECK(pDelNodeA(adir, ADN_DEL_IF_EMPTY) == E_FAIL);
    /* Refuse deleting drive roots, system paths, forward-slash/dotdot/NT-prefix bypasses */
    CHECK(pDelNodeA("C:\\", 0) == E_FAIL);
    CHECK(pDelNodeA("Z:\\", 0) == E_FAIL);
    CHECK(pDelNodeA("C:/windows/system32", 0) == E_FAIL);
    CHECK(pDelNodeA("C:\\windows\\temp\\..", 0) == E_FAIL);
    CHECK(pDelNodeA("C:\\foo\\..", 0) == E_FAIL);
    CHECK(pDelNodeA("\\\\?\\C:\\Windows", ADN_DEL_UNC_PATHS) == E_FAIL);
    /* a host folder named " " is not the folder it is in: no endless walk, and nothing beside it goes */
    {
        char in[MAX_PATH], odd[MAX_PATH + 8];
        snprintf(in, sizeof in, "%s\\in", adir);
        snprintf(odd, sizeof odd, "\\\\?\\%s\\ ", in);
        CHECK(CreateDirectoryA(in, NULL) && CreateDirectoryA(odd, NULL));
        CHECK(pDelNodeA(in, 0) == E_FAIL);
        CHECK(GetFileAttributesA(odd) != INVALID_FILE_ATTRIBUTES && GetFileAttributesA(adst) != INVALID_FILE_ATTRIBUTES);
        CHECK(RemoveDirectoryA(odd));
    }
    /* DelNodeRunDLL32 deletes recursive dir */
    char rdcmd[MAX_PATH + 16];
    snprintf(rdcmd, sizeof(rdcmd), "%s,0", adir);
    CHECK(pDelNodeRD(NULL, NULL, rdcmd, 0) == S_OK);
    CHECK(GetFileAttributesA(adir) == INVALID_FILE_ATTRIBUTES);

    /* FileSaveRestore + AddDelBackupEntry */
    HRESULT (WINAPI *pFSR)(HWND, LPSTR, LPSTR, LPSTR, DWORD) = (void *)GetProcAddress(ap, "FileSaveRestoreA");
    HRESULT (WINAPI *pAddDelBak)(LPCSTR, LPCSTR, LPCSTR, DWORD) = (void *)GetProcAddress(ap, "AddDelBackupEntryA");
    CHECK(pFSR && pAddDelBak);
    /* Reject path traversal / separator / colon / dot in base name */
    {
        static const char *bad_names[] = { "..\\evil440", "a\\b", "a/b", "C:evil", ".", ".." };
        int bi;
        for (bi = 0; bi < (int)(sizeof(bad_names) / sizeof(bad_names[0])); bi++) {
            CHECK(pFSR(NULL, NULL, g_base, (LPSTR)bad_names[bi], AFSR_RESTORE) == E_INVALIDARG);
            CHECK(pAddDelBak("x.txt", g_base, bad_names[bi], 0) == E_INVALIDARG);
        }
    }
    char fbak_dir[MAX_PATH], ftarget[MAX_PATH];
    snprintf(fbak_dir, sizeof(fbak_dir), "%s\\fbak", g_base);
    snprintf(ftarget, sizeof(ftarget), "%s\\saved.txt", g_base);
    CreateDirectoryA(fbak_dir, NULL);
    write_text_file(ftarget, "ORIGINAL-440");
    char flist[MAX_PATH + 4];
    memset(flist, 0, sizeof(flist));
    strcpy(flist, ftarget); /* double-NUL terminated */
    CHECK(pFSR(NULL, flist, fbak_dir, "bk440", 0) == S_OK);
    write_text_file(ftarget, "MODIFIED-440");
    CHECK(pFSR(NULL, NULL, fbak_dir, "bk440", AFSR_RESTORE) == S_OK);
    CHECK(read_text_file(ftarget, rbuf, sizeof(rbuf)) > 0 && strcmp(rbuf, "ORIGINAL-440") == 0);
    /* Non-destructive failed restore: preserve backup when target copy fails, then succeed on retry */
    {
        char sub_dir[MAX_PATH], sub_file[MAX_PATH], slist[MAX_PATH + 4];
        snprintf(sub_dir, sizeof(sub_dir), "%s\\sub440", g_base);
        snprintf(sub_file, sizeof(sub_file), "%s\\f.txt", sub_dir);
        CreateDirectoryA(sub_dir, NULL);
        write_text_file(sub_file, "KEEP-440");
        memset(slist, 0, sizeof(slist));
        strcpy(slist, sub_file);
        CHECK(pFSR(NULL, slist, fbak_dir, "bksub440", 0) == S_OK);
        CHECK(DeleteFileA(sub_file));
        CHECK(RemoveDirectoryA(sub_dir));
        CHECK(pFSR(NULL, NULL, fbak_dir, "bksub440", AFSR_RESTORE) == E_FAIL);
        CHECK(CreateDirectoryA(sub_dir, NULL));
        CHECK(pFSR(NULL, NULL, fbak_dir, "bksub440", AFSR_RESTORE) == S_OK);
        CHECK(read_text_file(sub_file, rbuf, sizeof(rbuf)) > 0 && strcmp(rbuf, "KEEP-440") == 0);
    }

    /* RegSaveRestore + RegRestoreAll */
    HRESULT (WINAPI *pRSR)(HWND, PCSTR, HKEY, PCSTR, PCSTR, PCSTR, DWORD) = (void *)GetProcAddress(ap, "RegSaveRestoreA");
    HRESULT (WINAPI *pRRA)(HWND, PSTR, HKEY) = (void *)GetProcAddress(ap, "RegRestoreAllA");
    HKEY hbak = NULL, hwork = NULL;
    CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaTest440Bak", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hbak, NULL) == ERROR_SUCCESS);
    CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaTest440Work", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hwork, NULL) == ERROR_SUCCESS);
    const char *orig_val = "Before440";
    CHECK(RegSetValueExA(hwork, "Item", 0, REG_SZ, (const BYTE *)orig_val, (DWORD)strlen(orig_val) + 1) == ERROR_SUCCESS);
    CHECK(pRSR(NULL, "t", hbak, "HKCU", "Software\\TitaniaTest440Work", "Item", 0) == S_OK);
    const char *mod_val = "After440";
    CHECK(RegSetValueExA(hwork, "Item", 0, REG_SZ, (const BYTE *)mod_val, (DWORD)strlen(mod_val) + 1) == ERROR_SUCCESS);
    CHECK(pRRA(NULL, "t", hbak) == S_OK);
    DWORD vsz = sizeof(rbuf);
    CHECK(RegQueryValueExA(hwork, "Item", NULL, NULL, (BYTE *)rbuf, &vsz) == ERROR_SUCCESS && strcmp(rbuf, "Before440") == 0);
    RegCloseKey(hwork);
    RegCloseKey(hbak);
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaTest440Bak");
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaTest440Work");

    /* SetPerUserSecValues */
    HRESULT (WINAPI *pSetPU)(PPERUSERSECTION) = (void *)GetProcAddress(ap, "SetPerUserSecValuesA");
    PERUSERSECTION pu;
    memset(&pu, 0, sizeof(pu));
    strcpy(pu.szGUID, "{44004400-1111-2222-3333-444455556666}");
    strcpy(pu.szDispName, "Titania440Comp");
    strcpy(pu.szVersion, "1,0,0,0");
    pu.dwIsInstalled = 1;
    CHECK(pSetPU(&pu) == S_OK);
    HKEY has = NULL;
    CHECK(RegOpenKeyExA(HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Active Setup\\Installed Components\\{44004400-1111-2222-3333-444455556666}",
        0, KEY_READ, &has) == ERROR_SUCCESS);
    if (has) {
        DWORD inst = 0, isz = sizeof(inst);
        CHECK(RegQueryValueExA(has, "IsInstalled", NULL, NULL, (BYTE *)&inst, &isz) == ERROR_SUCCESS && inst == 1);
        RegCloseKey(has);
    }
    RegDeleteTreeA(HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Active Setup\\Installed Components\\{44004400-1111-2222-3333-444455556666}");

    /* RebootCheckOnInstall + LaunchINFSection */
    HRESULT (WINAPI *pRbChk)(HWND, PCSTR, PCSTR, DWORD) = (void *)GetProcAddress(ap, "RebootCheckOnInstallA");
    INT (WINAPI *pLaunch)(HWND, HINSTANCE, PSTR, INT) = (void *)GetProcAddress(ap, "LaunchINFSectionA");
    char rbinf[MAX_PATH];
    snprintf(rbinf, sizeof(rbinf), "%s\\rb440.inf", g_base);
    write_text_file(rbinf,
        "[Version]\r\nSignature=\"$Windows NT$\"\r\n"
        "[NoRb]\r\nAddReg=AddReg440\r\n"
        "[YesRb]\r\nReboot=1\r\n"
        "[AddReg440]\r\nHKCU,\"Software\\TitaniaTest440Launch\",\"Ran\",0,\"Yes\"\r\n");
    CHECK(pRbChk(NULL, rbinf, "NoRb", 0) == S_FALSE);
    CHECK(pRbChk(NULL, rbinf, "YesRb", 0) == S_OK);
    char lcmd[MAX_PATH + 32];
    snprintf(lcmd, sizeof(lcmd), "%s,NoRb,1", rbinf);
    CHECK(pLaunch(NULL, NULL, lcmd, 0) == 0);
    HKEY hlan = NULL;
    CHECK(RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\TitaniaTest440Launch", 0, KEY_READ, &hlan) == ERROR_SUCCESS);
    if (hlan) {
        vsz = sizeof(rbuf);
        CHECK(RegQueryValueExA(hlan, "Ran", NULL, NULL, (BYTE *)rbuf, &vsz) == ERROR_SUCCESS && strcmp(rbuf, "Yes") == 0);
        RegCloseKey(hlan);
    }
    RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\TitaniaTest440Launch");

    FreeLibrary(ap);
}

/* ------------------------------------------------------------------ 4. sfc & sfc_os */

static void test_sfc(void)
{
    HMODULE sfc = LoadLibraryA("sfc.dll");
    HMODULE sfcos = LoadLibraryA("sfc_os.dll");
    CHECK(sfc != NULL && sfcos != NULL);
    if (!sfc || !sfcos) return;

    BOOL (WINAPI *pIsKeyProt)(HKEY, LPCWSTR, REGSAM) = (void *)GetProcAddress(sfc, "SfcIsKeyProtected");
    BOOL (WINAPI *pIsFileProt)(HANDLE, LPCWSTR) = (void *)GetProcAddress(sfc, "SfcIsFileProtected");
    BOOL (WINAPI *pNextProt)(HANDLE, PPROTECTED_FILE_DATA) = (void *)GetProcAddress(sfc, "SfcGetNextProtectedFile");
    BOOL (WINAPI *pVerify)(LPCSTR, LPSTR, DWORD) = (void *)GetProcAddress(sfc, "SfpVerifyFile");
    BOOL (WINAPI *pSR)(PRESTOREPOINTINFOA, PSTATEMGRSTATUS) = (void *)GetProcAddress(sfc, "SRSetRestorePoint");
    BOOL (WINAPI *pSRW)(PRESTOREPOINTINFOW, PSTATEMGRSTATUS) = (void *)GetProcAddress(sfcos, "SRSetRestorePointW");
    HANDLE (WINAPI *pConn)(LPCWSTR) = (void *)GetProcAddress(sfcos, "SfcConnectToServer");
    CHECK(pIsKeyProt && pIsFileProt && pNextProt && pVerify && pSR && pSRW && pConn);

    /* Real SfcIsKeyProtected checks */
    CHECK(!pIsKeyProt(NULL, L"SOFTWARE\\Test", 0) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(!pIsKeyProt(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Test", 0xFFFF) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(pIsKeyProt(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", 0) == TRUE);
    CHECK(pIsKeyProt(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager", KEY_WOW64_64KEY) == TRUE);
    CHECK(!pIsKeyProt(HKEY_LOCAL_MACHINE, L"SOFTWARE\\TitaniaUnprotected440", 0) && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(!pIsKeyProt(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", 0) && GetLastError() == ERROR_FILE_NOT_FOUND);

    /* SfcGetNextProtectedFile (Win11 26100 / Vista+ WRP: always FALSE + ERROR_NO_MORE_FILES) */
    PROTECTED_FILE_DATA pfd;
    memset(&pfd, 0, sizeof(pfd));
    SetLastError(0);
    CHECK(!pNextProt(NULL, &pfd) && GetLastError() == ERROR_NO_MORE_FILES && pfd.FileNumber == 0);
    SetLastError(0);
    CHECK(!pNextProt(NULL, NULL) && GetLastError() == ERROR_NO_MORE_FILES);

    /* SfcConnectToServer */
    CHECK(pConn(NULL) != NULL);
    CHECK(pConn(L"\\\\nonexistent-remote-server-440") == NULL);

    /* SfpVerifyFile */
    char errb[64] = "x";
    CHECK(!pVerify(NULL, errb, sizeof(errb)) && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED);
    CHECK(!pVerify("C:\\no_such_sfp_file_440.dll", errb, sizeof(errb)) && GetLastError() == ERROR_CALL_NOT_IMPLEMENTED);

    /* SRSetRestorePointA / W (packed structs!) */
    CHECK(sizeof(RESTOREPOINTINFOA) == 80);
    CHECK(sizeof(RESTOREPOINTINFOW) == 528);
    CHECK(sizeof(STATEMGRSTATUS) == 12);

    RESTOREPOINTINFOA rpa;
    STATEMGRSTATUS st;
    memset(&rpa, 0, sizeof(rpa));
    memset(&st, 0, sizeof(st));
    rpa.dwEventType = BEGIN_SYSTEM_CHANGE;
    rpa.dwRestorePtType = APPLICATION_INSTALL;
    strcpy(rpa.szDescription, "Titania440 Install");
    CHECK(pSR(&rpa, &st) == TRUE && st.nStatus == ERROR_SUCCESS && st.llSequenceNumber >= 1);
    INT64 seq = st.llSequenceNumber;

    rpa.dwEventType = END_SYSTEM_CHANGE;
    rpa.llSequenceNumber = seq;
    CHECK(pSR(&rpa, &st) == TRUE && st.nStatus == ERROR_SUCCESS && st.llSequenceNumber == seq);

    /* Invalid event type */
    rpa.dwEventType = 999;
    CHECK(pSR(&rpa, &st) == FALSE && st.nStatus == ERROR_INVALID_DATA);

    /* Restore point types 15..18 (BACKUP..CRITICAL_UPDATE) valid; 19 invalid */
    {
        DWORD rpt;
        for (rpt = 15; rpt <= 18; rpt++) {
            memset(&rpa, 0, sizeof(rpa));
            rpa.dwEventType = BEGIN_SYSTEM_CHANGE;
            rpa.dwRestorePtType = rpt;
            strcpy(rpa.szDescription, "Titania440 RP");
            CHECK(pSR(&rpa, &st) == TRUE && st.nStatus == ERROR_SUCCESS);
            rpa.dwEventType = END_SYSTEM_CHANGE;
            rpa.llSequenceNumber = st.llSequenceNumber;
            CHECK(pSR(&rpa, &st) == TRUE && st.nStatus == ERROR_SUCCESS);
        }
        memset(&rpa, 0, sizeof(rpa));
        rpa.dwEventType = BEGIN_SYSTEM_CHANGE;
        rpa.dwRestorePtType = 19;
        strcpy(rpa.szDescription, "Titania440 BadRP");
        CHECK(pSR(&rpa, &st) == FALSE && st.nStatus == ERROR_INVALID_DATA);
    }

    RESTOREPOINTINFOW rpw;
    memset(&rpw, 0, sizeof(rpw));
    rpw.dwEventType = BEGIN_SYSTEM_CHANGE;
    rpw.dwRestorePtType = DEVICE_DRIVER_INSTALL;
    wcscpy(rpw.szDescription, L"Titania440 Driver");
    CHECK(pSRW(&rpw, &st) == TRUE && st.nStatus == ERROR_SUCCESS && st.llSequenceNumber > seq);
    rpw.dwEventType = END_SYSTEM_CHANGE;
    rpw.llSequenceNumber = st.llSequenceNumber;
    CHECK(pSRW(&rpw, &st) == TRUE && st.nStatus == ERROR_SUCCESS);

    FreeLibrary(sfcos);
    FreeLibrary(sfc);
}

/* ------------------------------------------------------------------ 5. difxapi */

static int g_cdecl_logs = 0;
static int g_stdcall_logs = 0;

static void __cdecl difx_cdecl_cb_w(DWORD ev, DWORD err, const WCHAR *desc, void *ctx)
{
    (void)ev; (void)err;
    if (desc && ctx == (void *)(uintptr_t)0x4401) g_cdecl_logs++;
}

static void WINAPI difx_stdcall_cb_a(DWORD ev, DWORD err, const char *desc, void *ctx)
{
    (void)ev; (void)err;
    if (desc && ctx == (void *)(uintptr_t)0x4402) g_stdcall_logs++;
}

typedef struct {
    WCHAR *pApplicationId, *pDisplayName, *pProductName, *pMfgName;
} DIFX_INFO_W;

static void test_difxapi(void)
{
    HMODULE dx = LoadLibraryA("difxapi.dll");
    CHECK(dx != NULL);
    if (!dx) return;

    void  (WINAPI *pSetApiW)(void *, void *) = (void *)GetProcAddress(dx, "DIFXAPISetLogCallbackW");
    void  (WINAPI *pSetStdA)(void *, void *) = (void *)GetProcAddress(dx, "SetDifxLogCallbackA");
    DWORD (WINAPI *pPreW)(PCWSTR, DWORD) = (void *)GetProcAddress(dx, "DriverPackagePreinstallW");
    DWORD (WINAPI *pInstW)(PCWSTR, DWORD, const DIFX_INFO_W *, BOOL *) = (void *)GetProcAddress(dx, "DriverPackageInstallW");
    DWORD (WINAPI *pUninstW)(PCWSTR, DWORD, const DIFX_INFO_W *, BOOL *) = (void *)GetProcAddress(dx, "DriverPackageUninstallW");
    DWORD (WINAPI *pGetPathA)(PCSTR, PSTR, DWORD *) = (void *)GetProcAddress(dx, "DriverPackageGetPathA");
    DWORD (WINAPI *pGetPathW)(PCWSTR, PWSTR, DWORD *) = (void *)GetProcAddress(dx, "DriverPackageGetPathW");
    CHECK(pSetApiW && pSetStdA && pPreW && pInstW && pUninstW && pGetPathA && pGetPathW);
    CHECK(GetProcAddress(dx, "DIFXAPISetLogCallbackA") != NULL);
    CHECK(GetProcAddress(dx, "SetDifxLogCallbackW") != NULL);
    CHECK(GetProcAddress(dx, "DriverPackagePreinstallA") != NULL);
    CHECK(GetProcAddress(dx, "DriverPackageInstallA") != NULL);
    CHECK(GetProcAddress(dx, "DriverPackageUninstallA") != NULL);

    char dinf[MAX_PATH];
    WCHAR dinfW[MAX_PATH];
    snprintf(dinf, sizeof(dinf), "%s\\difx440.inf", g_base);
    MultiByteToWideChar(CP_ACP, 0, dinf, -1, dinfW, MAX_PATH);
    write_text_file(dinf, "[Version]\r\nSignature=\"$Windows NT$\"\r\nClass=System\r\nProvider=Titania\r\n");

    /* Test __cdecl callback */
    pSetApiW((void *)difx_cdecl_cb_w, (void *)(uintptr_t)0x4401);
    CHECK(pPreW(dinfW, 0) == ERROR_SUCCESS);
    CHECK(g_cdecl_logs >= 1);
    /* Second preinstall without REPAIR returns ERROR_ALREADY_EXISTS */
    CHECK(pPreW(dinfW, 0) == ERROR_ALREADY_EXISTS);
    /* With DRIVER_PACKAGE_REPAIR (1) succeeds */
    CHECK(pPreW(dinfW, 1) == ERROR_SUCCESS);

    /* GetPath size query & fetch */
    DWORD cnt = 0;
    CHECK(pGetPathW(dinfW, NULL, &cnt) == ERROR_INSUFFICIENT_BUFFER && cnt > 10);
    WCHAR stagedW[MAX_PATH] = { 0 };
    cnt = MAX_PATH;
    CHECK(pGetPathW(dinfW, stagedW, &cnt) == ERROR_SUCCESS && wcsstr(stagedW, L"difx440.inf") != NULL);
    char stagedA[MAX_PATH] = "";
    cnt = MAX_PATH;
    CHECK(pGetPathA(dinf, stagedA, &cnt) == ERROR_SUCCESS && strstr(stagedA, "difx440.inf") != NULL);

    /* Switch to __stdcall (WINAPI) callback & test Install + Uninstall */
    pSetStdA((void *)difx_stdcall_cb_a, (void *)(uintptr_t)0x4402);
    BOOL need_rb = TRUE;
    DIFX_INFO_W info = { (WCHAR *)L"App440", (WCHAR *)L"Disp440", (WCHAR *)L"Prod440", (WCHAR *)L"Mfg440" };
    CHECK(pInstW(dinfW, 0, &info, &need_rb) == ERROR_SUCCESS && need_rb == FALSE);
    CHECK(g_stdcall_logs >= 1);

    CHECK(pUninstW(dinfW, 0x20 /* DRIVER_PACKAGE_DELETE_FILES */, &info, &need_rb) == ERROR_SUCCESS && need_rb == FALSE);
    cnt = MAX_PATH;
    CHECK(pGetPathW(dinfW, stagedW, &cnt) == 0xE0000302U /* ERROR_DRIVER_PACKAGE_NOT_IN_STORE */);

    /* Error paths */
    CHECK(pPreW(NULL, 0) == ERROR_INVALID_PARAMETER);
    CHECK(pPreW(L"C:\\no_such_difx_440.inf", 0) == ERROR_FILE_NOT_FOUND);
    pSetApiW(NULL, NULL);

    FreeLibrary(dx);
}

int main(void)
{
    char tmp[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp);
    snprintf(g_base, sizeof(g_base), "%stitania_p2_inst_440_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(g_base, NULL);
    MultiByteToWideChar(CP_ACP, 0, g_base, -1, g_baseW, MAX_PATH);

    test_setupapi();
    test_updspapi();
    test_advpack();
    test_sfc();
    test_difxapi();

    /* Clean up temp dir using advpack DelNodeA */
    HMODULE ap = LoadLibraryA("advpack.dll");
    if (ap) {
        HRESULT (WINAPI *pDelNodeA)(LPCSTR, DWORD) = (void *)GetProcAddress(ap, "DelNodeA");
        if (pDelNodeA) pDelNodeA(g_base, 0);
        FreeLibrary(ap);
    }

    if (fails) {
        printf("P2_INST_440 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("P2_INST_440 OK\n");
    return 0;
}
