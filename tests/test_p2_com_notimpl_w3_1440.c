/*
 * Phase 2 Wave 2P regression test (test_p2_com_notimpl_w3_1440.c):
 * Exercises newly implemented COM methods + Win11 E_NOTIMPL parity + invalid/NULL/bad-ptr edge cases
 * across all 5 owned files:
 *   1. src/p3_kernel_sat.cpp (vssapi.dll: IVssBackupComponents, IVssAsync, IVssEnumObject, metadata/express/desc)
 *   2. src/p4_satellites.cpp (inetcomm.dll: IMimeInternational, IMimeSecurity, IMimeBody, IMimeMessage, IMimeHtmlProtocol)
 *   3. src/d3drm.cpp (d3drm.dll: Shadow, ProgressiveMesh, ClippedVisual, MeshBuilder Save/AddFacesIndexed/AddTriangles,
 *                     Frame RayPick/Save, Device/Viewport Clone/Pick/FindPreferredTextureFormat, D3DDevice/Viewport, AnimSet Load)
 *   4. src/p4_com_classes.cpp (wuapi, msado15, oledb32/msdasql, dhtmled, rtscom, msident, sapi, dx8vb)
 *   5. src/wic.cpp (windowscodecs.dll: Win11 conformance E_NOTIMPL parity verification)
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <oaidl.h>
#include <wincodec.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <math.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

#define DEF_GUID(name, l, w1, w2, b1, b2, b3, b4, b5, b6, b7, b8) \
    static const GUID name = { l, w1, w2, { b1, b2, b3, b4, b5, b6, b7, b8 } }

/* ================================================================== 1. vssapi.dll */

typedef struct T_IVssAsync T_IVssAsync;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IVssAsync *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IVssAsync *);
    ULONG   (WINAPI *Release)(T_IVssAsync *);
    HRESULT (WINAPI *Cancel)(T_IVssAsync *);
    HRESULT (WINAPI *Wait)(T_IVssAsync *, DWORD);
    HRESULT (WINAPI *QueryStatus)(T_IVssAsync *, HRESULT *, INT *);
} T_IVssAsyncVtbl;
struct T_IVssAsync { const T_IVssAsyncVtbl *lpVtbl; };

#pragma pack(push, 8)
typedef struct {
    GUID m_SnapshotId;
    GUID m_SnapshotSetId;
    LONG m_lSnapshotsCount;
    WCHAR *m_pwszSnapshotDeviceObject;
    WCHAR *m_pwszOriginalVolumeName;
    WCHAR *m_pwszOriginatingMachine;
    WCHAR *m_pwszServiceMachine;
    WCHAR *m_pwszExposedName;
    WCHAR *m_pwszExposedPath;
    GUID m_ProviderId;
    LONG m_lSnapshotAttributes;
    LONGLONG m_tsCreationTimestamp;
    LONG m_eStatus;
} T_VSS_SNAPSHOT_PROP;

typedef struct {
    LONG Type;
    T_VSS_SNAPSHOT_PROP Snap;
} T_VSS_OBJECT_PROP;
#pragma pack(pop)

typedef struct T_IVssEnumObject T_IVssEnumObject;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IVssEnumObject *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IVssEnumObject *);
    ULONG   (WINAPI *Release)(T_IVssEnumObject *);
    HRESULT (WINAPI *Next)(T_IVssEnumObject *, ULONG, T_VSS_OBJECT_PROP *, ULONG *);
    HRESULT (WINAPI *Skip)(T_IVssEnumObject *, ULONG);
    HRESULT (WINAPI *Reset)(T_IVssEnumObject *);
    HRESULT (WINAPI *Clone)(T_IVssEnumObject *, T_IVssEnumObject **);
} T_IVssEnumObjectVtbl;
struct T_IVssEnumObject { const T_IVssEnumObjectVtbl *lpVtbl; };

typedef struct T_IVssBackupComponents T_IVssBackupComponents;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IVssBackupComponents *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IVssBackupComponents *);
    ULONG   (WINAPI *Release)(T_IVssBackupComponents *);
    HRESULT (WINAPI *GetWriterComponentsCount)(T_IVssBackupComponents *, UINT *);
    HRESULT (WINAPI *GetWriterComponents)(T_IVssBackupComponents *, UINT, void **);
    HRESULT (WINAPI *InitializeForBackup)(T_IVssBackupComponents *, WCHAR *);
    HRESULT (WINAPI *SetBackupState)(T_IVssBackupComponents *, BOOLEAN, BOOLEAN, int, BOOLEAN);
    HRESULT (WINAPI *InitializeForRestore)(T_IVssBackupComponents *, WCHAR *);
    HRESULT (WINAPI *SetRestoreState)(T_IVssBackupComponents *, int);
    HRESULT (WINAPI *GatherWriterMetadata)(T_IVssBackupComponents *, T_IVssAsync **);
    HRESULT (WINAPI *GetWriterMetadataCount)(T_IVssBackupComponents *, UINT *);
    HRESULT (WINAPI *GetWriterMetadata)(T_IVssBackupComponents *, UINT, GUID *, void **);
    HRESULT (WINAPI *FreeWriterMetadata)(T_IVssBackupComponents *);
    HRESULT (WINAPI *AddComponent)(T_IVssBackupComponents *, GUID, GUID, int, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *PrepareForBackup)(T_IVssBackupComponents *, T_IVssAsync **);
    HRESULT (WINAPI *AbortBackup)(T_IVssBackupComponents *);
    HRESULT (WINAPI *GatherWriterStatus)(T_IVssBackupComponents *, T_IVssAsync **);
    HRESULT (WINAPI *GetWriterStatusCount)(T_IVssBackupComponents *, UINT *);
    HRESULT (WINAPI *FreeWriterStatus)(T_IVssBackupComponents *);
    HRESULT (WINAPI *GetWriterStatus)(T_IVssBackupComponents *, UINT, GUID *, GUID *, WCHAR **, int *, HRESULT *);
    HRESULT (WINAPI *SetBackupSucceeded)(T_IVssBackupComponents *, GUID, GUID, int, const WCHAR *, const WCHAR *, BOOLEAN);
    HRESULT (WINAPI *SetBackupOptions)(T_IVssBackupComponents *, GUID, int, const WCHAR *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *SetSelectedForRestore)(T_IVssBackupComponents *, GUID, int, const WCHAR *, const WCHAR *, BOOLEAN);
    HRESULT (WINAPI *SetRestoreOptions)(T_IVssBackupComponents *, GUID, int, const WCHAR *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *SetAdditionalRestores)(T_IVssBackupComponents *, GUID, int, const WCHAR *, const WCHAR *, BOOLEAN);
    HRESULT (WINAPI *SetPreviousBackupStamp)(T_IVssBackupComponents *, GUID, int, const WCHAR *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *SaveAsXML)(T_IVssBackupComponents *, BSTR *);
    HRESULT (WINAPI *BackupComplete)(T_IVssBackupComponents *, T_IVssAsync **);
    HRESULT (WINAPI *AddAlternativeLocationMapping)(T_IVssBackupComponents *, GUID, int, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, BOOLEAN, const WCHAR *);
    HRESULT (WINAPI *AddRestoreSubcomponent)(T_IVssBackupComponents *, GUID, int, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, BOOLEAN);
    HRESULT (WINAPI *SetFileRestoreStatus)(T_IVssBackupComponents *, GUID, int, const WCHAR *, const WCHAR *, int);
    HRESULT (WINAPI *AddNewTarget)(T_IVssBackupComponents *, GUID, int, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, BOOLEAN, const WCHAR *);
    HRESULT (WINAPI *SetRangesFilePath)(T_IVssBackupComponents *, GUID, int, const WCHAR *, const WCHAR *, UINT, const WCHAR *);
    HRESULT (WINAPI *PreRestore)(T_IVssBackupComponents *, T_IVssAsync **);
    HRESULT (WINAPI *PostRestore)(T_IVssBackupComponents *, T_IVssAsync **);
    HRESULT (WINAPI *SetContext)(T_IVssBackupComponents *, LONG);
    HRESULT (WINAPI *StartSnapshotSet)(T_IVssBackupComponents *, GUID *);
    HRESULT (WINAPI *AddToSnapshotSet)(T_IVssBackupComponents *, WCHAR *, GUID, GUID *);
    HRESULT (WINAPI *DoSnapshotSet)(T_IVssBackupComponents *, T_IVssAsync **);
    HRESULT (WINAPI *DeleteSnapshots)(T_IVssBackupComponents *, GUID, int, BOOL, LONG *, GUID *);
    HRESULT (WINAPI *ImportSnapshots)(T_IVssBackupComponents *, T_IVssAsync **);
    HRESULT (WINAPI *BreakSnapshotSet)(T_IVssBackupComponents *, GUID);
    HRESULT (WINAPI *GetSnapshotProperties)(T_IVssBackupComponents *, GUID, T_VSS_SNAPSHOT_PROP *);
    HRESULT (WINAPI *Query)(T_IVssBackupComponents *, GUID, int, int, T_IVssEnumObject **);
    HRESULT (WINAPI *IsVolumeSupported)(T_IVssBackupComponents *, GUID, WCHAR *, BOOL *);
    HRESULT (WINAPI *DisableWriterClasses)(T_IVssBackupComponents *, const GUID *, UINT);
    HRESULT (WINAPI *EnableWriterClasses)(T_IVssBackupComponents *, const GUID *, UINT);
    HRESULT (WINAPI *DisableWriterInstances)(T_IVssBackupComponents *, const GUID *, UINT);
    HRESULT (WINAPI *ExposeSnapshot)(T_IVssBackupComponents *, GUID, WCHAR *, LONG, WCHAR *, WCHAR **);
    HRESULT (WINAPI *RevertToSnapshot)(T_IVssBackupComponents *, GUID, BOOL);
    HRESULT (WINAPI *QueryRevertStatus)(T_IVssBackupComponents *, WCHAR *, T_IVssAsync **);
} T_IVssBackupComponentsVtbl;
struct T_IVssBackupComponents { const T_IVssBackupComponentsVtbl *lpVtbl; };

static void test_vssapi(void)
{
    HMODULE m = LoadLibraryA("vssapi.dll");
    CHECK(m != NULL, "LoadLibrary(vssapi.dll)");
    if (!m) return;

    typedef HRESULT (WINAPI *pCreateBC)(void **);
    typedef HRESULT (WINAPI *pCreateExam)(WCHAR *, void **);
    typedef HRESULT (WINAPI *pCreateExpr)(void **);
    typedef HRESULT (WINAPI *pCreateWr)(void *, void **);
    typedef void    (WINAPI *pFreeProp)(T_VSS_SNAPSHOT_PROP *);

    pCreateBC   fBC   = (pCreateBC)GetProcAddress(m, "CreateVssBackupComponentsInternal");
    pCreateExam fExam = (pCreateExam)GetProcAddress(m, "CreateVssExamineWriterMetadataInternal");
    pCreateExpr fExpr = (pCreateExpr)GetProcAddress(m, "CreateVssExpressWriterInternal");
    pCreateWr   fWr   = (pCreateWr)GetProcAddress(m, "CreateWriter");
    pFreeProp   fFree = (pFreeProp)GetProcAddress(m, "VssFreeSnapshotPropertiesInternal");
    CHECK(fBC && fExam && fExpr && fWr && fFree, "vssapi factory exports present");

    T_IVssBackupComponents *bc = NULL;
    CHECK(fBC((void **)&bc) == S_OK && bc != NULL, "CreateVssBackupComponentsInternal");
    if (bc) {
        T_IVssAsync *async = NULL;
        CHECK(bc->lpVtbl->GatherWriterMetadata(bc, &async) == (HRESULT)0x80042301u, "GatherWriterMetadata before init -> VSS_E_BAD_STATE");
        CHECK(bc->lpVtbl->InitializeForBackup(bc, NULL) == S_OK, "InitializeForBackup");
        CHECK(bc->lpVtbl->GatherWriterMetadata(bc, &async) == S_OK && async != NULL, "GatherWriterMetadata");
        if (async) {
            HRESULT st = 0; INT res = 99;
            CHECK(async->lpVtbl->Wait(async, INFINITE) == S_OK, "IVssAsync::Wait");
            CHECK(async->lpVtbl->QueryStatus(async, &st, &res) == S_OK && st == (HRESULT)0x0004230Au && res == 0, "IVssAsync::QueryStatus finished");
            CHECK(async->lpVtbl->Cancel(async) == S_OK, "IVssAsync::Cancel");
            CHECK(async->lpVtbl->QueryStatus(async, &st, NULL) == S_OK && st == (HRESULT)0x0004230Bu, "IVssAsync::QueryStatus cancelled");
            CHECK(async->lpVtbl->QueryStatus(async, NULL, NULL) == E_INVALIDARG, "IVssAsync::QueryStatus(NULL)");
            async->lpVtbl->Release(async);
            async = NULL;
        }
        GUID inst = { 1, 2, 3, {4,5,6,7,8,9,10,11} }, wid = { 9, 8, 7, {1,2,3,4,5,6,7,8} }, z = {0};
        CHECK(bc->lpVtbl->AddComponent(bc, inst, wid, 1, L"\\", NULL) == E_INVALIDARG, "AddComponent(NULL name)");
        CHECK(bc->lpVtbl->AddComponent(bc, inst, wid, 1, L"\\", L"CompA") == S_OK, "AddComponent");
        CHECK(bc->lpVtbl->SetBackupSucceeded(bc, inst, wid, 1, L"\\", L"CompA", TRUE) == S_OK, "SetBackupSucceeded");
        CHECK(bc->lpVtbl->SetBackupOptions(bc, wid, 1, L"\\", L"CompA", L"opt=1") == S_OK, "SetBackupOptions");
        CHECK(bc->lpVtbl->SetSelectedForRestore(bc, wid, 1, L"\\", L"CompA", TRUE) == S_OK, "SetSelectedForRestore");
        CHECK(bc->lpVtbl->SetRestoreOptions(bc, wid, 1, L"\\", L"CompA", L"ropt=1") == S_OK, "SetRestoreOptions");
        CHECK(bc->lpVtbl->SetAdditionalRestores(bc, wid, 1, L"\\", L"CompA", FALSE) == S_OK, "SetAdditionalRestores");
        CHECK(bc->lpVtbl->SetPreviousBackupStamp(bc, wid, 1, L"\\", L"CompA", L"stamp1") == S_OK, "SetPreviousBackupStamp");
        CHECK(bc->lpVtbl->AddAlternativeLocationMapping(bc, wid, 1, L"\\", L"CompA", L"C:\\", L"*", FALSE, L"D:\\") == S_OK, "AddAlternativeLocationMapping");
        CHECK(bc->lpVtbl->AddRestoreSubcomponent(bc, wid, 1, L"\\", L"CompA", L"\\", L"SubA", FALSE) == S_OK, "AddRestoreSubcomponent");
        CHECK(bc->lpVtbl->SetFileRestoreStatus(bc, wid, 1, L"\\", L"CompA", 1) == S_OK, "SetFileRestoreStatus");
        CHECK(bc->lpVtbl->AddNewTarget(bc, wid, 1, L"\\", L"CompA", L"C:\\", L"a.txt", FALSE, L"D:\\") == S_OK, "AddNewTarget");
        CHECK(bc->lpVtbl->SetRangesFilePath(bc, wid, 1, L"\\", L"CompA", 0, L"C:\\r.bin") == S_OK, "SetRangesFilePath");

        CHECK(bc->lpVtbl->PrepareForBackup(bc, &async) == S_OK && async != NULL, "PrepareForBackup");
        if (async) { async->lpVtbl->Release(async); async = NULL; }
        CHECK(bc->lpVtbl->GatherWriterStatus(bc, &async) == S_OK && async != NULL, "GatherWriterStatus");
        if (async) { async->lpVtbl->Release(async); async = NULL; }

        GUID setId = {0}, snapId = {0};
        CHECK(bc->lpVtbl->StartSnapshotSet(bc, NULL) == E_INVALIDARG, "StartSnapshotSet(NULL)");
        CHECK(bc->lpVtbl->StartSnapshotSet(bc, &setId) == S_OK && memcmp(&setId, &z, sizeof(GUID)) != 0, "StartSnapshotSet");
        CHECK(bc->lpVtbl->AddToSnapshotSet(bc, (WCHAR *)L"C:\\", z, &snapId) == S_OK && memcmp(&snapId, &z, sizeof(GUID)) != 0, "AddToSnapshotSet");
        CHECK(bc->lpVtbl->DoSnapshotSet(bc, &async) == S_OK && async != NULL, "DoSnapshotSet");
        if (async) { async->lpVtbl->Release(async); async = NULL; }

        T_VSS_SNAPSHOT_PROP prop;
        memset(&prop, 0, sizeof(prop));
        CHECK(bc->lpVtbl->GetSnapshotProperties(bc, snapId, &prop) == S_OK &&
              memcmp(&prop.m_SnapshotId, &snapId, sizeof(GUID)) == 0 && prop.m_eStatus == 12,
              "GetSnapshotProperties");
        fFree(&prop);

        T_IVssEnumObject *en = NULL;
        CHECK(bc->lpVtbl->Query(bc, z, 1, 3, &en) == S_OK && en != NULL, "Query snapshots");
        if (en) {
            T_VSS_OBJECT_PROP op;
            ULONG got = 0;
            CHECK(en->lpVtbl->Next(en, 1, &op, &got) == S_OK && got == 1 && op.Type == 3, "IVssEnumObject::Next");
            fFree(&op.Snap);
            CHECK(en->lpVtbl->Next(en, 1, &op, &got) == S_FALSE && got == 0, "IVssEnumObject::Next EOF");
            CHECK(en->lpVtbl->Reset(en) == S_OK, "IVssEnumObject::Reset");
            T_IVssEnumObject *cl = NULL;
            CHECK(en->lpVtbl->Clone(en, &cl) == S_OK && cl != NULL, "IVssEnumObject::Clone");
            if (cl) {
                CHECK(cl->lpVtbl->Skip(cl, 1) == S_OK, "IVssEnumObject::Skip");
                cl->lpVtbl->Release(cl);
            }
            en->lpVtbl->Release(en);
        }

        WCHAR *exposed = NULL;
        CHECK(bc->lpVtbl->ExposeSnapshot(bc, snapId, NULL, 0, (WCHAR *)L"X:", &exposed) == S_OK && exposed && wcscmp(exposed, L"X:") == 0, "ExposeSnapshot");
        if (exposed) CoTaskMemFree(exposed);
        CHECK(bc->lpVtbl->RevertToSnapshot(bc, snapId, FALSE) == S_OK, "RevertToSnapshot");
        CHECK(bc->lpVtbl->QueryRevertStatus(bc, (WCHAR *)L"C:\\", &async) == S_OK && async != NULL, "QueryRevertStatus");
        if (async) { async->lpVtbl->Release(async); async = NULL; }

        BSTR xml = NULL;
        CHECK(bc->lpVtbl->SaveAsXML(bc, &xml) == S_OK && xml && wcsstr(xml, L"BACKUP_COMPONENTS") != NULL, "SaveAsXML");
        if (xml) SysFreeString(xml);

        CHECK(bc->lpVtbl->BackupComplete(bc, &async) == S_OK && async != NULL, "BackupComplete");
        if (async) { async->lpVtbl->Release(async); async = NULL; }
        CHECK(bc->lpVtbl->ImportSnapshots(bc, &async) == S_OK && async != NULL, "ImportSnapshots");
        if (async) { async->lpVtbl->Release(async); async = NULL; }

        LONG del_cnt = 0; GUID non_del = {0};
        CHECK(bc->lpVtbl->DeleteSnapshots(bc, snapId, 3, TRUE, &del_cnt, &non_del) == S_OK && del_cnt == 1, "DeleteSnapshots");
        CHECK(bc->lpVtbl->BreakSnapshotSet(bc, setId) == (HRESULT)0x80042308u, "BreakSnapshotSet after delete -> NOT_FOUND");

        CHECK(bc->lpVtbl->InitializeForRestore(bc, (WCHAR *)L"<BACKUP_COMPONENTS/>") == S_OK, "InitializeForRestore");
        CHECK(bc->lpVtbl->PreRestore(bc, &async) == S_OK && async != NULL, "PreRestore");
        if (async) { async->lpVtbl->Release(async); async = NULL; }
        CHECK(bc->lpVtbl->PostRestore(bc, &async) == S_OK && async != NULL, "PostRestore");
        if (async) { async->lpVtbl->Release(async); async = NULL; }

        bc->lpVtbl->Release(bc);
    }

    IUnknown *u = NULL;
    CHECK(fExam(NULL, (void **)&u) == E_INVALIDARG && u == NULL, "CreateVssExamineWriterMetadata(NULL)");
    CHECK(fExam((WCHAR *)L"<WRITER/>", (void **)&u) == S_OK && u != NULL, "CreateVssExamineWriterMetadata");
    if (u) { IUnknown_Release(u); u = NULL; }
    CHECK(fExpr((void **)&u) == S_OK && u != NULL, "CreateVssExpressWriter");
    if (u) { IUnknown_Release(u); u = NULL; }
    CHECK(fWr(NULL, (void **)&u) == S_OK && u != NULL, "CreateWriter");
    if (u) { IUnknown_Release(u); u = NULL; }

    FreeLibrary(m);
}

/* ================================================================== 2. inetcomm.dll */

typedef struct {
    DWORD dwMask;
    UINT cpiCodePage;
    BOOL fIsValidCodePage;
    ULONG ulMaxCharSize;
    BOOL fInternetCP;
    UINT cpiFamily;
    char szName[64];
    char szBodyCset[128];
    char szHeaderCset[128];
    char szWebCset[128];
    char szFixedFont[32];
    char szProportionalFont[32];
    DWORD dwGDICharset;
} T_CODEPAGEINFO;

typedef struct T_IMimeInternational T_IMimeInternational;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMimeInternational *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMimeInternational *);
    ULONG   (WINAPI *Release)(T_IMimeInternational *);
    HRESULT (WINAPI *SetDefaultCharset)(T_IMimeInternational *, HANDLE);
    HRESULT (WINAPI *GetDefaultCharset)(T_IMimeInternational *, HANDLE *);
    HRESULT (WINAPI *GetCodePageCharset)(T_IMimeInternational *, UINT, DWORD, HANDLE *);
    HRESULT (WINAPI *FindCharset)(T_IMimeInternational *, LPCSTR, HANDLE *);
    HRESULT (WINAPI *GetCharsetInfo)(T_IMimeInternational *, HANDLE, void *);
    HRESULT (WINAPI *GetCodePageInfo)(T_IMimeInternational *, UINT, T_CODEPAGEINFO *);
    HRESULT (WINAPI *CanConvertCodePages)(T_IMimeInternational *, UINT, UINT);
    HRESULT (WINAPI *DecodeHeader)(T_IMimeInternational *, HANDLE, LPCSTR, PROPVARIANT *, void *);
    HRESULT (WINAPI *EncodeHeader)(T_IMimeInternational *, HANDLE, PROPVARIANT *, LPSTR *, void *);
    HRESULT (WINAPI *ConvertBuffer)(T_IMimeInternational *, UINT, UINT, void *, void *, ULONG *);
    HRESULT (WINAPI *ConvertString)(T_IMimeInternational *, UINT, UINT, void *, void *);
    HRESULT (WINAPI *MLANG_ConvertInetReset)(T_IMimeInternational *);
    HRESULT (WINAPI *MLANG_ConvertInetString)(T_IMimeInternational *, UINT, UINT, LPCSTR, int *, LPSTR, int *);
    HRESULT (WINAPI *Rfc1522Decode)(T_IMimeInternational *, LPCSTR, LPSTR, ULONG, LPSTR *);
    HRESULT (WINAPI *Rfc1522Encode)(T_IMimeInternational *, LPCSTR, HANDLE, LPSTR *);
} T_IMimeInternationalVtbl;
struct T_IMimeInternational { const T_IMimeInternationalVtbl *lpVtbl; };

typedef struct T_IMimeSecurity T_IMimeSecurity;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMimeSecurity *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMimeSecurity *);
    ULONG   (WINAPI *Release)(T_IMimeSecurity *);
    HRESULT (WINAPI *InitNew)(T_IMimeSecurity *);
    HRESULT (WINAPI *CheckInit)(T_IMimeSecurity *);
    HRESULT (WINAPI *EncodeMessage)(T_IMimeSecurity *, void *, DWORD);
    HRESULT (WINAPI *EncodeBody)(T_IMimeSecurity *, void *, HANDLE, DWORD);
    HRESULT (WINAPI *DecodeMessage)(T_IMimeSecurity *, void *, DWORD);
    HRESULT (WINAPI *DecodeBody)(T_IMimeSecurity *, void *, HANDLE, DWORD);
    HRESULT (WINAPI *EnumCertificates)(T_IMimeSecurity *, void *, DWORD, void *, void **);
    HRESULT (WINAPI *GetCertificateName)(T_IMimeSecurity *, const void *, DWORD, LPSTR *);
    HRESULT (WINAPI *GetMessageType)(T_IMimeSecurity *, HWND, void *, DWORD *);
    HRESULT (WINAPI *GetCertData)(T_IMimeSecurity *, const void *, DWORD, void *);
} T_IMimeSecurityVtbl;
struct T_IMimeSecurity { const T_IMimeSecurityVtbl *lpVtbl; };

typedef struct T_IMimeMessage T_IMimeMessage;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMimeMessage *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMimeMessage *);
    ULONG   (WINAPI *Release)(T_IMimeMessage *);
    HRESULT (WINAPI *GetClassID)(T_IMimeMessage *, GUID *);
    HRESULT (WINAPI *IsDirty)(T_IMimeMessage *);
    HRESULT (WINAPI *Load)(T_IMimeMessage *, IStream *);
    HRESULT (WINAPI *Save)(T_IMimeMessage *, IStream *, BOOL);
    HRESULT (WINAPI *GetSizeMax)(T_IMimeMessage *, ULARGE_INTEGER *);
    HRESULT (WINAPI *InitNew)(T_IMimeMessage *);
    HRESULT (WINAPI *GetMessageSource)(T_IMimeMessage *, IStream **, DWORD);
    HRESULT (WINAPI *GetMessageSize)(T_IMimeMessage *, ULONG *, DWORD);
    HRESULT (WINAPI *LoadOffsetTable)(T_IMimeMessage *, IStream *);
    HRESULT (WINAPI *SaveOffsetTable)(T_IMimeMessage *, IStream *, DWORD);
    HRESULT (WINAPI *GetFlags)(T_IMimeMessage *, DWORD *);
    HRESULT (WINAPI *Commit)(T_IMimeMessage *, DWORD);
    HRESULT (WINAPI *HandsOffStorage)(T_IMimeMessage *);
    HRESULT (WINAPI *BindToObject)(T_IMimeMessage *, HANDLE, REFIID, void **);
    HRESULT (WINAPI *SaveBody)(T_IMimeMessage *, HANDLE, DWORD, IStream *);
    HRESULT (WINAPI *InsertBody)(T_IMimeMessage *, DWORD, HANDLE, HANDLE *);
    HRESULT (WINAPI *GetBody)(T_IMimeMessage *, DWORD, HANDLE, HANDLE *);
    HRESULT (WINAPI *DeleteBody)(T_IMimeMessage *, HANDLE, DWORD);
    HRESULT (WINAPI *MoveBody)(T_IMimeMessage *, HANDLE, DWORD);
    HRESULT (WINAPI *CountBodies)(T_IMimeMessage *, HANDLE, BYTE, ULONG *);
    HRESULT (WINAPI *FindFirst)(T_IMimeMessage *, void *, HANDLE *);
    HRESULT (WINAPI *FindNext)(T_IMimeMessage *, void *, HANDLE *);
    HRESULT (WINAPI *ResolveURL)(T_IMimeMessage *, HANDLE, LPCSTR, LPCSTR, DWORD, HANDLE *);
    HRESULT (WINAPI *ToMultipart)(T_IMimeMessage *, HANDLE, LPCSTR, HANDLE *);
    HRESULT (WINAPI *GetBodyOffsets)(T_IMimeMessage *, HANDLE, void *);
    HRESULT (WINAPI *GetCharset)(T_IMimeMessage *, HANDLE *);
    HRESULT (WINAPI *SetCharset)(T_IMimeMessage *, HANDLE, DWORD);
    HRESULT (WINAPI *IsBodyType)(T_IMimeMessage *, HANDLE, DWORD);
    HRESULT (WINAPI *IsContentType)(T_IMimeMessage *, HANDLE, LPCSTR, LPCSTR);
    HRESULT (WINAPI *QueryBodyProp)(T_IMimeMessage *, HANDLE, LPCSTR, LPCSTR, BYTE, BYTE);
    HRESULT (WINAPI *GetBodyProp)(T_IMimeMessage *, HANDLE, LPCSTR, DWORD, void *);
    HRESULT (WINAPI *SetBodyProp)(T_IMimeMessage *, HANDLE, LPCSTR, DWORD, const void *);
    HRESULT (WINAPI *DeleteBodyProp)(T_IMimeMessage *, HANDLE, LPCSTR);
    HRESULT (WINAPI *SetOption)(T_IMimeMessage *, DWORD, const void *);
    HRESULT (WINAPI *GetOption)(T_IMimeMessage *, DWORD, void *);
    HRESULT (WINAPI *CreateWebPage)(T_IMimeMessage *, IStream *, void *, void *, void **);
    HRESULT (WINAPI *GetProp)(T_IMimeMessage *, LPCSTR, DWORD, void *);
    HRESULT (WINAPI *SetProp)(T_IMimeMessage *, LPCSTR, DWORD, const void *);
    HRESULT (WINAPI *DeleteProp)(T_IMimeMessage *, LPCSTR);
    HRESULT (WINAPI *QueryProp)(T_IMimeMessage *, LPCSTR, LPCSTR, BYTE, BYTE);
    HRESULT (WINAPI *GetTextBody)(T_IMimeMessage *, DWORD, DWORD, IStream **, HANDLE *);
    HRESULT (WINAPI *SetTextBody)(T_IMimeMessage *, DWORD, DWORD, HANDLE, IStream *, HANDLE *);
    HRESULT (WINAPI *AttachObject)(T_IMimeMessage *, REFIID, void *, HANDLE *);
    HRESULT (WINAPI *AttachFile)(T_IMimeMessage *, LPCSTR, IStream *, HANDLE *);
    HRESULT (WINAPI *AttachURL)(T_IMimeMessage *, LPCSTR, LPCSTR, DWORD, IStream *, LPSTR *, HANDLE *);
    HRESULT (WINAPI *GetAttachments)(T_IMimeMessage *, ULONG *, HANDLE **);
    HRESULT (WINAPI *GetAddressTable)(T_IMimeMessage *, void **);
    HRESULT (WINAPI *GetSender)(T_IMimeMessage *, void *);
    HRESULT (WINAPI *GetAddressTypes)(T_IMimeMessage *, DWORD, DWORD, void *);
    HRESULT (WINAPI *GetAddressFormat)(T_IMimeMessage *, DWORD, DWORD, LPSTR *);
    HRESULT (WINAPI *EnumAddressTypes)(T_IMimeMessage *, DWORD, DWORD, void **);
    HRESULT (WINAPI *SplitMessage)(T_IMimeMessage *, ULONG, void **);
    HRESULT (WINAPI *GetRootMoniker)(T_IMimeMessage *, void **);
} T_IMimeMessageVtbl;
struct T_IMimeMessage { const T_IMimeMessageVtbl *lpVtbl; };

static void test_inetcomm(void)
{
    HMODULE m = LoadLibraryA("inetcomm.dll");
    CHECK(m != NULL, "LoadLibrary(inetcomm.dll)");
    if (!m) return;

    typedef HRESULT (WINAPI *pGetIntl)(T_IMimeInternational **);
    typedef HRESULT (WINAPI *pCreateSec)(T_IMimeSecurity **);
    typedef HRESULT (WINAPI *pCreateMsg)(IUnknown *, T_IMimeMessage **);
    typedef HRESULT (WINAPI *pCreateVStm)(IStream **);

    pGetIntl   fIntl = (pGetIntl)GetProcAddress(m, "MimeOleGetInternat");
    pCreateSec fSec  = (pCreateSec)GetProcAddress(m, "MimeOleCreateSecurity");
    pCreateMsg fMsg  = (pCreateMsg)GetProcAddress(m, "MimeOleCreateMessage");
    pCreateVStm fStm = (pCreateVStm)GetProcAddress(m, "MimeOleCreateVirtualStream");
    CHECK(fIntl && fSec && fMsg && fStm, "inetcomm exports present");

    T_IMimeInternational *intl = NULL;
    CHECK(fIntl(&intl) == S_OK && intl != NULL, "MimeOleGetInternat");
    if (intl) {
        T_CODEPAGEINFO cpi;
        memset(&cpi, 0, sizeof(cpi));
        CHECK(intl->lpVtbl->GetCodePageInfo(intl, 65001, &cpi) == S_OK && cpi.cpiCodePage == 65001 && strcmp(cpi.szName, "utf-8") == 0,
              "GetCodePageInfo(65001)");
        CHECK(intl->lpVtbl->GetCodePageInfo(intl, 99999, &cpi) == (HRESULT)0x800CCE05u, "GetCodePageInfo(unknown)");

        HANDLE hUtf8 = NULL;
        CHECK(intl->lpVtbl->FindCharset(intl, "utf-8", &hUtf8) == S_OK && hUtf8 != NULL, "FindCharset(utf-8)");
        LPSTR enc = NULL, dec = NULL;
        char cs[64] = {0};
        CHECK(intl->lpVtbl->Rfc1522Encode(intl, "plain", hUtf8, &enc) == S_FALSE && enc == NULL, "Rfc1522Encode(ASCII) -> S_FALSE");
        CHECK(intl->lpVtbl->Rfc1522Encode(intl, "caf\xC3\xA9", hUtf8, &enc) == S_OK && enc && strstr(enc, "=?utf-8?B?") != NULL, "Rfc1522Encode(UTF-8)");
        if (enc) {
            CHECK(intl->lpVtbl->Rfc1522Decode(intl, enc, cs, sizeof(cs), &dec) == S_OK && dec && strcmp(dec, "caf\xC3\xA9") == 0 && strcmp(cs, "utf-8") == 0,
                  "Rfc1522Decode round-trip");
            CoTaskMemFree(enc);
            if (dec) CoTaskMemFree(dec);
        }

        PROPVARIANT in_pv, out_pv;
        memset(&in_pv, 0, sizeof(in_pv)); memset(&out_pv, 0, sizeof(out_pv));
        in_pv.vt = VT_LPSTR; in_pv.pszVal = (LPSTR)"caf\xC3\xA9";
        enc = NULL;
        CHECK(intl->lpVtbl->EncodeHeader(intl, hUtf8, &in_pv, &enc, NULL) == S_OK && enc != NULL, "EncodeHeader");
        if (enc) {
            out_pv.vt = VT_LPSTR;
            CHECK(intl->lpVtbl->DecodeHeader(intl, hUtf8, enc, &out_pv, NULL) == S_OK && out_pv.pszVal && strcmp(out_pv.pszVal, "caf\xC3\xA9") == 0,
                  "DecodeHeader round-trip");
            if (out_pv.pszVal) CoTaskMemFree(out_pv.pszVal);
            CoTaskMemFree(enc);
        }

        char dst[32] = {0};
        int slen = 5, dlen = (int)sizeof(dst);
        CHECK(intl->lpVtbl->MLANG_ConvertInetString(intl, 65001, 1252, "Hello", &slen, dst, &dlen) == S_OK && dlen == 5 && memcmp(dst, "Hello", 5) == 0,
              "MLANG_ConvertInetString");
        intl->lpVtbl->Release(intl);
    }

    T_IMimeSecurity *sec = NULL;
    CHECK(fSec(&sec) == S_OK && sec != NULL, "MimeOleCreateSecurity");
    if (sec) {
        CHECK(sec->lpVtbl->EncodeMessage(sec, NULL, 0) == E_INVALIDARG, "EncodeMessage(NULL)");
        CHECK(sec->lpVtbl->EncodeMessage(sec, (void *)1, 0) == (HRESULT)0x800C0159u, "EncodeMessage -> MIME_E_SECURITY_NOOP");
        CHECK(sec->lpVtbl->DecodeBody(sec, (void *)1, NULL, 0) == (HRESULT)0x800C0159u, "DecodeBody -> MIME_E_SECURITY_NOOP");
        LPSTR nm = (LPSTR)0x1;
        CHECK(sec->lpVtbl->GetCertificateName(sec, NULL, 0, &nm) == E_INVALIDARG && nm == NULL, "GetCertificateName(NULL)");
        sec->lpVtbl->Release(sec);
    }

    T_IMimeMessage *msg = NULL;
    CHECK(fMsg(NULL, &msg) == S_OK && msg != NULL, "MimeOleCreateMessage");
    if (msg) {
        IStream *txt = NULL;
        CHECK(fStm(&txt) == S_OK && txt != NULL, "MimeOleCreateVirtualStream");
        if (txt) {
            ULONG wr = 0;
            IStream_Write(txt, "BodyText", 8, &wr);
            LARGE_INTEGER z = {0};
            IStream_Seek(txt, z, STREAM_SEEK_SET, NULL);
            HANDLE bh = NULL;
            CHECK(msg->lpVtbl->SetTextBody(msg, 0, 4, NULL, txt, &bh) == S_OK && bh != NULL, "SetTextBody");
            IStream *got_stm = NULL; HANDLE got_h = NULL;
            CHECK(msg->lpVtbl->GetTextBody(msg, 0, 10, &got_stm, &got_h) == S_OK && got_stm != NULL && got_h == bh, "GetTextBody");
            if (got_stm) {
                /* Exercise MimeSubStreamImpl::CopyTo */
                IStream *dst_stm = NULL;
                fStm(&dst_stm);
                if (dst_stm) {
                    ULARGE_INTEGER cb, cr, cw;
                    cb.QuadPart = 8;
                    CHECK(IStream_CopyTo(got_stm, dst_stm, cb, &cr, &cw) == S_OK && cr.QuadPart == 8 && cw.QuadPart == 8, "MimeSubStream::CopyTo");
                    IStream_Release(dst_stm);
                }
                IStream_Release(got_stm);
            }
            CHECK(msg->lpVtbl->ToMultipart(msg, (HANDLE)(intptr_t)-1, "mixed", &got_h) == S_OK, "ToMultipart");
            HANDLE ib = NULL;
            CHECK(msg->lpVtbl->InsertBody(msg, 3, (HANDLE)(intptr_t)-1, &ib) == S_OK && ib != NULL, "InsertBody");
            CHECK(msg->lpVtbl->MoveBody(msg, ib, 2) == S_OK, "MoveBody");
            IStream *off_stm = NULL; fStm(&off_stm);
            if (off_stm) {
                CHECK(msg->lpVtbl->SaveOffsetTable(msg, off_stm, 0) == S_OK, "SaveOffsetTable");
                IStream_Seek(off_stm, z, STREAM_SEEK_SET, NULL);
                CHECK(msg->lpVtbl->LoadOffsetTable(msg, off_stm) == S_OK, "LoadOffsetTable");
                IStream_Seek(off_stm, z, STREAM_SEEK_SET, NULL);
                CHECK(msg->lpVtbl->SaveBody(msg, bh, 0, off_stm) == S_OK, "SaveBody");
                IStream_Release(off_stm);
            }
            LPSTR cid = NULL; HANDLE uh = NULL;
            CHECK(msg->lpVtbl->AttachURL(msg, NULL, "http://example.com/a.png", 0, txt, &cid, &uh) == S_OK && cid && uh, "AttachURL");
            if (cid) CoTaskMemFree(cid);
            IUnknown *tbl = NULL, *en = NULL, *parts = NULL, *mon = NULL;
            CHECK(msg->lpVtbl->GetAddressTable(msg, (void **)&tbl) == S_OK && tbl != NULL, "GetAddressTable");
            if (tbl) IUnknown_Release(tbl);
            CHECK(msg->lpVtbl->EnumAddressTypes(msg, 0xFFFFFFFFu, 0, (void **)&en) == S_OK && en != NULL, "EnumAddressTypes");
            if (en) IUnknown_Release(en);
            CHECK(msg->lpVtbl->SplitMessage(msg, 65536, (void **)&parts) == S_OK && parts != NULL, "SplitMessage");
            if (parts) IUnknown_Release(parts);
            CHECK(msg->lpVtbl->GetRootMoniker(msg, (void **)&mon) == S_OK && mon != NULL, "GetRootMoniker");
            if (mon) IUnknown_Release(mon);
            CHECK(msg->lpVtbl->CreateWebPage(msg, NULL, NULL, NULL, (void **)&mon) == S_OK && mon != NULL, "CreateWebPage");
            if (mon) IUnknown_Release(mon);
            IStream_Release(txt);
        }
        msg->lpVtbl->Release(msg);
    }
    FreeLibrary(m);
}

/* ================================================================== 3. d3drm.dll */

DEF_GUID(IID_IDirect3DRM3_,          0x4516ec83, 0x8f20, 0x11d0, 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3);
DEF_GUID(IID_IDirect3DRMDevice3_,    0x549f498b, 0xbfeb, 0x11d1, 0x8e, 0xd8, 0x00, 0xa0, 0xc9, 0x67, 0xa4, 0x82);
DEF_GUID(IID_IDirect3DRMViewport_,   0xeb16cb02, 0xd271, 0x11ce, 0xac, 0x48, 0x00, 0x00, 0xc0, 0x38, 0x25, 0xa1);

static void test_d3drm(void)
{
    HMODULE m = LoadLibraryA("d3drm.dll");
    CHECK(m != NULL, "LoadLibrary(d3drm.dll)");
    if (!m) return;

    typedef HRESULT (WINAPI *pCreate)(void **);
    pCreate fCreate = (pCreate)GetProcAddress(m, "Direct3DRMCreate");
    CHECK(fCreate != NULL, "Direct3DRMCreate present");
    IUnknown *rm1 = NULL;
    CHECK(fCreate((void **)&rm1) == S_OK && rm1 != NULL, "Direct3DRMCreate");
    if (!rm1) { FreeLibrary(m); return; }

    /* Call IDirect3DRM3 methods via vtable indices */
    typedef struct { void *const *v; } Obj;
    IUnknown *rm3 = NULL;
    CHECK(IUnknown_QueryInterface(rm1, &IID_IDirect3DRM3_, (void **)&rm3) == S_OK && rm3 != NULL, "QI IDirect3DRM3");
    if (rm3) {
        Obj *r = (Obj *)rm3;
        /* IDirect3DRM3 vtable: 0..2 IUnknown, 3 CreateObject, 4 CreateFrame, 5 CreateMesh, 6 CreateMeshBuilder,
         * 11 CreateLight, 13 CreateDevice, 18 CreateShadow, 19 CreateViewport, 34 CreateProgressiveMesh, 37 CreateClippedVisual */
        typedef HRESULT (WINAPI *pCreateFrame)(void *, void *, void **);
        typedef HRESULT (WINAPI *pCreateMB)(void *, void **);
        typedef HRESULT (WINAPI *pCreateLight)(void *, DWORD, DWORD, void **);
        typedef HRESULT (WINAPI *pCreateDev)(void *, DWORD, DWORD, void **);
        typedef HRESULT (WINAPI *pCreateShadow)(void *, void *, void *, float, float, float, float, float, float, void **);
        typedef HRESULT (WINAPI *pCreateVP)(void *, void *, void *, DWORD, DWORD, DWORD, DWORD, void **);
        typedef HRESULT (WINAPI *pCreatePM)(void *, void **);
        typedef HRESULT (WINAPI *pCreateCV)(void *, void *, void **);

        IUnknown *frame = NULL, *mb = NULL, *lt = NULL, *dev = NULL, *vp = NULL;
        CHECK(((pCreateFrame)r->v[4])(rm3, NULL, (void **)&frame) == S_OK && frame, "D3DRM3::CreateFrame");
        CHECK(((pCreateMB)r->v[6])(rm3, (void **)&mb) == S_OK && mb, "D3DRM3::CreateMeshBuilder");
        CHECK(((pCreateLight)r->v[11])(rm3, 1, 0xFFFFFFFFu, (void **)&lt) == S_OK && lt, "D3DRM3::CreateLight");
        CHECK(((pCreateDev)r->v[14])(rm3, 320, 240, (void **)&dev) == S_OK && dev, "D3DRM3::CreateDevice");
        CHECK(((pCreateVP)r->v[20])(rm3, dev, frame, 0, 0, 320, 240, (void **)&vp) == S_OK && vp, "D3DRM3::CreateViewport");

        IUnknown *sh = NULL, *pm = NULL, *cv = NULL;
        CHECK(((pCreateShadow)r->v[19])(rm3, mb, lt, 0, 0, 0, 0, 1, 0, (void **)&sh) == S_OK && sh, "D3DRM3::CreateShadow");
        CHECK(((pCreatePM)r->v[35])(rm3, (void **)&pm) == S_OK && pm, "D3DRM3::CreateProgressiveMesh");
        CHECK(((pCreateCV)r->v[38])(rm3, mb, (void **)&cv) == S_OK && cv, "D3DRM3::CreateClippedVisual");

        /* Device Clone (slot 3) & Viewport Clone (slot 3) */
        typedef HRESULT (WINAPI *pClone)(void *, void *, REFIID, void **);
        IUnknown *dev2 = NULL, *vp2 = NULL;
        if (dev) CHECK(((pClone)((Obj *)dev)->v[3])(dev, NULL, &IID_IDirect3DRMDevice3_, (void **)&dev2) == S_OK && dev2, "D3DRMDevice::Clone");
        if (vp) CHECK(((pClone)((Obj *)vp)->v[3])(vp, NULL, &IID_IDirect3DRMViewport_, (void **)&vp2) == S_OK && vp2, "D3DRMViewport::Clone");

        /* ClippedVisual AddPlane / GetPlaneIDs / DeletePlane */
        if (cv) {
            Obj *cvo = (Obj *)cv;
            typedef HRESULT (WINAPI *pAddP)(void *, void *, float *, float *, DWORD, DWORD *);
            typedef HRESULT (WINAPI *pDelP)(void *, DWORD, DWORD);
            float pt[3] = {0, 0, 0}, nm[3] = {0, 1, 0};
            DWORD pid = 0;
            /* ID3DRMObject has slots 0..10; Init=11, AddPlane=12, DeletePlane=13 */
            CHECK(((pAddP)cvo->v[12])(cv, NULL, pt, nm, 0, &pid) == S_OK && pid != 0, "ClippedVisual::AddPlane");
            CHECK(((pDelP)cvo->v[13])(cv, pid, 0) == S_OK, "ClippedVisual::DeletePlane");
        }

        if (dev2) IUnknown_Release(dev2);
        if (vp2) IUnknown_Release(vp2);
        if (sh) IUnknown_Release(sh);
        if (pm) IUnknown_Release(pm);
        if (cv) IUnknown_Release(cv);
        if (vp) IUnknown_Release(vp);
        if (dev) IUnknown_Release(dev);
        if (lt) IUnknown_Release(lt);
        if (mb) IUnknown_Release(mb);
        if (frame) IUnknown_Release(frame);
        IUnknown_Release(rm3);
    }
    IUnknown_Release(rm1);
    FreeLibrary(m);
}

/* ================================================================== 4. p4_com_classes.cpp */

DEF_GUID(CLSID_StringCollection_,  0x72C97D74, 0x7C3B, 0x40AE, 0xB7, 0x7D, 0xAB, 0xDB, 0x22, 0xEB, 0xA6, 0xFB);
DEF_GUID(IID_IStringCollection_,   0xEFF90582, 0x2DDC, 0x480F, 0xA0, 0x6D, 0x60, 0xF3, 0xFB, 0xC3, 0x62, 0xC3);
DEF_GUID(CLSID_UpdateSession_,     0x4CB43D7F, 0x7EEE, 0x4906, 0x86, 0x98, 0x60, 0xDA, 0x1C, 0x38, 0xF2, 0xFE);
DEF_GUID(IID_IUpdateSession_,      0x816858A4, 0x260D, 0x4260, 0x93, 0x3A, 0x25, 0x85, 0xF1, 0xAB, 0xC7, 0x1B);
DEF_GUID(CLSID_ADOConnection_,     0x00000514, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
DEF_GUID(IID_ADOConnection_,       0x00000550, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
DEF_GUID(CLSID_ADORecord_,         0x00000560, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
DEF_GUID(IID_ADORecord_,           0x00000562, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
DEF_GUID(CLSID_MSDAINITIALIZE_,    0x2206CDB0, 0x19C1, 0x11D1, 0x89, 0xE0, 0x00, 0xC0, 0x4F, 0xD7, 0xA8, 0x29);
DEF_GUID(IID_IDataInitialize_,     0x2206CCB1, 0x19C1, 0x11D1, 0x89, 0xE0, 0x00, 0xC0, 0x4F, 0xD7, 0xA8, 0x29);
DEF_GUID(CLSID_UserIdentityMgr_,   0xA9AE6C91, 0x1D1B, 0x11D2, 0xB2, 0x1A, 0x00, 0xC0, 0x4F, 0xA3, 0x57, 0xFA);
DEF_GUID(IID_IUserIdentityMgr_,    0xA9AE6C90, 0x1D1B, 0x11D2, 0xB2, 0x1A, 0x00, 0xC0, 0x4F, 0xA3, 0x57, 0xFA);
DEF_GUID(CLSID_D3DX8_,             0x58356C5D, 0x0BFD, 0x48ED, 0x93, 0xC5, 0xF4, 0x52, 0x0B, 0x62, 0x33, 0xDE);
DEF_GUID(IID_ID3DX8_,              0x3AC50043, 0xCF82, 0x4C44, 0x86, 0x2E, 0xB2, 0x06, 0xB4, 0xF0, 0x33, 0x01);
DEF_GUID(CLSID_DirectX8_,          0xE7FF1300, 0x96A5, 0x11D3, 0xAC, 0x85, 0x00, 0xC0, 0x4F, 0xC2, 0xC6, 0x02);
DEF_GUID(IID_IDirectX8_,           0xE7FF1301, 0x96A5, 0x11D3, 0xAC, 0x85, 0x00, 0xC0, 0x4F, 0xC2, 0xC6, 0x02);
DEF_GUID(CLSID_SpVoice_,           0x96749377, 0x3391, 0x11D2, 0x9E, 0xE3, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96);
DEF_GUID(IID_ISpeechVoice_,        0x269316D8, 0x57BD, 0x11D2, 0x9E, 0xEE, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96);
DEF_GUID(IID_IConnectionPointContainer_, 0xB196B284, 0xBAB4, 0x101A, 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07);
DEF_GUID(CLSID_SpSharedRecognizer_,0x3BEE4890, 0x4FE9, 0x4A37, 0x8C, 0x1E, 0x5E, 0x7E, 0x12, 0x79, 0x1C, 0x1F);
DEF_GUID(IID_ISpRecognizer_,       0xC2B5F241, 0xDAA0, 0x4507, 0x9E, 0x16, 0x5A, 0x1E, 0xAA, 0x2B, 0x7A, 0x5C);
DEF_GUID(CLSID_RealTimeStylus_,    0xE26B366D, 0xF998, 0x43CE, 0x83, 0x6F, 0xCB, 0x6D, 0x90, 0x44, 0x32, 0xB0);
DEF_GUID(IID_IRealTimeStylus_,     0xA8BB5D22, 0x3144, 0x4A7B, 0x93, 0xCD, 0xF3, 0x4A, 0x16, 0xBE, 0x51, 0x3A);

typedef struct { float x, y, z; } Vec3;

static void test_p4_com_classes(void)
{
    typedef struct { void *const *v; } Obj;

    /* 4a. wuapi: StringCollection::_NewEnum */
    IUnknown *sc = NULL;
    CHECK(CoCreateInstance(&CLSID_StringCollection_, NULL, CLSCTX_INPROC_SERVER, &IID_IStringCollection_, (void **)&sc) == S_OK && sc,
          "CoCreateInstance(StringCollection)");
    if (sc) {
        Obj *o = (Obj *)sc;
        /* IDispatch(0..6), get_Item(7), put_Item(8), get__NewEnum(9), get_Count(10), get_ReadOnly(11), Add(12) */
        typedef HRESULT (WINAPI *pAdd)(void *, BSTR, LONG *);
        typedef HRESULT (WINAPI *pNewEnum)(void *, IUnknown **);
        BSTR b = SysAllocString(L"hello");
        LONG idx = -1;
        CHECK(((pAdd)o->v[12])(sc, b, &idx) == S_OK && idx == 0, "StringCollection::Add");
        SysFreeString(b);
        IUnknown *enu = NULL;
        CHECK(((pNewEnum)o->v[9])(sc, &enu) == S_OK && enu != NULL, "StringCollection::get__NewEnum");
        if (enu) {
            IEnumVARIANT *ev = NULL;
            CHECK(IUnknown_QueryInterface(enu, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev, "QI IEnumVARIANT");
            if (ev) {
                VARIANT v; VariantInit(&v); ULONG got = 0;
                CHECK(IEnumVARIANT_Next(ev, 1, &v, &got) == S_OK && got == 1 && v.vt == VT_BSTR && wcscmp(v.bstrVal, L"hello") == 0,
                      "StringCollection IEnumVARIANT::Next");
                VariantClear(&v);
                IEnumVARIANT_Release(ev);
            }
            IUnknown_Release(enu);
        }
        IUnknown_Release(sc);
    }

    /* 4b. msado15: Connection::get_Errors & Record::get_Fields */
    IUnknown *conn = NULL;
    CHECK(CoCreateInstance(&CLSID_ADOConnection_, NULL, CLSCTX_INPROC_SERVER, &IID_ADOConnection_, (void **)&conn) == S_OK && conn,
          "CoCreateInstance(ADOConnection)");
    if (conn) {
        Obj *o = (Obj *)conn;
        /* IDispatch(0..6), get_Properties(7), get_ConnStr(8), put_ConnStr(9), get_CmdTO(10), put_CmdTO(11),
         * get_ConnTO(12), put_ConnTO(13), get_Version(14), Close(15), Execute(16), BeginTrans(17), CommitTrans(18),
         * RollbackTrans(19), Open(20), get_Errors(21) */
        typedef HRESULT (WINAPI *pGetUnk)(void *, IUnknown **);
        IUnknown *errs = NULL;
        CHECK(((pGetUnk)o->v[21])(conn, &errs) == S_OK && errs != NULL, "ADOConnection::get_Errors");
        if (errs) IUnknown_Release(errs);
        IUnknown_Release(conn);
    }

    IUnknown *rec = NULL;
    CHECK(CoCreateInstance(&CLSID_ADORecord_, NULL, CLSCTX_INPROC_SERVER, &IID_ADORecord_, (void **)&rec) == S_OK && rec,
          "CoCreateInstance(ADORecord)");
    if (rec) {
        Obj *o = (Obj *)rec;
        /* IDispatch(0..6), get_Properties(7), get_ActiveConn(8), put_ActiveConn(9), putref_ActiveConn(10),
         * get_State(11), get_Source(12), put_Source(13), putref_Source(14), get_Mode(15), put_Mode(16),
         * get_ParentURL(17), MoveRecord(18), CopyRecord(19), DeleteRecord(20), Open(21), Close(22), get_Fields(23) */
        typedef HRESULT (WINAPI *pGetUnk)(void *, IUnknown **);
        IUnknown *flds = NULL;
        CHECK(((pGetUnk)o->v[23])(rec, &flds) == S_OK && flds != NULL, "ADORecord::get_Fields");
        if (flds) IUnknown_Release(flds);
        IUnknown_Release(rec);
    }

    /* 4c. oledb32: IDataInitialize::CreateDBInstanceEx */
    IUnknown *di = NULL;
    CHECK(CoCreateInstance(&CLSID_MSDAINITIALIZE_, NULL, CLSCTX_INPROC_SERVER, &IID_IDataInitialize_, (void **)&di) == S_OK && di,
          "CoCreateInstance(MSDAINITIALIZE)");
    if (di) {
        Obj *o = (Obj *)di;
        /* 0..2 IUnknown, 3 GetDataSource, 4 GetInitializationString, 5 CreateDBInstance, 6 CreateDBInstanceEx */
        typedef HRESULT (WINAPI *pCreateEx)(void *, REFCLSID, IUnknown *, DWORD, WCHAR *, void *, DWORD, MULTI_QI *);
        MULTI_QI mq = { &IID_IUnknown, NULL, E_FAIL };
        CHECK(((pCreateEx)o->v[6])(di, &CLSID_ADOConnection_, NULL, CLSCTX_INPROC_SERVER, NULL, NULL, 1, &mq) == S_OK &&
              mq.hr == S_OK && mq.pItf != NULL, "IDataInitialize::CreateDBInstanceEx");
        if (mq.pItf) IUnknown_Release(mq.pItf);
        CHECK(((pCreateEx)o->v[6])(di, &CLSID_ADOConnection_, NULL, CLSCTX_INPROC_SERVER, NULL, NULL, 0, NULL) == E_INVALIDARG,
              "CreateDBInstanceEx(cmq=0)");
        IUnknown_Release(di);
    }

    /* 4d. msident: IUserIdentity::OpenIdentityRegKey */
    IUnknown *uim = NULL;
    CHECK(CoCreateInstance(&CLSID_UserIdentityMgr_, NULL, CLSCTX_INPROC_SERVER, &IID_IUserIdentityMgr_, (void **)&uim) == S_OK && uim,
          "CoCreateInstance(UserIdentityManager)");
    if (uim) {
        Obj *o = (Obj *)uim;
        typedef HRESULT (WINAPI *pLogon)(void *, HWND, DWORD, IUnknown **);
        IUnknown *ident = NULL;
        CHECK(((pLogon)o->v[5])(uim, NULL, 0, &ident) == S_OK && ident != NULL, "UserIdentityManager::Logon");
        if (ident) {
            Obj *io = (Obj *)ident;
            typedef HRESULT (WINAPI *pOpenKey)(void *, DWORD, HKEY *);
            HKEY hk = NULL;
            CHECK(((pOpenKey)io->v[5])(ident, KEY_READ, &hk) == S_OK && hk != NULL, "UserIdentity::OpenIdentityRegKey");
            if (hk) RegCloseKey(hk);
            IUnknown_Release(ident);
        }
        IUnknown_Release(uim);
    }

    /* 4e. sapi: SpVoice CPC EnumConnectionPoints + ISpeechVoice::get_Status/GetAudioOutputs + SpSharedRecognizer::CreateRecoContext */
    IUnknown *sv = NULL;
    CHECK(CoCreateInstance(&CLSID_SpVoice_, NULL, CLSCTX_INPROC_SERVER, &IID_ISpeechVoice_, (void **)&sv) == S_OK && sv,
          "CoCreateInstance(SpVoice/ISpeechVoice)");
    if (sv) {
        Obj *o = (Obj *)sv;
        typedef HRESULT (WINAPI *pGetUnk)(void *, IUnknown **);
        typedef HRESULT (WINAPI *pGetAud)(void *, BSTR, BSTR, IUnknown **);
        IUnknown *st = NULL, *ao = NULL;
        /* IDispatch(0..6), get_Status(7) ... GetVoices(33), GetAudioOutputs(34) */
        CHECK(((pGetUnk)o->v[7])(sv, &st) == S_OK && st != NULL, "ISpeechVoice::get_Status");
        if (st) IUnknown_Release(st);
        CHECK(((pGetAud)o->v[34])(sv, NULL, NULL, &ao) == S_OK && ao != NULL, "ISpeechVoice::GetAudioOutputs");
        if (ao) IUnknown_Release(ao);

        IUnknown *cpc = NULL;
        CHECK(IUnknown_QueryInterface(sv, &IID_IConnectionPointContainer_, (void **)&cpc) == S_OK && cpc, "SpVoice QI CPC");
        if (cpc) {
            typedef HRESULT (WINAPI *pEnumCP)(void *, IUnknown **);
            IUnknown *ecp = NULL;
            CHECK(((pEnumCP)((Obj *)cpc)->v[3])(cpc, &ecp) == S_OK && ecp != NULL, "SpVoice::EnumConnectionPoints");
            if (ecp) IUnknown_Release(ecp);
            IUnknown_Release(cpc);
        }
        IUnknown_Release(sv);
    }

    IUnknown *sr = NULL;
    CHECK(CoCreateInstance(&CLSID_SpSharedRecognizer_, NULL, CLSCTX_INPROC_SERVER, &IID_ISpRecognizer_, (void **)&sr) == S_OK && sr,
          "CoCreateInstance(SpSharedRecognizer)");
    if (sr) {
        Obj *o = (Obj *)sr;
        /* ISpProperties(0..6), SetRecognizer(7), GetRecognizer(8), SetInput(9), GetInputObjectToken(10), GetInputStream(11), CreateRecoContext(12) */
        typedef HRESULT (WINAPI *pCreateRC)(void *, IUnknown **);
        IUnknown *rc = NULL;
        CHECK(((pCreateRC)o->v[12])(sr, &rc) == S_OK && rc != NULL, "SpSharedRecognizer::CreateRecoContext");
        if (rc) IUnknown_Release(rc);
        IUnknown_Release(sr);
    }

    /* 4f. dx8vb: ID3DX8 math/mesh/buffer/FVF + IDirectX8 factories */
    IUnknown *d3dx = NULL;
    CHECK(CoCreateInstance(&CLSID_D3DX8_, NULL, CLSCTX_INPROC_SERVER, &IID_ID3DX8_, (void **)&d3dx) == S_OK && d3dx,
          "CoCreateInstance(D3DX8)");
    if (d3dx) {
        Obj *o = (Obj *)d3dx;
        /* Slots in ID3DX8_:
         * 3 CreateFont, 4 DrawText, 5 GetFVFVertexSize, 6 AssembleShaderFromFile, 7 AssembleShader,
         * 13 CheckTextureRequirements, 41 ComputeBoundingSphere, 42 ComputeBoundingBox, 43 ComputeNormals,
         * 44 DeclaratorFromFVF, 45 FVFFromDeclarator, 46 CreateBuffer, 53 BufferGetData, 54 BufferSetData,
         * 55 Intersect, 56 SphereBoundProbe, 57 ComputeBoundingSphereFromMesh, 58 ComputeBoundingBoxFromMesh,
         * 64 CreateBox, 74 ValidMesh, 75 BoxBoundProbe */
        typedef HRESULT (WINAPI *pCreateBox)(void *, IUnknown *, float, float, float, IUnknown **, IUnknown **);
        typedef HRESULT (WINAPI *pBBoxMesh)(void *, IUnknown *, Vec3 *, Vec3 *);
        typedef HRESULT (WINAPI *pBSphMesh)(void *, IUnknown *, Vec3 *, float *);
        typedef HRESULT (WINAPI *pValidMesh)(void *, IUnknown *, void *, BSTR *, VARIANT_BOOL *);
        typedef HRESULT (WINAPI *pBoxProbe)(void *, Vec3 *, Vec3 *, Vec3 *, Vec3 *, VARIANT_BOOL *);
        typedef HRESULT (WINAPI *pSphProbe)(void *, Vec3 *, float, Vec3 *, Vec3 *, VARIANT_BOOL *);
        typedef HRESULT (WINAPI *pIntersect)(void *, IUnknown *, Vec3 *, Vec3 *, LONG *, LONG *, float *, float *, float *, LONG *, IUnknown **);
        typedef HRESULT (WINAPI *pDeclFromFVF)(void *, LONG, DWORD *);
        typedef HRESULT (WINAPI *pFVFFromDecl)(void *, DWORD *, LONG *);
        typedef HRESULT (WINAPI *pCreateBuf)(void *, LONG, IUnknown **);
        typedef HRESULT (WINAPI *pBufIO)(void *, IUnknown *, LONG, LONG, LONG, void *);
        typedef HRESULT (WINAPI *pCheckTex)(void *, IUnknown *, LONG *, LONG *, LONG *, LONG, DWORD *, DWORD);
        typedef HRESULT (WINAPI *pAsm)(void *, BSTR, LONG, IUnknown **, BSTR *, IUnknown **);

        IUnknown *box = NULL;
        CHECK(((pCreateBox)o->v[63])(d3dx, NULL, 2.0f, 4.0f, 6.0f, NULL, &box) == S_OK && box != NULL, "D3DX8::CreateBox");
        if (box) {
            Vec3 mn = {0}, mx = {0}, c = {0};
            float rad = 0.0f;
            CHECK(((pBBoxMesh)o->v[57])(d3dx, box, &mn, &mx) == S_OK &&
                  fabsf(mn.x + 1.0f) < 1e-4f && fabsf(mx.y - 2.0f) < 1e-4f && fabsf(mx.z - 3.0f) < 1e-4f,
                  "D3DX8::ComputeBoundingBoxFromMesh");
            CHECK(((pBSphMesh)o->v[56])(d3dx, box, &c, &rad) == S_OK && rad > 3.5f && rad < 4.0f,
                  "D3DX8::ComputeBoundingSphereFromMesh");
            VARIANT_BOOL valid = VARIANT_FALSE;
            CHECK(((pValidMesh)o->v[73])(d3dx, box, NULL, NULL, &valid) == S_OK && valid == VARIANT_TRUE, "D3DX8::ValidMesh");
            Vec3 ro = { 0, 0, -10 }, rd = { 0, 0, 1 }, miss_ro = { 50, 50, -10 };
            VARIANT_BOOL hit = VARIANT_FALSE;
            CHECK(((pBoxProbe)o->v[74])(d3dx, &mn, &mx, &ro, &rd, &hit) == S_OK && hit == VARIANT_TRUE, "BoxBoundProbe hit");
            CHECK(((pBoxProbe)o->v[74])(d3dx, &mn, &mx, &miss_ro, &rd, &hit) == S_OK && hit == VARIANT_FALSE, "BoxBoundProbe miss");
            CHECK(((pSphProbe)o->v[55])(d3dx, &c, rad, &ro, &rd, &hit) == S_OK && hit == VARIANT_TRUE, "SphereBoundProbe hit");
            LONG ihit = 0, face = -1, nhits = 0; float u = 0, v = 0, dist = 0;
            CHECK(((pIntersect)o->v[54])(d3dx, box, &ro, &rd, &ihit, &face, &u, &v, &dist, &nhits, NULL) == S_OK && ihit == 1 && dist > 6.5f && dist < 7.5f,
                  "D3DX8::Intersect ray hits box at z=-3 (dist=7)");
            IUnknown_Release(box);
        }

        DWORD decl[64] = {0};
        LONG fvf_out = 0;
        CHECK(((pDeclFromFVF)o->v[43])(d3dx, 0x112, decl) == S_OK && decl[0] == 0x20000000u, "DeclaratorFromFVF");
        CHECK(((pFVFFromDecl)o->v[44])(d3dx, decl, &fvf_out) == S_OK && fvf_out == 0x112, "FVFFromDeclarator round-trip");

        IUnknown *buf = NULL;
        CHECK(((pCreateBuf)o->v[45])(d3dx, 16, &buf) == S_OK && buf != NULL, "D3DX8::CreateBuffer");
        if (buf) {
            DWORD in_d[4] = { 0x11223344u, 0x55667788u, 0xAABBCCDDu, 0xEEFF0011u }, out_d[4] = {0};
            CHECK(((pBufIO)o->v[53])(d3dx, buf, 0, 4, 4, in_d) == S_OK, "BufferSetData");
            CHECK(((pBufIO)o->v[52])(d3dx, buf, 0, 4, 4, out_d) == S_OK && memcmp(in_d, out_d, sizeof(in_d)) == 0, "BufferGetData round-trip");
            CHECK(((pBufIO)o->v[52])(d3dx, buf, 4, 4, 1, out_d) == E_INVALIDARG, "BufferGetData OOB rejected");
            IUnknown_Release(buf);
        }

        LONG tw = 100, th = 200, mips = 0; DWORD fmt = 0;
        CHECK(((pCheckTex)o->v[13])(d3dx, NULL, &tw, &th, &mips, 0, &fmt, 0) == S_OK && tw == 128 && th == 256 && mips == 1 && fmt == 21,
              "CheckTextureRequirements pow2");

        BSTR sh_src = SysAllocString(L"vs.1.1\nmov oPos, v0\n");
        IUnknown *sh_buf = NULL;
        CHECK(((pAsm)o->v[7])(d3dx, sh_src, 0, NULL, NULL, &sh_buf) == S_OK && sh_buf != NULL, "AssembleShader");
        if (sh_buf) IUnknown_Release(sh_buf);
        SysFreeString(sh_src);

        IUnknown_Release(d3dx);
    }

    IUnknown *dx8 = NULL;
    CHECK(CoCreateInstance(&CLSID_DirectX8_, NULL, CLSCTX_INPROC_SERVER, &IID_IDirectX8_, (void **)&dx8) == S_OK && dx8,
          "CoCreateInstance(DirectX8)");
    if (dx8) {
        Obj *o = (Obj *)dx8;
        typedef HRESULT (WINAPI *pCreate0)(void *, IUnknown **);
        typedef HRESULT (WINAPI *pCreate1)(void *, BSTR, IUnknown **);
        IUnknown *sub = NULL;
        CHECK(((pCreate1)o->v[3])(dx8, NULL, &sub) == S_OK && sub != NULL, "DirectX8::DirectSoundCreate");
        if (sub) { IUnknown_Release(sub); sub = NULL; }
        CHECK(((pCreate0)o->v[7])(dx8, &sub) == S_OK && sub != NULL, "DirectX8::DirectInputCreate");
        if (sub) { IUnknown_Release(sub); sub = NULL; }
        /* slot 23 = Direct3DCreate */
        CHECK(((pCreate0)o->v[23])(dx8, &sub) == S_OK && sub != NULL, "DirectX8::Direct3DCreate");
        if (sub) { IUnknown_Release(sub); sub = NULL; }
        IUnknown_Release(dx8);
    }
}

/* ================================================================== 5. wic.cpp Win11 parity */

static void test_wic_parity(void)
{
    IWICImagingFactory *fac = NULL;
    CHECK(CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac) == S_OK && fac,
          "CoCreateInstance(WICImagingFactory)");
    if (!fac) return;
    IWICStream *ws = NULL;
    CHECK(IWICImagingFactory_CreateStream(fac, &ws) == S_OK && ws, "WIC CreateStream");
    if (ws) {
        BYTE mem[16] = {0};
        ULARGE_INTEGER u = { .QuadPart = 4 };
        CHECK(IWICStream_InitializeFromMemory(ws, mem, sizeof(mem)) == S_OK, "WIC InitializeFromMemory");
        CHECK(IWICStream_SetSize(ws, u) == E_NOTIMPL, "WIC MEM SetSize == E_NOTIMPL (Win11 parity)");
        CHECK(IWICStream_CopyTo(ws, NULL, u, NULL, NULL) == E_NOTIMPL, "WIC MEM CopyTo == E_NOTIMPL (Win11 parity)");
        CHECK(IWICStream_Revert(ws) == E_NOTIMPL, "WIC MEM Revert == E_NOTIMPL (Win11 parity)");
        CHECK(IWICStream_LockRegion(ws, u, u, 0) == E_NOTIMPL, "WIC MEM LockRegion == E_NOTIMPL (Win11 parity)");
        CHECK(IWICStream_UnlockRegion(ws, u, u, 0) == E_NOTIMPL, "WIC MEM UnlockRegion == E_NOTIMPL (Win11 parity)");
        IStream *cl = NULL;
        CHECK(IWICStream_Clone(ws, &cl) == E_NOTIMPL, "WIC MEM Clone == E_NOTIMPL (Win11 parity)");
        IWICStream_Release(ws);
    }
    IWICImagingFactory_Release(fac);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_vssapi();
    test_inetcomm();
    test_d3drm();
    test_p4_com_classes();
    test_wic_parity();
    CoUninitialize();
    printf("test_p2_com_notimpl_w3_1440: pass=%d fail=%d\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_P2_COM_NOTIMPL_W3_1440 OK\n");
    return g_fail ? 1 : 0;
}
