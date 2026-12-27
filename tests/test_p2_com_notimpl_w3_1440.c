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
            /* Finding 3: 32-bit multiplication wrap in VssEnumObjectImpl::Next (0x02762763 * 104 wraps to 56B on i386) */
            CHECK(en->lpVtbl->Next(en, 0x02762763u, &op, &got) == E_INVALIDARG, "IVssEnumObject::Next overflow celt rejected");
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

/* Custom guest IStream for Findings 5 & 10d (re-entrant Release + mid-stream Read failure) */
typedef struct {
    const IStreamVtbl *lpVtbl;
    LONG ref;
    IUnknown *release_target;
    int mode; /* 0 = re-entrant Release on Write/Read; 1 = return 20B then E_FAIL on Read */
    int calls;
} T_CallbackStream;

static HRESULT WINAPI cb_stm_qi(IStream *s, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IStream)) {
        IStream_AddRef(s); *ppv = s; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cb_stm_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((T_CallbackStream *)s)->ref); }
static ULONG WINAPI cb_stm_release(IStream *s) { return (ULONG)InterlockedDecrement(&((T_CallbackStream *)s)->ref); }
static HRESULT WINAPI cb_stm_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    T_CallbackStream *cs = (T_CallbackStream *)s;
    cs->calls++;
    if (cs->mode == 0) {
        if (cs->release_target) {
            IUnknown *t = cs->release_target;
            cs->release_target = NULL;
            IUnknown_Release(t);
        }
        if (cb >= 4 && cs->calls == 1) {
            DWORD zero = 0;
            memcpy(pv, &zero, 4);
            if (pcbRead) *pcbRead = 4;
            return S_OK;
        }
        if (pcbRead) *pcbRead = 0;
        return S_FALSE;
    }
    if (cs->calls == 1) {
        const char hdr[20] = "xof 0302txt 0064\r\n  ";
        ULONG n = cb < 20 ? cb : 20;
        memcpy(pv, hdr, n);
        if (pcbRead) *pcbRead = n;
        return S_OK;
    }
    if (pcbRead) *pcbRead = 0;
    return E_FAIL;
}
static HRESULT WINAPI cb_stm_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    T_CallbackStream *cs = (T_CallbackStream *)s;
    (void)pv;
    cs->calls++;
    if (cs->release_target) {
        IUnknown *t = cs->release_target;
        cs->release_target = NULL;
        IUnknown_Release(t);
    }
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI cb_stm_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)s;(void)d;(void)o;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI cb_stm_setsize(IStream *s, ULARGE_INTEGER n) { (void)s;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI cb_stm_copyto(IStream *s, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s;(void)p;(void)c;(void)r;(void)w; return E_NOTIMPL; }
static HRESULT WINAPI cb_stm_commit(IStream *s, DWORD f) { (void)s;(void)f; return S_OK; }
static HRESULT WINAPI cb_stm_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI cb_stm_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s;(void)o;(void)c;(void)t; return E_NOTIMPL; }
static HRESULT WINAPI cb_stm_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s;(void)o;(void)c;(void)t; return E_NOTIMPL; }
static HRESULT WINAPI cb_stm_stat(IStream *s, STATSTG *st, DWORD f) { (void)s;(void)st;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI cb_stm_clone(IStream *s, IStream **pp) { (void)s;(void)pp; return E_NOTIMPL; }

static const IStreamVtbl kCbStmVtbl = {
    cb_stm_qi, cb_stm_addref, cb_stm_release,
    cb_stm_read, cb_stm_write, cb_stm_seek, cb_stm_setsize,
    cb_stm_copyto, cb_stm_commit, cb_stm_revert, cb_stm_lock,
    cb_stm_unlock, cb_stm_stat, cb_stm_clone
};

typedef struct { ULONG cbSize; BYTE *pBlobData; } T_THUMBBLOB;
typedef struct {
    DWORD dwProps;
    HANDLE hAddress;
    DWORD ietFriendly;
    HANDLE hCharset;
    DWORD dwAdrType;
    LPSTR pszFriendly;
    LPWSTR pwszReserved;
    LPSTR pszEmail;
    DWORD certstate;
    T_THUMBBLOB tbSigning;
    T_THUMBBLOB tbEncryption;
    DWORD dwCookie;
    DWORD dwReserved1;
    DWORD dwReserved2;
} T_ADDRESSPROPS;
typedef struct { ULONG cAdrs; T_ADDRESSPROPS *prgAdr; } T_ADDRESSLIST;
typedef struct { LPSTR pszName; HANDLE hRow; DWORD dwPropId; } T_ENUMPROPERTY;

DEF_GUID(IID_IMimeBody_,             0xc558834c, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);
DEF_GUID(IID_IMimeEnumMessageParts_, 0xc5588350, 0x7f86, 0x11d0, 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4);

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
            /* Finding 5a: re-entrant Release inside MimeSubStreamImpl::CopyTo (SelfPin) */
            {
                IStream *pin_stm = NULL;
                if (msg->lpVtbl->GetTextBody(msg, 0, 10, &pin_stm, NULL) == S_OK && pin_stm) {
                    T_CallbackStream cs = { &kCbStmVtbl, 1, (IUnknown *)pin_stm, 0, 0 };
                    ULARGE_INTEGER cb, cr, cw;
                    cb.QuadPart = 8;
                    CHECK(IStream_CopyTo(pin_stm, (IStream *)&cs, cb, &cr, &cw) == S_OK && cr.QuadPart == 8 && cw.QuadPart == 8,
                          "MimeSubStream::CopyTo SelfPin on re-entrant Release");
                    /* pin_stm was already released by cs.Write */
                }
            }
            /* Finding 4: 32-bit multiplication wrap in MimeEnumPropertiesImpl::Next (0x15555556 * 12 wraps to 8B on i386) */
            {
                IUnknown *body = NULL;
                if (msg->lpVtbl->BindToObject(msg, bh, &IID_IMimeBody_, (void **)&body) == S_OK && body) {
                    typedef struct { void *const *v; } Obj;
                    typedef HRESULT (WINAPI *pEnumProps)(void *, DWORD, void **);
                    typedef HRESULT (WINAPI *pNextProp)(void *, ULONG, T_ENUMPROPERTY *, ULONG *);
                    /* IMimePropertySet: IUnknown(0..2), IPersist(3), IPersistStreamInit(4..8),
                     * GetPropInfo(9), SetPropInfo(10), GetProp(11), SetProp(12), AppendProp(13), DeleteProp(14),
                     * CopyProps(15), MoveProps(16), DeleteExcept(17), QueryProp(18), GetCharset(19), SetCharset(20),
                     * GetParameters(21), IsContentType(22), BindToObject(23), Clone(24), SetOption(25), GetOption(26),
                     * EnumProps(27) */
                    IUnknown *ep_enum = NULL;
                    CHECK(((pEnumProps)((Obj *)body)->v[27])(body, 0, (void **)&ep_enum) == S_OK && ep_enum != NULL, "MimeBody::EnumProps");
                    if (ep_enum) {
                        T_ENUMPROPERTY ep;
                        ULONG got = 0;
                        CHECK(((pNextProp)((Obj *)ep_enum)->v[3])(ep_enum, 0x15555556u, &ep, &got) == E_INVALIDARG,
                              "MimeEnumProperties::Next overflow cFetch rejected");
                        IUnknown_Release(ep_enum);
                    }
                    IUnknown_Release(body);
                }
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
            if (tbl) {
                /* Finding 6a: MimeAddressTable GetProps/GetSender/GetTypes/ParseRfc822 + MimeEnumAddressTypes::Next populate structs */
                typedef struct { void *const *v; } Obj;
                typedef HRESULT (WINAPI *pAppend)(void *, DWORD, DWORD, LPCSTR, LPCSTR, HANDLE *);
                typedef HRESULT (WINAPI *pGetProps)(void *, HANDLE, T_ADDRESSPROPS *);
                typedef HRESULT (WINAPI *pGetSender)(void *, T_ADDRESSPROPS *);
                typedef HRESULT (WINAPI *pGetTypes)(void *, DWORD, DWORD, T_ADDRESSLIST *);
                typedef HRESULT (WINAPI *pEnumTypes)(void *, DWORD, DWORD, void **);
                typedef HRESULT (WINAPI *pParseRfc)(void *, DWORD, DWORD, LPCSTR, T_ADDRESSLIST *);
                typedef HRESULT (WINAPI *pNextAdr)(void *, ULONG, T_ADDRESSPROPS *, ULONG *);
                Obj *to = (Obj *)tbl;
                HANDLE ha = NULL;
                CHECK(((pAppend)to->v[3])(tbl, 1u /* IAT_FROM */, 4u, "Alice", "alice@example.com", &ha) == S_OK && ha != NULL, "AddrTable::Append");
                T_ADDRESSPROPS ap;
                memset(&ap, 0, sizeof(ap)); ap.dwProps = 0xFFFFFFFFu;
                CHECK(((pGetProps)to->v[6])(tbl, ha, &ap) == S_OK && ap.hAddress == ha &&
                      ap.pszFriendly && strcmp(ap.pszFriendly, "Alice") == 0 &&
                      ap.pszEmail && strcmp(ap.pszEmail, "alice@example.com") == 0, "AddrTable::GetProps populated");
                if (ap.pszFriendly) CoTaskMemFree(ap.pszFriendly);
                if (ap.pszEmail) CoTaskMemFree(ap.pszEmail);
                memset(&ap, 0, sizeof(ap)); ap.dwProps = 0xFFFFFFFFu;
                CHECK(((pGetSender)to->v[7])(tbl, &ap) == S_OK && ap.pszEmail && strcmp(ap.pszEmail, "alice@example.com") == 0,
                      "AddrTable::GetSender populated");
                if (ap.pszFriendly) CoTaskMemFree(ap.pszFriendly);
                if (ap.pszEmail) CoTaskMemFree(ap.pszEmail);
                T_ADDRESSLIST al = {0};
                CHECK(((pGetTypes)to->v[9])(tbl, 1u, 0xFFFFFFFFu, &al) == S_OK && al.cAdrs == 1 && al.prgAdr &&
                      al.prgAdr[0].pszEmail && strcmp(al.prgAdr[0].pszEmail, "alice@example.com") == 0, "AddrTable::GetTypes populated");
                if (al.prgAdr) {
                    if (al.prgAdr[0].pszFriendly) CoTaskMemFree(al.prgAdr[0].pszFriendly);
                    if (al.prgAdr[0].pszEmail) CoTaskMemFree(al.prgAdr[0].pszEmail);
                    CoTaskMemFree(al.prgAdr);
                }
                memset(&al, 0, sizeof(al));
                CHECK(((pParseRfc)to->v[15])(tbl, 2u, 4u, "\"Bob\" <bob@example.com>", &al) == S_OK && al.cAdrs == 1 && al.prgAdr &&
                      al.prgAdr[0].pszFriendly && strcmp(al.prgAdr[0].pszFriendly, "Bob") == 0 &&
                      al.prgAdr[0].pszEmail && strcmp(al.prgAdr[0].pszEmail, "bob@example.com") == 0, "AddrTable::ParseRfc822 populated");
                if (al.prgAdr) {
                    if (al.prgAdr[0].pszFriendly) CoTaskMemFree(al.prgAdr[0].pszFriendly);
                    if (al.prgAdr[0].pszEmail) CoTaskMemFree(al.prgAdr[0].pszEmail);
                    CoTaskMemFree(al.prgAdr);
                }
                IUnknown *aen = NULL;
                CHECK(((pEnumTypes)to->v[10])(tbl, 0xFFFFFFFFu, 0xFFFFFFFFu, (void **)&aen) == S_OK && aen != NULL, "AddrTable::EnumTypes");
                if (aen) {
                    ULONG got = 0;
                    memset(&ap, 0, sizeof(ap));
                    CHECK(((pNextAdr)((Obj *)aen)->v[3])(aen, 1, NULL, &got) == E_INVALIDARG, "EnumAddressTypes::Next(NULL) rejected");
                    CHECK(((pNextAdr)((Obj *)aen)->v[3])(aen, 1, &ap, &got) == S_OK && got == 1 &&
                          ap.pszEmail && strcmp(ap.pszEmail, "alice@example.com") == 0, "EnumAddressTypes::Next populated");
                    if (ap.pszFriendly) CoTaskMemFree(ap.pszFriendly);
                    if (ap.pszEmail) CoTaskMemFree(ap.pszEmail);
                    IUnknown_Release(aen);
                }
                IUnknown_Release(tbl);
            }
            CHECK(msg->lpVtbl->EnumAddressTypes(msg, 0xFFFFFFFFu, 0, (void **)&en) == S_OK && en != NULL, "EnumAddressTypes");
            if (en) IUnknown_Release(en);
            CHECK(msg->lpVtbl->SplitMessage(msg, 65536, (void **)&parts) == S_OK && parts != NULL, "SplitMessage");
            if (parts) {
                /* Finding 6b: MimeMessageParts::EnumParts returns IMimeEnumMessageParts over parts_ */
                typedef struct { void *const *v; } Obj;
                typedef HRESULT (WINAPI *pEnumParts)(void *, void **);
                typedef HRESULT (WINAPI *pNextPart)(void *, ULONG, IUnknown **, ULONG *);
                typedef HRESULT (WINAPI *pCountParts)(void *, ULONG *);
                IUnknown *pen = NULL;
                CHECK(((pEnumParts)((Obj *)parts)->v[7])(parts, (void **)&pen) == S_OK && pen != NULL, "MimeMessageParts::EnumParts");
                if (pen) {
                    IUnknown *qi_emp = NULL;
                    CHECK(IUnknown_QueryInterface(pen, &IID_IMimeEnumMessageParts_, (void **)&qi_emp) == S_OK && qi_emp != NULL,
                          "EnumParts QI IID_IMimeEnumMessageParts");
                    if (qi_emp) IUnknown_Release(qi_emp);
                    ULONG cnt = 0, got = 0;
                    IUnknown *item = NULL;
                    CHECK(((pCountParts)((Obj *)pen)->v[7])(pen, &cnt) == S_OK && cnt == 1, "EnumMessageParts::Count == 1");
                    CHECK(((pNextPart)((Obj *)pen)->v[3])(pen, 1, &item, &got) == S_OK && got == 1 && item != NULL,
                          "EnumMessageParts::Next returns part");
                    if (item) IUnknown_Release(item);
                    IUnknown_Release(pen);
                }
                IUnknown_Release(parts);
            }
            CHECK(msg->lpVtbl->GetRootMoniker(msg, (void **)&mon) == S_OK && mon != NULL, "GetRootMoniker");
            if (mon) IUnknown_Release(mon);
            CHECK(msg->lpVtbl->CreateWebPage(msg, NULL, NULL, NULL, (void **)&mon) == S_OK && mon != NULL, "CreateWebPage");
            if (mon) IUnknown_Release(mon);
            IStream_Release(txt);
        }
        /* Finding 5b: re-entrant Release inside MimeMessageImpl::LoadOffsetTable (SelfPin) */
        {
            T_IMimeMessage *pin_msg = NULL;
            if (fMsg(NULL, &pin_msg) == S_OK && pin_msg) {
                T_CallbackStream cs = { &kCbStmVtbl, 1, (IUnknown *)pin_msg, 0, 0 };
                CHECK(pin_msg->lpVtbl->LoadOffsetTable(pin_msg, (IStream *)&cs) == S_OK,
                      "MimeMessage::LoadOffsetTable SelfPin on re-entrant Release");
                /* pin_msg was already released by cs.Read */
            }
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

        /* Finding 1: Exact 9-method IDirect3DRMShadow2 vtable (slots 11..19) */
        if (sh) {
            Obj *sho = (Obj *)sh;
            typedef HRESULT (WINAPI *pGetVis)(void *, void **);
            typedef HRESULT (WINAPI *pSetVis)(void *, void *, DWORD);
            typedef HRESULT (WINAPI *pGetLt)(void *, void **);
            typedef HRESULT (WINAPI *pSetLt)(void *, void *, DWORD);
            typedef HRESULT (WINAPI *pGetPl)(void *, float *, float *, float *, float *, float *, float *);
            typedef HRESULT (WINAPI *pSetPl)(void *, float, float, float, float, float, float, DWORD);
            typedef HRESULT (WINAPI *pGetOpt)(void *, DWORD *);
            typedef HRESULT (WINAPI *pSetOpt)(void *, DWORD);
            IUnknown *gv = NULL, *gl = NULL;
            float px = 0, py = 0, pz = 0, nx = 0, ny = 0, nz = 0;
            DWORD opt = 0;
            CHECK(((pGetVis)sho->v[12])(sh, (void **)&gv) == S_OK && gv != NULL, "Shadow2::GetVisual (slot 12)");
            if (gv) IUnknown_Release(gv);
            CHECK(((pSetVis)sho->v[13])(sh, mb, 0) == S_OK, "Shadow2::SetVisual (slot 13)");
            CHECK(((pGetLt)sho->v[14])(sh, (void **)&gl) == S_OK && gl != NULL, "Shadow2::GetLight (slot 14)");
            if (gl) IUnknown_Release(gl);
            CHECK(((pSetLt)sho->v[15])(sh, lt, 0) == S_OK, "Shadow2::SetLight (slot 15)");
            CHECK(((pSetPl)sho->v[17])(sh, 1.0f, 2.0f, 3.0f, 0.0f, 0.0f, 1.0f, 0) == S_OK, "Shadow2::SetPlane (slot 17)");
            CHECK(((pGetPl)sho->v[16])(sh, &px, &py, &pz, &nx, &ny, &nz) == S_OK &&
                  px == 1.0f && py == 2.0f && pz == 3.0f && nz == 1.0f, "Shadow2::GetPlane (slot 16)");
            CHECK(((pSetOpt)sho->v[19])(sh, 0x5Au) == S_OK, "Shadow2::SetOptions (slot 19)");
            CHECK(((pGetOpt)sho->v[18])(sh, &opt) == S_OK && opt == 0x5Au, "Shadow2::GetOptions (slot 18)");
        }

        /* Finding 2: IDirect3DRMPicked2Array / IDirect3DRMPickedArray 4-arg GetPick */
        if (frame && mb) {
            Obj *fo = (Obj *)frame;
            typedef HRESULT (WINAPI *pAddVis)(void *, void *);
            typedef struct { float dir[3]; float pos[3]; } T_RAY;
            typedef struct { ULONG face; LONG grp; float pos[3]; } T_PICKDESC;
            typedef struct { ULONG face; LONG grp; float pos[3]; float tu, tv; float norm[3]; DWORD col; } T_PICKDESC2;
            typedef HRESULT (WINAPI *pRayPick)(void *, void *, T_RAY *, DWORD, void **);
            typedef DWORD   (WINAPI *pGetSize)(void *);
            typedef HRESULT (WINAPI *pGetPick2)(void *, DWORD, void **, void **, T_PICKDESC2 *);
            typedef HRESULT (WINAPI *pGetPick1)(void *, DWORD, void **, void **, T_PICKDESC *);
            CHECK(((pAddVis)fo->v[18])(frame, mb) == S_OK, "Frame3::AddVisual");
            T_RAY ray = { { 0, 0, 1 }, { 1.5f, 2.5f, 3.5f } };
            IUnknown *pa2 = NULL;
            CHECK(((pRayPick)fo->v[79])(frame, NULL, &ray, 0, (void **)&pa2) == S_OK && pa2 != NULL, "Frame3::RayPick");
            if (pa2) {
                Obj *po = (Obj *)pa2;
                CHECK(((pGetSize)po->v[3])(pa2) == 1, "Picked2Array::GetSize == 1");
                IUnknown *pv = NULL, *pfa = NULL;
                T_PICKDESC2 pd2;
                memset(&pd2, 0, sizeof(pd2));
                CHECK(((pGetPick2)po->v[4])(pa2, 0, (void **)&pv, (void **)&pfa, &pd2) == S_OK &&
                      pv != NULL && pfa != NULL && pd2.pos[0] == 1.5f && pd2.pos[2] == 3.5f,
                      "Picked2Array::GetPick (4-arg)");
                if (pfa) {
                    CHECK(((pGetSize)((Obj *)pfa)->v[3])(pfa) == 1, "Picked2Array frame_array GetSize == 1");
                    IUnknown_Release(pfa);
                }
                if (pv) IUnknown_Release(pv);
                pv = (IUnknown *)(uintptr_t)0xDEAD; pfa = (IUnknown *)(uintptr_t)0xBEEF;
                CHECK(((pGetPick2)po->v[4])(pa2, 99, (void **)&pv, (void **)&pfa, &pd2) != S_OK &&
                      pv == NULL && pfa == NULL, "Picked2Array::GetPick OOB zeroes outs");
                IUnknown_Release(pa2);
            }
            if (vp) {
                typedef HRESULT (WINAPI *pVpPick)(void *, LONG, LONG, void **);
                IUnknown *pa1 = NULL;
                CHECK(((pVpPick)((Obj *)vp)->v[28])(vp, 10, 20, (void **)&pa1) == S_OK && pa1 != NULL, "Viewport::Pick");
                if (pa1) {
                    IUnknown *pv = (IUnknown *)(uintptr_t)0xDEAD, *pfa = (IUnknown *)(uintptr_t)0xBEEF;
                    T_PICKDESC pd1;
                    memset(&pd1, 0, sizeof(pd1));
                    CHECK(((pGetPick1)((Obj *)pa1)->v[4])(pa1, 0, (void **)&pv, (void **)&pfa, &pd1) != S_OK &&
                          pv == NULL && pfa == NULL, "PickedArray::GetPick (4-arg) empty zeroes outs");
                    IUnknown_Release(pa1);
                }
            }
            /* Finding 10d(1): Frame::Save with >600-char name does not truncate */
            {
                typedef HRESULT (WINAPI *pSetName)(void *, const char *);
                typedef HRESULT (WINAPI *pSaveF)(void *, const char *, DWORD, DWORD);
                char lname[640];
                memset(lname, 'A', 620); lname[620] = 0;
                CHECK(((pSetName)fo->v[8])(frame, lname) == S_OK, "Frame3::SetName(620 chars)");
                char tmpf[MAX_PATH];
                GetTempPathA(MAX_PATH, tmpf);
                strcat(tmpf, "d3drm_longframe_1440.x");
                CHECK(((pSaveF)fo->v[80])(frame, tmpf, 0, 0) == S_OK, "Frame3::Save(long name)");
                HANDLE hf = CreateFileA(tmpf, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                DWORD fsz = (hf != INVALID_HANDLE_VALUE) ? GetFileSize(hf, NULL) : 0;
                if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
                DeleteFileA(tmpf);
                CHECK(fsz > 700, "Frame3::Save wrote untruncated >700B file");
            }
            /* Finding 10d(2): xfile_read_source FROMSTREAM propagates Read failure after >16B */
            {
                typedef HRESULT (WINAPI *pLoadMB)(void *, void *, void *, DWORD, void *, void *);
                T_CallbackStream cs = { &kCbStmVtbl, 1, NULL, 1, 0 };
                HRESULT lhr = ((pLoadMB)((Obj *)mb)->v[11])(mb, &cs, NULL, 0x00000004u /* D3DRMLOAD_FROMSTREAM */, NULL, NULL);
                CHECK(lhr == E_FAIL, "MeshBuilder3::Load(FROMSTREAM) propagates E_FAIL after 20B");
            }
        }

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
DEF_GUID(IID_IInkCursors_,         0xA248C1AC, 0xC698, 0x4E06, 0x9E, 0x5C, 0xD5, 0x7F, 0x77, 0xC7, 0xE6, 0x47);
DEF_GUID(IID_ISpRecoContext_,      0xF740A62F, 0x7C15, 0x489E, 0x82, 0x34, 0x94, 0x0A, 0x33, 0xD9, 0x27, 0x2D);
DEF_GUID(IID_ISpeechDataKey_,      0xCE17C09B, 0x4EFA, 0x44D5, 0xA4, 0xC9, 0x59, 0xD9, 0x58, 0x5A, 0xB0, 0xCD);
DEF_GUID(IID_ISpeechObjectTokenCategory_, 0xCA7EAC50, 0x2D01, 0x4145, 0x86, 0xD4, 0x5A, 0xE7, 0xD7, 0x0F, 0x44, 0x69);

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

        /* Finding 9: ISpeechObjectToken::get_DataKey / get_Category return IDispatch-derived ISpeech* interfaces */
        {
            IUnknown *vtok = NULL;
            /* ISpeechVoice::get_Voice is slot 8 */
            CHECK(((pGetUnk)o->v[8])(sv, &vtok) == S_OK && vtok != NULL, "ISpeechVoice::get_Voice");
            if (vtok) {
                Obj *to = (Obj *)vtok;
                IUnknown *dk = NULL, *cat = NULL;
                /* ISpeechObjectToken: IDispatch(0..6), get_Id(7), get_DataKey(8), get_Category(9) */
                CHECK(((pGetUnk)to->v[8])(vtok, &dk) == S_OK && dk != NULL, "ISpeechObjectToken::get_DataKey");
                if (dk) {
                    IDispatch *disp = NULL; IUnknown *sdk = NULL;
                    CHECK(IUnknown_QueryInterface(dk, &IID_IDispatch, (void **)&disp) == S_OK && disp != NULL, "ISpeechDataKey QI IDispatch");
                    if (disp) IDispatch_Release(disp);
                    CHECK(IUnknown_QueryInterface(dk, &IID_ISpeechDataKey_, (void **)&sdk) == S_OK && sdk != NULL, "ISpeechDataKey QI IID_ISpeechDataKey");
                    if (sdk) IUnknown_Release(sdk);
                    /* ISpeechDataKey: IDispatch(0..6), SetBinary(7), GetBinary(8), SetString(9), GetString(10), SetLong(11), GetLong(12) */
                    typedef HRESULT (WINAPI *pSetStr)(void *, BSTR, BSTR);
                    typedef HRESULT (WINAPI *pGetStr)(void *, BSTR, BSTR *);
                    typedef HRESULT (WINAPI *pSetLng)(void *, BSTR, LONG);
                    typedef HRESULT (WINAPI *pGetLng)(void *, BSTR, LONG *);
                    BSTR kn = SysAllocString(L"TestKey1440"), kv = SysAllocString(L"TestVal1440"), outv = NULL;
                    BSTR ln = SysAllocString(L"TestLong1440");
                    LONG lv = 0;
                    CHECK(((pSetStr)((Obj *)dk)->v[9])(dk, kn, kv) == S_OK, "ISpeechDataKey::SetStringValue (slot 9)");
                    CHECK(((pGetStr)((Obj *)dk)->v[10])(dk, kn, &outv) == S_OK && outv && wcscmp(outv, L"TestVal1440") == 0,
                          "ISpeechDataKey::GetStringValue (slot 10)");
                    if (outv) SysFreeString(outv);
                    CHECK(((pSetLng)((Obj *)dk)->v[11])(dk, ln, 4242) == S_OK, "ISpeechDataKey::SetLongValue (slot 11)");
                    CHECK(((pGetLng)((Obj *)dk)->v[12])(dk, ln, &lv) == S_OK && lv == 4242, "ISpeechDataKey::GetLongValue (slot 12)");
                    SysFreeString(kn); SysFreeString(kv); SysFreeString(ln);
                    IUnknown_Release(dk);
                }
                CHECK(((pGetUnk)to->v[9])(vtok, &cat) == S_OK && cat != NULL, "ISpeechObjectToken::get_Category");
                if (cat) {
                    IDispatch *disp = NULL; IUnknown *scat = NULL;
                    CHECK(IUnknown_QueryInterface(cat, &IID_IDispatch, (void **)&disp) == S_OK && disp != NULL, "ISpeechObjectTokenCategory QI IDispatch");
                    if (disp) IDispatch_Release(disp);
                    CHECK(IUnknown_QueryInterface(cat, &IID_ISpeechObjectTokenCategory_, (void **)&scat) == S_OK && scat != NULL,
                          "ISpeechObjectTokenCategory QI IID_ISpeechObjectTokenCategory");
                    if (scat) IUnknown_Release(scat);
                    /* ISpeechObjectTokenCategory::get_Id is slot 7 */
                    typedef HRESULT (WINAPI *pGetId)(void *, BSTR *);
                    BSTR cid = NULL;
                    CHECK(((pGetId)((Obj *)cat)->v[7])(cat, &cid) == S_OK && cid && wcslen(cid) > 0,
                          "ISpeechObjectTokenCategory::get_Id (slot 7)");
                    if (cid) SysFreeString(cid);
                    IUnknown_Release(cat);
                }
                IUnknown_Release(vtok);
            }
        }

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
        if (rc) {
            /* Finding 8: SpRecoContextObj full 31-slot ISpRecoContext vtable */
            Obj *rco = (Obj *)rc;
            typedef HRESULT (WINAPI *pSetEv)(void *);
            typedef HANDLE  (WINAPI *pGetEv)(void *);
            typedef HRESULT (WINAPI *pSetInt)(void *, ULONGLONG, ULONGLONG);
            typedef HRESULT (WINAPI *pGetEvs)(void *, ULONG, void *, ULONG *);
            typedef struct { ULONGLONG ev, q; ULONG cnt; } T_EVINFO;
            typedef HRESULT (WINAPI *pGetInfo)(void *, T_EVINFO *);
            typedef HRESULT (WINAPI *pGetReco)(void *, IUnknown **);
            typedef HRESULT (WINAPI *pGetMax)(void *, ULONG *);
            typedef HRESULT (WINAPI *pSetMax)(void *, ULONG);
            typedef HRESULT (WINAPI *pPause)(void *, DWORD);
            typedef HRESULT (WINAPI *pSetPurge)(void *, ULONGLONG);
            typedef HRESULT (WINAPI *pGetPurge)(void *, ULONGLONG *);
            typedef HRESULT (WINAPI *pSetSt)(void *, DWORD);
            typedef HRESULT (WINAPI *pGetSt)(void *, DWORD *);
            IUnknown *rc_qi = NULL;
            CHECK(IUnknown_QueryInterface(rc, &IID_ISpRecoContext_, (void **)&rc_qi) == S_OK && rc_qi != NULL, "SpRecoContext QI");
            if (rc_qi) IUnknown_Release(rc_qi);
            CHECK(((pSetEv)rco->v[7])(rc) == S_OK && ((pGetEv)rco->v[9])(rc) != NULL, "ISpRecoContext::SetNotifyWin32Event/GetNotifyEventHandle");
            const ULONGLONG fc = (1ULL << 30) | (1ULL << 33); /* SPFEI_FLAGCHECK */
            CHECK(((pSetInt)rco->v[10])(rc, 0x1234ULL | fc, 0x5678ULL | fc) == S_OK, "ISpRecoContext::SetInterest");
            T_EVINFO ei = {0};
            CHECK(((pGetInfo)rco->v[12])(rc, &ei) == S_OK && ei.ev == (0x1234ULL | fc) && ei.q == (0x5678ULL | fc), "ISpRecoContext::GetInfo");
            ULONG got_ev = 99;
            CHECK(((pGetEvs)rco->v[11])(rc, 0, NULL, &got_ev) == S_OK && got_ev == 0, "ISpRecoContext::GetEvents(0) -> S_OK");
            IUnknown *got_reco = NULL;
            CHECK(((pGetReco)rco->v[13])(rc, &got_reco) == S_OK && got_reco != NULL, "ISpRecoContext::GetRecognizer (slot 13)");
            if (got_reco) IUnknown_Release(got_reco);
            ULONG maxa = 0;
            CHECK(((pSetMax)rco->v[17])(rc, 7) == S_OK && ((pGetMax)rco->v[16])(rc, &maxa) == S_OK && maxa == 7,
                  "ISpRecoContext::Set/GetMaxAlternates");
            CHECK(((pPause)rco->v[23])(rc, 0) == S_OK && ((pPause)rco->v[24])(rc, 0) == S_OK, "ISpRecoContext::Pause/Resume");
            ULONGLONG pv = 0;
            CHECK(((pSetPurge)rco->v[27])(rc, 0xAAULL) == S_OK && ((pGetPurge)rco->v[28])(rc, &pv) == S_OK && pv == 0xAAULL,
                  "ISpRecoContext::Set/GetVoicePurgeEvent");
            DWORD st = 99;
            CHECK(((pSetSt)rco->v[29])(rc, 0) == S_OK && ((pGetSt)rco->v[30])(rc, &st) == S_OK && st == 0,
                  "ISpRecoContext::Set/GetContextState (slots 29-30)");
            IUnknown_Release(rc);
        }
        IUnknown_Release(sr);
    }

    /* Finding 7: RealTimeStylus::GetStyluses returns IInkCursors (get_Count @ slot 7, Item @ slot 9) */
    {
        IUnknown *rts = NULL;
        CHECK(CoCreateInstance(&CLSID_RealTimeStylus_, NULL, CLSCTX_INPROC_SERVER, &IID_IRealTimeStylus_, (void **)&rts) == S_OK && rts,
              "CoCreateInstance(RealTimeStylus)");
        if (rts) {
            typedef HRESULT (WINAPI *pGetStyl)(void *, IUnknown **);
            typedef HRESULT (WINAPI *pGetCnt)(void *, LONG *);
            typedef HRESULT (WINAPI *pGetEn)(void *, IUnknown **);
            typedef HRESULT (WINAPI *pItem)(void *, LONG, IUnknown **);
            IUnknown *curs = NULL;
            CHECK(((pGetStyl)((Obj *)rts)->v[29])(rts, &curs) == S_OK && curs != NULL, "RealTimeStylus::GetStyluses");
            if (curs) {
                IUnknown *qi_ic = NULL;
                CHECK(IUnknown_QueryInterface(curs, &IID_IInkCursors_, (void **)&qi_ic) == S_OK && qi_ic != NULL, "GetStyluses QI IID_IInkCursors");
                if (qi_ic) IUnknown_Release(qi_ic);
                LONG cnt = -1;
                CHECK(((pGetCnt)((Obj *)curs)->v[7])(curs, &cnt) == S_OK && cnt == 0, "IInkCursors::get_Count (slot 7) == 0");
                IUnknown *en = NULL;
                CHECK(((pGetEn)((Obj *)curs)->v[8])(curs, &en) == S_OK && en != NULL, "IInkCursors::get__NewEnum (slot 8)");
                if (en) IUnknown_Release(en);
                IUnknown *it = (IUnknown *)(uintptr_t)0xDEAD;
                CHECK(((pItem)((Obj *)curs)->v[9])(curs, 0, &it) == E_INVALIDARG && it == NULL, "IInkCursors::Item (slot 9) zeroes out");
                IUnknown_Release(curs);
            }
            IUnknown_Release(rts);
        }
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

        /* Finding 10b: DeclaratorFromFVF into exact-sized buffer right before a PAGE_NOACCESS guard page */
        {
            BYTE *pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (pg) {
                DWORD oldp = 0;
                VirtualProtect(pg + 4096, 4096, PAGE_NOACCESS, &oldp);
                /* FVF = 0x12 needs exactly 4 DWORDs (STREAM, POS, NORMAL, END) = 16 bytes */
                DWORD *edge_decl = (DWORD *)(pg + 4096 - 4 * sizeof(DWORD));
                CHECK(((pDeclFromFVF)o->v[43])(d3dx, 0x12, edge_decl) == S_OK && edge_decl[3] == 0xFFFFFFFFu,
                      "DeclaratorFromFVF succeeds at exact page-edge buffer");
                VirtualFree(pg, 0, MEM_RELEASE);
            }
        }

        /* Finding 10a: CreateCylinder/Sphere/Torus/Text zero *r and *adj on early E_INVALIDARG */
        {
            typedef HRESULT (WINAPI *pCyl)(void *, IUnknown *, float, float, float, LONG, LONG, IUnknown **, IUnknown **);
            typedef HRESULT (WINAPI *pSph)(void *, IUnknown *, float, LONG, LONG, IUnknown **, IUnknown **);
            typedef HRESULT (WINAPI *pTor)(void *, IUnknown *, float, float, LONG, LONG, IUnknown **, IUnknown **);
            typedef HRESULT (WINAPI *pTxt)(void *, IUnknown *, LONG, BSTR, float, float, IUnknown **, IUnknown **, void *);
            IUnknown *r = (IUnknown *)(uintptr_t)0xDEAD, *a = (IUnknown *)(uintptr_t)0xBEEF;
            CHECK(((pCyl)o->v[64])(d3dx, NULL, -1.0f, 1.0f, 1.0f, 8, 1, &a, &r) == E_INVALIDARG && r == NULL && a == NULL,
                  "CreateCylinder invalid zeroes *r/*adj");
            r = (IUnknown *)(uintptr_t)0xDEAD; a = (IUnknown *)(uintptr_t)0xBEEF;
            CHECK(((pSph)o->v[65])(d3dx, NULL, -1.0f, 8, 8, &a, &r) == E_INVALIDARG && r == NULL && a == NULL,
                  "CreateSphere invalid zeroes *r/*adj");
            r = (IUnknown *)(uintptr_t)0xDEAD; a = (IUnknown *)(uintptr_t)0xBEEF;
            CHECK(((pTor)o->v[66])(d3dx, NULL, -1.0f, 1.0f, 8, 8, &a, &r) == E_INVALIDARG && r == NULL && a == NULL,
                  "CreateTorus invalid zeroes *r/*adj");
            r = (IUnknown *)(uintptr_t)0xDEAD; a = (IUnknown *)(uintptr_t)0xBEEF;
            CHECK(((pTxt)o->v[68])(d3dx, NULL, 0, NULL, 0.0f, 1.0f, &r, &a, NULL) == E_INVALIDARG && r == NULL && a == NULL,
                  "CreateText invalid zeroes *r/*adj");
        }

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
