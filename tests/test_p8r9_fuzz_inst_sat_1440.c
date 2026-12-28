/*
 * Phase 8 Pass 2 Differential Fuzzer Suite 9 (p8r9) — Installer / ICU / ESENT / Satellites
 *
 * 3-stage Win11 26100 vs Titania dual-arch (x64 & i386) differential fuzzer
 * covering 15 target src/ files across 3 pools:
 *   1. app_msi  : apphelp, advpack (+ sfc), imagehlp, msi_ext, msi_package
 *   2. icu_scr  : icu (icu.dll __cdecl), esent (Jet DB/table/tx/cursor)
 *   3. sat_dlls : p3_nobuiltin_b (dxtrans), p3_nobuiltin_c (chakra),
 *                 p4_doc_satellites (msdrm), p4_satellites / p4_tail_w4
 *                 (inetcomm, atmlib, rtutils, winbrand), p4_tail_w1 (gameux,
 *                 winbrand), p4_tail_w2 (ntprint), ordinals_win26100 (shell32)
 *
 * Stages:
 *   Stage 1  : Parameter & boundary sweeps (seed=0)
 *   Stage 2  : Stateful multi-step lifecycles (default 16 seeds x 24 steps)
 *   Stage 3A : Mutated deterministic static binary/text blobs (SDB, PE, INF,
 *              UTF-8/UTF-16/regex, ESENT payloads, JS, RFC822/MIME)
 *   Stage 3B : Bounded multi-threaded concurrency stress (<= 120ms, 1 summary DIFF line)
 */

#define SF_DEFAULT_SEEDS 16u
#define SF_DEFAULT_STEPS 24u
#define SF_HEAVY_SEEDS   128u

#define COBJMACROS
#include "seq_fuzz_common.h"

#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <wchar.h>

/* ============================================================================
 * Shared Helpers & ABI Structs (exact Win11 x64 / i386 layouts)
 * ============================================================================ */

static WCHAR g_tmp_root[MAX_PATH];
static char  g_tmp_root_a[MAX_PATH];

static int write_file_w(const WCHAR *path, const void *data, DWORD len) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = (len == 0) ? TRUE : (WriteFile(h, data, len, &wr, NULL) && wr == len);
    CloseHandle(h);
    return ok ? 1 : 0;
}

static int write_file_a(const char *path, const void *data, DWORD len) {
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD wr = 0;
    BOOL ok = (len == 0) ? TRUE : (WriteFile(h, data, len, &wr, NULL) && wr == len);
    CloseHandle(h);
    return ok ? 1 : 0;
}

/* ---- imagehlp ABI structs ---- */

typedef struct {
    char  *ModuleName;
    HANDLE hFile;
    BYTE  *MappedAddress;
    void  *FileHeader;
    void  *LastRvaSection;
    ULONG  NumberOfSections;
    void  *Sections;
    ULONG  Characteristics;
    BOOLEAN fSystemImage;
    BOOLEAN fDOSImage;
    BOOLEAN fReadOnly;
    UCHAR  Version;
    LIST_ENTRY Links;
    ULONG  SizeOfImage;
} P8_LOADED_IMAGE;

typedef struct {
    DWORD dwLength;
    WORD  wRevision;
    WORD  wCertificateType;
    BYTE  bCertificate[1];
} P8_WIN_CERTIFICATE;

/* ---- esent ABI structs & constants ---- */

typedef struct {
    ULONG cbStruct;
    ULONG columnid;
    ULONG coltyp;
    WORD  wCountry;
    WORD  langid;
    WORD  cp;
    WORD  wCollate;
    ULONG cbMax;
    ULONG grbit;
} P8_JET_COLUMNDEF;

typedef struct {
    ULONG cbStruct;
    ULONG ibLongValue;
    ULONG itagSequence;
    ULONG columnidNextTagged;
} P8_JET_RETINFO;

typedef struct {
    ULONG cbStruct;
    ULONG ibLongValue;
    ULONG itagSequence;
} P8_JET_SETINFO;

#define P8_JET_paramSystemPath            0u
#define P8_JET_paramTempPath              1u
#define P8_JET_paramLogFilePath           2u
#define P8_JET_paramCircularLog           17u
#define P8_JET_paramRecovery              34u
#define P8_JET_paramCreatePathIfNotExist  100u

#define P8_JET_coltypLong       4u
#define P8_JET_coltypBinary     9u
#define P8_JET_coltypText       10u
#define P8_JET_prepInsert       0u
#define P8_JET_prepReplace      2u
#define P8_JET_prepCancel       3u
#define P8_JET_MoveFirst        ((LONG)0x80000000u)
#define P8_JET_MoveNext         1L

/* ---- msdrm ABI structs ---- */

typedef struct {
    UINT  uStructVersion;
    DWORD dwVersion[4];
    WCHAR wszHierarchy[256];
    WCHAR wszProductId[256];
    WCHAR wszProductDescription[256];
} P8_DRM_CLIENT_VERSION_INFO;

typedef struct {
    UINT   uVersion;
    WCHAR *wszPubKey;
    WCHAR *wszURL;
} P8_DRM_ACTSERV_INFO;

/* ---- inetcomm ABI structs ---- */

typedef struct {
    ULONG cbSize;
    BYTE *pBlobData;
} P8_THUMBBLOB;

typedef struct {
    DWORD        dwProps;
    HANDLE       hAddress;
    DWORD        ietFriendly;
    HANDLE       hCharset;
    DWORD        dwAdrType;
    LPSTR        pszFriendly;
    LPWSTR       pwszReserved;
    LPSTR        pszEmail;
    DWORD        certstate;
    P8_THUMBBLOB tbSigning;
    P8_THUMBBLOB tbEncryption;
    DWORD        dwCookie;
    DWORD        dwReserved1;
    DWORD        dwReserved2;
} P8_ADDRESSPROPS;

#if defined(__x86_64__) || defined(_M_AMD64)
_Static_assert(sizeof(P8_ADDRESSPROPS) == 120, "P8_ADDRESSPROPS x64 size");
#else
_Static_assert(sizeof(P8_ADDRESSPROPS) == 64, "P8_ADDRESSPROPS i386 size");
#endif

typedef struct {
    ULONG            cAdrs;
    P8_ADDRESSPROPS *prgAdr;
} P8_ADDRESSLIST;

typedef struct P8_IMimeAllocator P8_IMimeAllocator;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(P8_IMimeAllocator *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(P8_IMimeAllocator *);
    ULONG   (WINAPI *Release)(P8_IMimeAllocator *);
    LPVOID  (WINAPI *Alloc)(P8_IMimeAllocator *, SIZE_T);
    LPVOID  (WINAPI *Realloc)(P8_IMimeAllocator *, LPVOID, SIZE_T);
    void    (WINAPI *Free)(P8_IMimeAllocator *, LPVOID);
    SIZE_T  (WINAPI *GetSize)(P8_IMimeAllocator *, LPVOID);
    int     (WINAPI *DidAlloc)(P8_IMimeAllocator *, LPVOID);
    void    (WINAPI *HeapMinimize)(P8_IMimeAllocator *);
    HRESULT (WINAPI *FreeParamInfoArray)(P8_IMimeAllocator *, ULONG, void *, BYTE);
    HRESULT (WINAPI *FreeAddressList)(P8_IMimeAllocator *, P8_ADDRESSLIST *);
} P8_IMimeAllocatorVtbl;
struct P8_IMimeAllocator { const P8_IMimeAllocatorVtbl *lpVtbl; };

/* ---- GUIDs ---- */

static const GUID kCLSID_DXTransformFactory = { 0xD1FE6762, 0xFC48, 0x11D0, { 0x88,0x3A,0x3C,0x8B,0x00,0xC1,0x00,0x00 } };
static const GUID kCLSID_GameExplorer       = { 0x9A5EA990, 0x3034, 0x4D6F, { 0x91,0x28,0x01,0xF3,0xC6,0x10,0x22,0xBC } };
static const GUID kIID_IGameExplorer        = { 0xE7B2FB72, 0xD728, 0x49B3, { 0xA5,0xF2,0x18,0xEB,0xF5,0xF1,0x34,0x9E } };
static const GUID kIID_IGameExplorer2       = { 0x86874AA7, 0xA1ED, 0x450D, { 0xA7,0xEB,0xB8,0x9E,0x20,0xB2,0xFF,0xF3 } };
static const GUID kIID_UnknownBogus         = { 0x14409999, 0x1111, 0x2222, { 0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA } };

/* ============================================================================
 * Dynamic API Table (zero unused fields — every export verified x64 & i386!)
 * ============================================================================ */

typedef void     *P8_PDB;
typedef DWORD     P8_TAGID;
typedef WORD      P8_TAG;
typedef int32_t   P8_UErrorCode;
typedef uint16_t  P8_UChar;
typedef void     *P8_JsRef;
typedef uintptr_t P8_JsSourceContext;

typedef struct {
    /* DLL handles */
    HMODULE hApphelp, hAdvpack, hSfc, hImagehlp, hMsi;
    HMODULE hIcu, hEsent;
    HMODULE hChakra, hInetcomm, hMsdrm, hAtmlib, hDxtrans, hRtutils, hWinbrand, hNtprint, hShell32;

    /* apphelp.dll */
    P8_PDB    (WINAPI *SdbOpenDatabase)(LPCWSTR, DWORD);
    P8_PDB    (WINAPI *SdbCreateDatabase)(LPCWSTR, DWORD);
    void      (WINAPI *SdbCloseDatabase)(P8_PDB);
    void      (WINAPI *SdbCloseDatabaseWrite)(P8_PDB);
    P8_TAGID  (WINAPI *SdbGetFirstChild)(P8_PDB, P8_TAGID);
    P8_TAGID  (WINAPI *SdbGetNextChild)(P8_PDB, P8_TAGID, P8_TAGID);
    P8_TAG    (WINAPI *SdbGetTagFromTagID)(P8_PDB, P8_TAGID);
    DWORD     (WINAPI *SdbGetTagDataSize)(P8_PDB, P8_TAGID);
    P8_TAGID  (WINAPI *SdbFindFirstTag)(P8_PDB, P8_TAGID, P8_TAG);
    DWORD     (WINAPI *SdbReadDWORDTag)(P8_PDB, P8_TAGID, DWORD);
    BOOL      (WINAPI *SdbReadStringTag)(P8_PDB, P8_TAGID, LPWSTR, DWORD);
    P8_TAGID  (WINAPI *SdbBeginWriteListTag)(P8_PDB, P8_TAG);
    BOOL      (WINAPI *SdbEndWriteListTag)(P8_PDB, P8_TAGID);
    BOOL      (WINAPI *SdbWriteDWORDTag)(P8_PDB, P8_TAG, DWORD);
    BOOL      (WINAPI *SdbWriteStringTag)(P8_PDB, P8_TAG, LPCWSTR);
    ULONGLONG (WINAPI *SdbMakeIndexKeyFromString)(LPCWSTR);
    LPCWSTR   (WINAPI *SdbTagToString)(P8_TAG);

    /* advpack.dll & sfc.dll */
    LONG  (WINAPI *TranslateInfStringW)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, DWORD, DWORD *, void *);
    LONG  (WINAPI *RegInstallW)(HMODULE, LPCWSTR, const void *);
    BOOL  (WINAPI *IsNTAdmin)(DWORD, DWORD *);
    LONG  (WINAPI *OpenINFEngineW)(LPCWSTR, LPCWSTR, DWORD, void **, void *);
    LONG  (WINAPI *CloseINFEngine)(void *);
    DWORD (WINAPI *NeedRebootInit)(void);
    BOOL  (WINAPI *NeedReboot)(DWORD);
    LONG  (WINAPI *GetVersionFromFileW)(LPCWSTR, DWORD *, DWORD *, BOOL);
    BOOL  (WINAPI *SfcIsFileProtected)(HANDLE, LPCWSTR);
    BOOL  (WINAPI *SfcIsKeyProtected)(HKEY, LPCWSTR, REGSAM);

    /* imagehlp.dll */
    BOOL  (WINAPI *MapAndLoad)(const char *, const char *, P8_LOADED_IMAGE *, BOOL, BOOL);
    BOOL  (WINAPI *UnMapAndLoad)(P8_LOADED_IMAGE *);
    void *(WINAPI *CheckSumMappedFile)(void *, DWORD, DWORD *, DWORD *);
    BOOL  (WINAPI *ImageEnumerateCertificates)(HANDLE, WORD, DWORD *, DWORD *, DWORD);
    BOOL  (WINAPI *ImageGetCertificateHeader)(HANDLE, DWORD, P8_WIN_CERTIFICATE *);
    DWORD (WINAPI *GetImageUnusedHeaderBytes)(P8_LOADED_IMAGE *, DWORD *);

    /* msi.dll */
    DWORD (WINAPI *MsiCreateRecord)(UINT);
    UINT  (WINAPI *MsiRecordSetStringW)(DWORD, UINT, LPCWSTR);
    UINT  (WINAPI *MsiRecordGetStringW)(DWORD, UINT, LPWSTR, DWORD *);
    UINT  (WINAPI *MsiRecordSetInteger)(DWORD, UINT, int);
    int   (WINAPI *MsiRecordGetInteger)(DWORD, UINT);
    UINT  (WINAPI *MsiRecordGetFieldCount)(DWORD);
    BOOL  (WINAPI *MsiRecordIsNull)(DWORD, UINT);
    UINT  (WINAPI *MsiRecordDataSize)(DWORD, UINT);
    UINT  (WINAPI *MsiRecordClearData)(DWORD);
    UINT  (WINAPI *MsiOpenDatabaseW)(LPCWSTR, LPCWSTR, DWORD *);
    UINT  (WINAPI *MsiDatabaseCommit)(DWORD);
    UINT  (WINAPI *MsiGetSummaryInformationW)(DWORD, LPCWSTR, UINT, DWORD *);
    UINT  (WINAPI *MsiSummaryInfoSetPropertyW)(DWORD, UINT, UINT, int, FILETIME *, LPCWSTR);
    UINT  (WINAPI *MsiSummaryInfoGetPropertyW)(DWORD, UINT, UINT *, int *, FILETIME *, LPWSTR, DWORD *);
    UINT  (WINAPI *MsiSummaryInfoGetPropertyCount)(DWORD, UINT *);
    UINT  (WINAPI *MsiSummaryInfoPersist)(DWORD);
    UINT  (WINAPI *MsiDatabaseOpenViewW)(DWORD, LPCWSTR, DWORD *);
    UINT  (WINAPI *MsiViewExecute)(DWORD, DWORD);
    UINT  (WINAPI *MsiViewFetch)(DWORD, DWORD *);
    UINT  (WINAPI *MsiViewClose)(DWORD);
    UINT  (WINAPI *MsiCloseHandle)(DWORD);
    int   (WINAPI *MsiDatabaseIsTablePersistentW)(DWORD, LPCWSTR);
    UINT  (WINAPI *MsiDatabaseExportW)(DWORD, LPCWSTR, LPCWSTR, LPCWSTR);
    UINT  (WINAPI *MsiDatabaseImportW)(DWORD, LPCWSTR, LPCWSTR);
    UINT  (WINAPI *MsiEnableUIPreview)(DWORD, DWORD *);
    UINT  (WINAPI *MsiPreviewDialogW)(DWORD, LPCWSTR);
    UINT  (WINAPI *MsiOpenPackageExW)(LPCWSTR, DWORD, DWORD *);
    DWORD (WINAPI *MsiGetActiveDatabase)(DWORD);
    UINT  (WINAPI *MsiGetPropertyW)(DWORD, LPCWSTR, LPWSTR, DWORD *);
    UINT  (WINAPI *MsiSetPropertyW)(DWORD, LPCWSTR, LPCWSTR);
    int   (WINAPI *MsiEvaluateConditionW)(DWORD, LPCWSTR);
    UINT  (WINAPI *MsiExtractPatchXMLDataW)(LPCWSTR, DWORD, LPWSTR, DWORD *);

    /* icu.dll (ALL __cdecl!) */
    void    *(__cdecl *ucnv_open)(const char *, P8_UErrorCode *);
    int32_t  (__cdecl *ucnv_toUChars)(void *, P8_UChar *, int32_t, const char *, int32_t, P8_UErrorCode *);
    int32_t  (__cdecl *ucnv_fromUChars)(void *, char *, int32_t, const P8_UChar *, int32_t, P8_UErrorCode *);
    void     (__cdecl *ucnv_close)(void *);
    void    *(__cdecl *ucol_open)(const char *, P8_UErrorCode *);
    int      (__cdecl *ucol_strcoll)(const void *, const P8_UChar *, int32_t, const P8_UChar *, int32_t);
    void     (__cdecl *ucol_close)(void *);
    void    *(__cdecl *ubrk_open)(int, const char *, const P8_UChar *, int32_t, P8_UErrorCode *);
    int32_t  (__cdecl *ubrk_first)(void *);
    int32_t  (__cdecl *ubrk_next)(void *);
    void     (__cdecl *ubrk_close)(void *);
    const void *(__cdecl *unorm2_getNFCInstance)(P8_UErrorCode *);
    int32_t  (__cdecl *unorm2_normalize)(const void *, const P8_UChar *, int32_t, P8_UChar *, int32_t, P8_UErrorCode *);
    void    *(__cdecl *uregex_open)(const P8_UChar *, int32_t, uint32_t, void *, P8_UErrorCode *);
    void     (__cdecl *uregex_setText)(void *, const P8_UChar *, int32_t, P8_UErrorCode *);
    signed char (__cdecl *uregex_find)(void *, int32_t, P8_UErrorCode *);
    void     (__cdecl *uregex_close)(void *);

    /* esent.dll */
    LONG (WINAPI *JetCreateInstanceW)(ULONG_PTR *, LPCWSTR);
    LONG (WINAPI *JetSetSystemParameterW)(ULONG_PTR *, ULONG_PTR, ULONG, ULONG_PTR, LPCWSTR);
    LONG (WINAPI *JetInit)(ULONG_PTR *);
    LONG (WINAPI *JetBeginSessionW)(ULONG_PTR, ULONG_PTR *, LPCWSTR, LPCWSTR);
    LONG (WINAPI *JetCreateDatabaseW)(ULONG_PTR, LPCWSTR, LPCWSTR, ULONG *, ULONG);
    LONG (WINAPI *JetCloseDatabase)(ULONG_PTR, ULONG, ULONG);
    LONG (WINAPI *JetBeginTransaction)(ULONG_PTR);
    LONG (WINAPI *JetCreateTableW)(ULONG_PTR, ULONG, LPCWSTR, ULONG, ULONG, ULONG_PTR *);
    LONG (WINAPI *JetCloseTable)(ULONG_PTR, ULONG_PTR);
    LONG (WINAPI *JetAddColumnW)(ULONG_PTR, ULONG_PTR, LPCWSTR, const P8_JET_COLUMNDEF *, const void *, ULONG, ULONG *);
    LONG (WINAPI *JetPrepareUpdate)(ULONG_PTR, ULONG_PTR, ULONG);
    LONG (WINAPI *JetSetColumn)(ULONG_PTR, ULONG_PTR, ULONG, const void *, ULONG, ULONG, const P8_JET_SETINFO *);
    LONG (WINAPI *JetUpdate)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG *);
    LONG (WINAPI *JetMove)(ULONG_PTR, ULONG_PTR, LONG, ULONG);
    LONG (WINAPI *JetRetrieveColumn)(ULONG_PTR, ULONG_PTR, ULONG, void *, ULONG, ULONG *, ULONG, P8_JET_RETINFO *);
    LONG (WINAPI *JetCommitTransaction)(ULONG_PTR, ULONG);
    LONG (WINAPI *JetRollback)(ULONG_PTR, ULONG);
    LONG (WINAPI *JetEndSession)(ULONG_PTR, ULONG);
    LONG (WINAPI *JetTerm)(ULONG_PTR);

    /* chakra.dll */
    UINT (WINAPI *JsCreateRuntime)(UINT, void *, void **);
    UINT (WINAPI *JsCreateContext)(void *, P8_JsRef *);
    UINT (WINAPI *JsSetCurrentContext)(P8_JsRef);
    UINT (WINAPI *JsRunScript)(LPCWSTR, P8_JsSourceContext, LPCWSTR, P8_JsRef *);
    UINT (WINAPI *JsConvertValueToString)(P8_JsRef, P8_JsRef *);
    UINT (WINAPI *JsStringToPointer)(P8_JsRef, LPCWSTR *, size_t *);
    UINT (WINAPI *JsGetAndClearException)(P8_JsRef *);
    UINT (WINAPI *JsDisposeRuntime)(void *);

    /* inetcomm.dll */
    HRESULT (WINAPI *MimeOleCreateMessage)(IUnknown *, void **);
    HRESULT (WINAPI *MimeOleCreatePropertySet)(IUnknown *, void **);
    HRESULT (WINAPI *MimeOleParseRfc822Address)(DWORD, DWORD, LPCSTR, P8_ADDRESSLIST *);
    HRESULT (WINAPI *MimeOleGetAllocator)(void **);

    /* msdrm.dll */
    HRESULT (WINAPI *DRMIsActivated)(DWORD, UINT, P8_DRM_ACTSERV_INFO *);
    HRESULT (WINAPI *DRMGetClientVersion)(P8_DRM_CLIENT_VERSION_INFO *);
    HRESULT (WINAPI *DRMCloseSession)(DWORD);

    /* atmlib.dll */
    BOOL (WINAPI *ATMProperlyLoaded)(void);
    WORD (WINAPI *ATMGetVersion)(void);

    /* dxtrans.dll */
    HRESULT (WINAPI *DxTransDllGetClassObject)(REFCLSID, REFIID, void **);
    HRESULT (WINAPI *DxTransDllCanUnloadNow)(void);

    /* rtutils.dll */
    DWORD (WINAPI *TraceRegisterExW)(LPCWSTR, DWORD);
    DWORD (WINAPI *TraceDeregisterW)(DWORD);

    /* winbrand.dll */
    LPWSTR (WINAPI *BrandingFormatString)(LPCWSTR);
    LPWSTR (WINAPI *BrandingFormatStringForEdition)(LPCWSTR, LPCWSTR, DWORD);
    int    (WINAPI *BrandingLoadString)(LPCWSTR, UINT, LPWSTR, int);

    /* ntprint.dll */
    DWORD  (WINAPI *PSetupThisPlatform)(void);
    HANDLE (WINAPI *PSetupCreatePrinterDeviceInfoList)(HWND);
    BOOL   (WINAPI *PSetupDestroyPrinterDeviceInfoList)(HANDLE);

    /* shell32.dll ordinals (exact Win11 26100 i386 pops verified!) */
    BOOL (WINAPI *OrdPathIsDirectoryW)(LPCWSTR);               /* #159 pop=4 */
    void (WINAPI *OrdPathRemoveArgsW)(LPWSTR);                 /* #251 pop=4 */
    BOOL (WINAPI *OrdGUIDFromStringA)(LPCSTR, GUID *);         /* #703 pop=8 */
    BOOL (WINAPI *OrdPathFindOnPathW)(LPWSTR, LPCWSTR *);      /* #145 pop=8 */
    HRESULT (WINAPI *OrdShellDllGetClassObject)(REFCLSID, REFIID, void **); /* #128 pop=12 */
} P8Api;

static P8Api g_api;

#define LOAD_FN(mod, dst, name) do { \
    if (mod) { \
        FARPROC _fp = GetProcAddress((mod), (name)); \
        memcpy(&(dst), &_fp, sizeof(dst)); \
    } \
} while (0)

static void init_api(void) {
    memset(&g_api, 0, sizeof(g_api));
    g_api.hApphelp  = LoadLibraryA("apphelp.dll");
    g_api.hAdvpack  = LoadLibraryA("advpack.dll");
    g_api.hSfc      = LoadLibraryA("sfc.dll");
    g_api.hImagehlp = LoadLibraryA("imagehlp.dll");
    g_api.hMsi      = LoadLibraryA("msi.dll");
    g_api.hIcu      = LoadLibraryA("icu.dll");
    g_api.hEsent    = LoadLibraryA("esent.dll");
    g_api.hChakra   = LoadLibraryA("chakra.dll");
    g_api.hInetcomm = LoadLibraryA("inetcomm.dll");
    g_api.hMsdrm    = LoadLibraryA("msdrm.dll");
    g_api.hAtmlib   = LoadLibraryA("atmlib.dll");
    g_api.hDxtrans  = LoadLibraryA("dxtrans.dll");
    g_api.hRtutils  = LoadLibraryA("rtutils.dll");
    g_api.hWinbrand = LoadLibraryA("winbrand.dll");
    g_api.hNtprint  = LoadLibraryA("ntprint.dll");
    g_api.hShell32  = LoadLibraryA("shell32.dll");

    /* apphelp */
    LOAD_FN(g_api.hApphelp, g_api.SdbOpenDatabase,          "SdbOpenDatabase");
    LOAD_FN(g_api.hApphelp, g_api.SdbCreateDatabase,        "SdbCreateDatabase");
    LOAD_FN(g_api.hApphelp, g_api.SdbCloseDatabase,         "SdbCloseDatabase");
    LOAD_FN(g_api.hApphelp, g_api.SdbCloseDatabaseWrite,    "SdbCloseDatabaseWrite");
    LOAD_FN(g_api.hApphelp, g_api.SdbGetFirstChild,         "SdbGetFirstChild");
    LOAD_FN(g_api.hApphelp, g_api.SdbGetNextChild,          "SdbGetNextChild");
    LOAD_FN(g_api.hApphelp, g_api.SdbGetTagFromTagID,       "SdbGetTagFromTagID");
    LOAD_FN(g_api.hApphelp, g_api.SdbGetTagDataSize,        "SdbGetTagDataSize");
    LOAD_FN(g_api.hApphelp, g_api.SdbFindFirstTag,          "SdbFindFirstTag");
    LOAD_FN(g_api.hApphelp, g_api.SdbReadDWORDTag,          "SdbReadDWORDTag");
    LOAD_FN(g_api.hApphelp, g_api.SdbReadStringTag,         "SdbReadStringTag");
    LOAD_FN(g_api.hApphelp, g_api.SdbBeginWriteListTag,     "SdbBeginWriteListTag");
    LOAD_FN(g_api.hApphelp, g_api.SdbEndWriteListTag,       "SdbEndWriteListTag");
    LOAD_FN(g_api.hApphelp, g_api.SdbWriteDWORDTag,         "SdbWriteDWORDTag");
    LOAD_FN(g_api.hApphelp, g_api.SdbWriteStringTag,        "SdbWriteStringTag");
    LOAD_FN(g_api.hApphelp, g_api.SdbMakeIndexKeyFromString,"SdbMakeIndexKeyFromString");
    LOAD_FN(g_api.hApphelp, g_api.SdbTagToString,           "SdbTagToString");

    /* advpack & sfc */
    LOAD_FN(g_api.hAdvpack, g_api.TranslateInfStringW,  "TranslateInfStringW");
    LOAD_FN(g_api.hAdvpack, g_api.RegInstallW,          "RegInstallW");
    LOAD_FN(g_api.hAdvpack, g_api.IsNTAdmin,            "IsNTAdmin");
    LOAD_FN(g_api.hAdvpack, g_api.OpenINFEngineW,       "OpenINFEngineW");
    LOAD_FN(g_api.hAdvpack, g_api.CloseINFEngine,       "CloseINFEngine");
    LOAD_FN(g_api.hAdvpack, g_api.NeedRebootInit,       "NeedRebootInit");
    LOAD_FN(g_api.hAdvpack, g_api.NeedReboot,           "NeedReboot");
    LOAD_FN(g_api.hAdvpack, g_api.GetVersionFromFileW,  "GetVersionFromFileW");
    LOAD_FN(g_api.hSfc,     g_api.SfcIsFileProtected,   "SfcIsFileProtected");
    LOAD_FN(g_api.hSfc,     g_api.SfcIsKeyProtected,    "SfcIsKeyProtected");

    /* imagehlp */
    LOAD_FN(g_api.hImagehlp, g_api.MapAndLoad,                 "MapAndLoad");
    LOAD_FN(g_api.hImagehlp, g_api.UnMapAndLoad,               "UnMapAndLoad");
    LOAD_FN(g_api.hImagehlp, g_api.CheckSumMappedFile,         "CheckSumMappedFile");
    LOAD_FN(g_api.hImagehlp, g_api.ImageEnumerateCertificates, "ImageEnumerateCertificates");
    LOAD_FN(g_api.hImagehlp, g_api.ImageGetCertificateHeader,  "ImageGetCertificateHeader");
    LOAD_FN(g_api.hImagehlp, g_api.GetImageUnusedHeaderBytes,  "GetImageUnusedHeaderBytes");

    /* msi */
    LOAD_FN(g_api.hMsi, g_api.MsiCreateRecord,                "MsiCreateRecord");
    LOAD_FN(g_api.hMsi, g_api.MsiRecordSetStringW,            "MsiRecordSetStringW");
    LOAD_FN(g_api.hMsi, g_api.MsiRecordGetStringW,            "MsiRecordGetStringW");
    LOAD_FN(g_api.hMsi, g_api.MsiRecordSetInteger,            "MsiRecordSetInteger");
    LOAD_FN(g_api.hMsi, g_api.MsiRecordGetInteger,            "MsiRecordGetInteger");
    LOAD_FN(g_api.hMsi, g_api.MsiRecordGetFieldCount,         "MsiRecordGetFieldCount");
    LOAD_FN(g_api.hMsi, g_api.MsiRecordIsNull,                "MsiRecordIsNull");
    LOAD_FN(g_api.hMsi, g_api.MsiRecordDataSize,              "MsiRecordDataSize");
    LOAD_FN(g_api.hMsi, g_api.MsiRecordClearData,             "MsiRecordClearData");
    LOAD_FN(g_api.hMsi, g_api.MsiOpenDatabaseW,               "MsiOpenDatabaseW");
    LOAD_FN(g_api.hMsi, g_api.MsiDatabaseCommit,              "MsiDatabaseCommit");
    LOAD_FN(g_api.hMsi, g_api.MsiGetSummaryInformationW,      "MsiGetSummaryInformationW");
    LOAD_FN(g_api.hMsi, g_api.MsiSummaryInfoSetPropertyW,     "MsiSummaryInfoSetPropertyW");
    LOAD_FN(g_api.hMsi, g_api.MsiSummaryInfoGetPropertyW,     "MsiSummaryInfoGetPropertyW");
    LOAD_FN(g_api.hMsi, g_api.MsiSummaryInfoGetPropertyCount, "MsiSummaryInfoGetPropertyCount");
    LOAD_FN(g_api.hMsi, g_api.MsiSummaryInfoPersist,          "MsiSummaryInfoPersist");
    LOAD_FN(g_api.hMsi, g_api.MsiDatabaseOpenViewW,           "MsiDatabaseOpenViewW");
    LOAD_FN(g_api.hMsi, g_api.MsiViewExecute,                 "MsiViewExecute");
    LOAD_FN(g_api.hMsi, g_api.MsiViewFetch,                   "MsiViewFetch");
    LOAD_FN(g_api.hMsi, g_api.MsiViewClose,                   "MsiViewClose");
    LOAD_FN(g_api.hMsi, g_api.MsiCloseHandle,                 "MsiCloseHandle");
    LOAD_FN(g_api.hMsi, g_api.MsiDatabaseIsTablePersistentW,  "MsiDatabaseIsTablePersistentW");
    LOAD_FN(g_api.hMsi, g_api.MsiDatabaseExportW,             "MsiDatabaseExportW");
    LOAD_FN(g_api.hMsi, g_api.MsiDatabaseImportW,             "MsiDatabaseImportW");
    LOAD_FN(g_api.hMsi, g_api.MsiEnableUIPreview,             "MsiEnableUIPreview");
    LOAD_FN(g_api.hMsi, g_api.MsiPreviewDialogW,              "MsiPreviewDialogW");
    LOAD_FN(g_api.hMsi, g_api.MsiOpenPackageExW,              "MsiOpenPackageExW");
    LOAD_FN(g_api.hMsi, g_api.MsiGetActiveDatabase,           "MsiGetActiveDatabase");
    LOAD_FN(g_api.hMsi, g_api.MsiGetPropertyW,                "MsiGetPropertyW");
    LOAD_FN(g_api.hMsi, g_api.MsiSetPropertyW,                "MsiSetPropertyW");
    LOAD_FN(g_api.hMsi, g_api.MsiEvaluateConditionW,          "MsiEvaluateConditionW");
    LOAD_FN(g_api.hMsi, g_api.MsiExtractPatchXMLDataW,        "MsiExtractPatchXMLDataW");

    /* icu */
    LOAD_FN(g_api.hIcu, g_api.ucnv_open,             "ucnv_open");
    LOAD_FN(g_api.hIcu, g_api.ucnv_toUChars,         "ucnv_toUChars");
    LOAD_FN(g_api.hIcu, g_api.ucnv_fromUChars,       "ucnv_fromUChars");
    LOAD_FN(g_api.hIcu, g_api.ucnv_close,            "ucnv_close");
    LOAD_FN(g_api.hIcu, g_api.ucol_open,             "ucol_open");
    LOAD_FN(g_api.hIcu, g_api.ucol_strcoll,          "ucol_strcoll");
    LOAD_FN(g_api.hIcu, g_api.ucol_close,            "ucol_close");
    LOAD_FN(g_api.hIcu, g_api.ubrk_open,             "ubrk_open");
    LOAD_FN(g_api.hIcu, g_api.ubrk_first,            "ubrk_first");
    LOAD_FN(g_api.hIcu, g_api.ubrk_next,             "ubrk_next");
    LOAD_FN(g_api.hIcu, g_api.ubrk_close,            "ubrk_close");
    LOAD_FN(g_api.hIcu, g_api.unorm2_getNFCInstance, "unorm2_getNFCInstance");
    LOAD_FN(g_api.hIcu, g_api.unorm2_normalize,      "unorm2_normalize");
    LOAD_FN(g_api.hIcu, g_api.uregex_open,           "uregex_open");
    LOAD_FN(g_api.hIcu, g_api.uregex_setText,        "uregex_setText");
    LOAD_FN(g_api.hIcu, g_api.uregex_find,           "uregex_find");
    LOAD_FN(g_api.hIcu, g_api.uregex_close,          "uregex_close");

    /* esent */
    LOAD_FN(g_api.hEsent, g_api.JetCreateInstanceW,     "JetCreateInstanceW");
    LOAD_FN(g_api.hEsent, g_api.JetSetSystemParameterW, "JetSetSystemParameterW");
    LOAD_FN(g_api.hEsent, g_api.JetInit,                "JetInit");
    LOAD_FN(g_api.hEsent, g_api.JetBeginSessionW,       "JetBeginSessionW");
    LOAD_FN(g_api.hEsent, g_api.JetCreateDatabaseW,     "JetCreateDatabaseW");
    LOAD_FN(g_api.hEsent, g_api.JetCloseDatabase,       "JetCloseDatabase");
    LOAD_FN(g_api.hEsent, g_api.JetBeginTransaction,    "JetBeginTransaction");
    LOAD_FN(g_api.hEsent, g_api.JetCreateTableW,        "JetCreateTableW");
    LOAD_FN(g_api.hEsent, g_api.JetCloseTable,          "JetCloseTable");
    LOAD_FN(g_api.hEsent, g_api.JetAddColumnW,          "JetAddColumnW");
    LOAD_FN(g_api.hEsent, g_api.JetPrepareUpdate,       "JetPrepareUpdate");
    LOAD_FN(g_api.hEsent, g_api.JetSetColumn,           "JetSetColumn");
    LOAD_FN(g_api.hEsent, g_api.JetUpdate,              "JetUpdate");
    LOAD_FN(g_api.hEsent, g_api.JetMove,                "JetMove");
    LOAD_FN(g_api.hEsent, g_api.JetRetrieveColumn,      "JetRetrieveColumn");
    LOAD_FN(g_api.hEsent, g_api.JetCommitTransaction,   "JetCommitTransaction");
    LOAD_FN(g_api.hEsent, g_api.JetRollback,            "JetRollback");
    LOAD_FN(g_api.hEsent, g_api.JetEndSession,          "JetEndSession");
    LOAD_FN(g_api.hEsent, g_api.JetTerm,                "JetTerm");

    /* chakra */
    LOAD_FN(g_api.hChakra, g_api.JsCreateRuntime,         "JsCreateRuntime");
    LOAD_FN(g_api.hChakra, g_api.JsCreateContext,         "JsCreateContext");
    LOAD_FN(g_api.hChakra, g_api.JsSetCurrentContext,     "JsSetCurrentContext");
    LOAD_FN(g_api.hChakra, g_api.JsRunScript,             "JsRunScript");
    LOAD_FN(g_api.hChakra, g_api.JsConvertValueToString,  "JsConvertValueToString");
    LOAD_FN(g_api.hChakra, g_api.JsStringToPointer,       "JsStringToPointer");
    LOAD_FN(g_api.hChakra, g_api.JsGetAndClearException,  "JsGetAndClearException");
    LOAD_FN(g_api.hChakra, g_api.JsDisposeRuntime,        "JsDisposeRuntime");

    /* inetcomm, msdrm, atmlib, dxtrans, rtutils, winbrand, ntprint */
    LOAD_FN(g_api.hInetcomm, g_api.MimeOleCreateMessage,          "MimeOleCreateMessage");
    LOAD_FN(g_api.hInetcomm, g_api.MimeOleCreatePropertySet,      "MimeOleCreatePropertySet");
    LOAD_FN(g_api.hInetcomm, g_api.MimeOleParseRfc822Address,     "MimeOleParseRfc822Address");
    LOAD_FN(g_api.hInetcomm, g_api.MimeOleGetAllocator,           "MimeOleGetAllocator");
    LOAD_FN(g_api.hMsdrm,    g_api.DRMIsActivated,                "DRMIsActivated");
    LOAD_FN(g_api.hMsdrm,    g_api.DRMGetClientVersion,           "DRMGetClientVersion");
    LOAD_FN(g_api.hMsdrm,    g_api.DRMCloseSession,               "DRMCloseSession");
    LOAD_FN(g_api.hAtmlib,   g_api.ATMProperlyLoaded,             "ATMProperlyLoaded");
    LOAD_FN(g_api.hAtmlib,   g_api.ATMGetVersion,                 "ATMGetVersion");
    LOAD_FN(g_api.hDxtrans,  g_api.DxTransDllGetClassObject,      "DllGetClassObject");
    LOAD_FN(g_api.hDxtrans,  g_api.DxTransDllCanUnloadNow,        "DllCanUnloadNow");
    LOAD_FN(g_api.hRtutils,  g_api.TraceRegisterExW,              "TraceRegisterExW");
    LOAD_FN(g_api.hRtutils,  g_api.TraceDeregisterW,              "TraceDeregisterW");
    LOAD_FN(g_api.hWinbrand, g_api.BrandingFormatString,          "BrandingFormatString");
    LOAD_FN(g_api.hWinbrand, g_api.BrandingFormatStringForEdition,"BrandingFormatStringForEdition");
    LOAD_FN(g_api.hWinbrand, g_api.BrandingLoadString,            "BrandingLoadString");
    LOAD_FN(g_api.hNtprint,  g_api.PSetupThisPlatform,            "PSetupThisPlatform");
    LOAD_FN(g_api.hNtprint,  g_api.PSetupCreatePrinterDeviceInfoList,  "PSetupCreatePrinterDeviceInfoList");
    LOAD_FN(g_api.hNtprint,  g_api.PSetupDestroyPrinterDeviceInfoList, "PSetupDestroyPrinterDeviceInfoList");

    /* shell32 ordinals */
    LOAD_FN(g_api.hShell32, g_api.OrdPathIsDirectoryW,      MAKEINTRESOURCEA(159));
    LOAD_FN(g_api.hShell32, g_api.OrdPathRemoveArgsW,       MAKEINTRESOURCEA(251));
    LOAD_FN(g_api.hShell32, g_api.OrdGUIDFromStringA,       MAKEINTRESOURCEA(703));
    LOAD_FN(g_api.hShell32, g_api.OrdPathFindOnPathW,       MAKEINTRESOURCEA(145));
    LOAD_FN(g_api.hShell32, g_api.OrdShellDllGetClassObject,MAKEINTRESOURCEA(128));
}

/* ============================================================================
 * Static Deterministic Seed Blobs for Stage 3A (NEVER runtime-generated!)
 * ============================================================================ */

/* Minimal valid SDB v3.0 blob: header(12) + TAG_DATABASE(0x7001, sz=32):
 *   TAG_SIZE(0x4001)=0x12345678, TAG_MATCH_MODE(0x3001)=1, TAG_DATABASE_ID(0x9007, 16B) */
static const uint8_t kSeedSdb[] = {
    3,0,0,0, 0,0,0,0, 's','d','b','f',
    0x01,0x70, 32,0,0,0,
      0x01,0x40, 0x78,0x56,0x34,0x12,
      0x01,0x30, 0x01,0x00,
      0x07,0x90, 16,0,0,0,
        0x11,0x22,0x33,0x44, 0x55,0x66,0x77,0x88,
        0x99,0xAA,0xBB,0xCC, 0xDD,0xEE,0xFF,0x01
};

/* Minimal valid PE32 image (512B: DOS header + PE\0\0 + COFF + Optional32 + 1 section) */
static const uint8_t kSeedPe[512] = {
    /* DOS header (0x00..0x3F): MZ + e_lfanew = 0x80 */
    'M','Z', 0x90,0x00, 0x03,0x00, 0,0, 0x04,0, 0,0, 0xFF,0xFF, 0,0,
    0xB8,0, 0,0, 0,0, 0,0, 0x40,0, 0,0, 0,0, 0,0,
    0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
    0x80,0x00,0x00,0x00,
    /* 0x40..0x7F padding */
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
    /* 0x80: PE signature + COFF header (24B) */
    'P','E',0,0,
    0x4C,0x01, /* Machine = i386 */
    0x01,0x00, /* NumberOfSections = 1 */
    0x00,0x00,0x00,0x00, /* TimeDateStamp */
    0,0,0,0, 0,0,0,0,
    0xE0,0x00, /* SizeOfOptionalHeader = 224 */
    0x02,0x01, /* Characteristics = EXECUTABLE_IMAGE | 32BIT_MACHINE */
    /* 0x98: OptionalHeader32 (224B = 0xE0, ends at 0x178) */
    0x0B,0x01, /* Magic = PE32 */
    14, 0,
    0x00,0x02,0,0, /* SizeOfCode */
    0,0,0,0, 0,0,0,0,
    0x00,0x10,0,0, /* AddressOfEntryPoint */
    0x00,0x10,0,0, /* BaseOfCode */
    0x00,0x20,0,0, /* BaseOfData */
    0x00,0x00,0x40,0x00, /* ImageBase = 0x00400000 */
    0x00,0x10,0,0, /* SectionAlignment = 0x1000 */
    0x00,0x02,0,0, /* FileAlignment = 0x200 */
    6,0, 0,0, 0,0, 0,0, 6,0, 0,0, 0,0,0,0,
    0x00,0x20,0,0, /* SizeOfImage = 0x2000 */
    0x00,0x02,0,0, /* SizeOfHeaders = 0x200 */
    0,0,0,0,       /* CheckSum */
    3,0, 0,0,      /* Subsystem = CUI */
    0,0,0x10,0, 0,0x10,0,0, 0,0,0x10,0, 0,0x10,0,0,
    0,0,0,0,
    16,0,0,0,      /* NumberOfRvaAndSizes = 16 */
    /* DataDirectories (16 * 8 = 128B, all zeros: 0xF8..0x177) */
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
    /* 0x178: Section Header ".text" (40B, ends at 0x1A0) */
    '.','t','e','x','t',0,0,0,
    0x00,0x01,0,0, /* VirtualSize */
    0x00,0x10,0,0, /* VirtualAddress */
    0x00,0x00,0,0, /* SizeOfRawData */
    0x00,0x02,0,0, /* PointerToRawData */
    0,0,0,0, 0,0,0,0, 0,0, 0,0,
    0x20,0x00,0x00,0x60 /* Characteristics = CODE|EXECUTE|READ */
};

static const char kSeedInf[] =
    "[Version]\r\nSignature=\"$Windows NT$\"\r\n"
    "[DefaultInstall]\r\n"
    "[Strings]\r\nAppTitle=\"TitaniaSeed\"\r\nGreeting=\"Hello %AppTitle%\"\r\n";

static const uint8_t kSeedUtf8[] = "Hello \xC3\xA9\xE2\x82\xAC\xF0\x9F\x98\x80 1234";
static const P8_UChar kSeedUtf16[] = { 'C','a','f','e', 0x0301, ' ', '1','2','3',' ', 0x00E9, '!' };
static const char kSeedRegexAscii[] = "[a-z]+[0-9]{1,3}";
static const char kSeedJs[] = "var x = 2 + 3 * 4; 'r=' + (x + 1);";
static const char kSeedRfc822[] = "\"Alice\" <alice@example.com>, bob@example.org";

/* ============================================================================
 * POOL 1: app_msi (apphelp, advpack/sfc, imagehlp, msi_ext, msi_package)
 * ============================================================================ */

static void app_msi_stage1(sf_config_t *cfg) {
    const char *P = "app_msi";
    uint32_t step = 0;

    /* 1. apphelp boundary sweeps */
    if (g_api.SdbOpenDatabase && g_api.SdbCloseDatabase && g_api.SdbGetFirstChild &&
        g_api.SdbGetTagFromTagID && g_api.SdbReadDWORDTag) {
        WCHAR sdb_path[MAX_PATH];
        _snwprintf(sdb_path, MAX_PATH, L"%ls\\s1_seed.sdb", g_tmp_root);
        write_file_w(sdb_path, kSeedSdb, (DWORD)sizeof(kSeedSdb));

        static const LPCWSTR kBadPaths[3] = { NULL, L"", L"Z:\\no_such_1440_sdb\\x.sdb" };
        for (int i = 0; i < 3; i++) {
            volatile DWORD seh = 0;
            volatile int opened = 0;
            sf_gle_arm();
            SF_TRY {
                P8_PDB p = g_api.SdbOpenDatabase(kBadPaths[i], 0);
                if (p) { opened = 1; g_api.SdbCloseDatabase(p); }
            } SF_CATCH(seh) {
            } SF_TRY_END;
            sf_log_step(cfg, P, 0, step++, "sdb_open_bad", opened, seh ? 0 : sf_gle_read(),
                        "i=%d,seh=0x%08lx", i, (unsigned long)seh);
        }

        /* Bad path type + NULL handle reads under SF_TRY */
        {
            volatile DWORD seh = 0;
            volatile int opened = 0;
            sf_gle_arm();
            SF_TRY {
                P8_PDB p = g_api.SdbOpenDatabase(sdb_path, 99u);
                if (p) { opened = 1; g_api.SdbCloseDatabase(p); }
            } SF_CATCH(seh) {
            } SF_TRY_END;
            sf_log_step(cfg, P, 0, step++, "sdb_open_badtype", opened, seh ? 0 : sf_gle_read(),
                        "seh=0x%08lx", (unsigned long)seh);
        }
        {
            volatile DWORD seh = 0;
            volatile DWORD r1 = 0, r2 = 0, r3 = 0;
            SF_TRY {
                r1 = g_api.SdbGetFirstChild(NULL, 0);
                r2 = g_api.SdbGetTagFromTagID(NULL, 0);
                r3 = g_api.SdbReadDWORDTag(NULL, 0, 0xCAFEu);
            } SF_CATCH(seh) {
            } SF_TRY_END;
            sf_log_step(cfg, P, 0, step++, "sdb_null_reads", (int64_t)r1, 0,
                        "t=0x%lx,dw=0x%lx,seh=0x%08lx",
                        (unsigned long)r2, (unsigned long)r3, (unsigned long)seh);
        }

        /* Valid SDB open + walk + tag queries */
        {
            volatile DWORD seh = 0;
            volatile DWORD dw = 0, sz = 0;
            volatile WORD tag_db = 0, tag_sz = 0;
            volatile int ok = 0;
            SF_TRY {
                P8_PDB p = g_api.SdbOpenDatabase(sdb_path, 0);
                if (p) {
                    ok = 1;
                    P8_TAGID db = g_api.SdbGetFirstChild(p, 0);
                    tag_db = g_api.SdbGetTagFromTagID(p, db);
                    P8_TAGID ch = g_api.SdbGetFirstChild(p, db);
                    tag_sz = g_api.SdbGetTagFromTagID(p, ch);
                    dw = g_api.SdbReadDWORDTag(p, ch, 0);
                    if (g_api.SdbGetTagDataSize) sz = g_api.SdbGetTagDataSize(p, ch);
                    g_api.SdbCloseDatabase(p);
                }
            } SF_CATCH(seh) {
            } SF_TRY_END;
            sf_log_step(cfg, P, 0, step++, "sdb_open_valid", ok, 0,
                        "db=0x%x,ch=0x%x,dw=0x%lx,sz=%lu,seh=0x%08lx",
                        (unsigned)tag_db, (unsigned)tag_sz, (unsigned long)dw,
                        (unsigned long)sz, (unsigned long)seh);
        }

        /* SdbTagToString & SdbMakeIndexKeyFromString */
        if (g_api.SdbTagToString && g_api.SdbMakeIndexKeyFromString) {
            volatile DWORD seh = 0;
            volatile uint64_t h_str = 0, key = 0;
            SF_TRY {
                LPCWSTR s = g_api.SdbTagToString(0x7001u);
                if (s) h_str = sf_hash_bytes(s, wcslen(s) * sizeof(WCHAR));
                key = g_api.SdbMakeIndexKeyFromString(L"SampleApp.exe");
            } SF_CATCH(seh) {
            } SF_TRY_END;
            sf_log_step(cfg, P, 0, step++, "sdb_tag_key", (int64_t)(h_str != 0), 0,
                        "h=%016llx,k=%016llx,seh=0x%08lx",
                        (unsigned long long)h_str, (unsigned long long)key, (unsigned long)seh);
        } else {
            sf_log_step(cfg, P, 0, step++, "sdb_tag_key", 0, 0, "skip=1");
        }
    } else {
        for (int i = 0; i < 7; i++)
            sf_log_step(cfg, P, 0, step++, "sdb_skip", 0, 0, "skip=1");
    }

    /* 2. advpack & sfc safe non-destructive probes */
    {
        WCHAR inf_path[MAX_PATH];
        _snwprintf(inf_path, MAX_PATH, L"%ls\\s1_seed.inf", g_tmp_root);
        write_file_w(inf_path, kSeedInf, (DWORD)(sizeof(kSeedInf) - 1));

        if (g_api.IsNTAdmin) {
            volatile DWORD seh = 0;
            volatile BOOL adm = FALSE;
            SF_TRY { adm = g_api.IsNTAdmin(0, NULL); } SF_CATCH(seh) {} SF_TRY_END;
            /* Log validity (0/1) rather than host admin elevation difference */
            sf_log_step(cfg, P, 0, step++, "adv_isntadmin", (adm == 0 || adm == 1) ? 1 : -1, 0,
                        "seh=0x%08lx", (unsigned long)seh);
        } else {
            sf_log_step(cfg, P, 0, step++, "adv_isntadmin", 0, 0, "skip=1");
        }

        if (g_api.NeedRebootInit && g_api.NeedReboot) {
            DWORD tok = g_api.NeedRebootInit();
            BOOL rb = g_api.NeedReboot(tok);
            sf_log_step(cfg, P, 0, step++, "adv_reboot", (int64_t)rb, 0, "ok=1");
        } else {
            sf_log_step(cfg, P, 0, step++, "adv_reboot", 0, 0, "skip=1");
        }

        if (g_api.TranslateInfStringW) {
            WCHAR out[128];
            DWORD req = 0;
            memset(out, 0, sizeof(out));
            volatile DWORD seh = 0;
            volatile LONG hr_bad = 0, hr_ok = 0;
            SF_TRY {
                hr_bad = g_api.TranslateInfStringW(NULL, NULL, L"Strings", L"Greeting", out, 128, &req, NULL);
                req = 0;
                hr_ok = g_api.TranslateInfStringW(inf_path, NULL, L"Strings", L"Greeting", out, 128, &req, NULL);
            } SF_CATCH(seh) {} SF_TRY_END;
            uint64_t h = (hr_ok == S_OK) ? sf_hash_bytes(out, wcslen(out) * sizeof(WCHAR)) : 0;
            sf_log_step(cfg, P, 0, step++, "adv_translate_inf", (int64_t)hr_ok, 0,
                        "bad=0x%lx,req=%lu,h=%016llx,seh=0x%08lx",
                        (unsigned long)hr_bad, (unsigned long)req,
                        (unsigned long long)h, (unsigned long)seh);
        } else {
            sf_log_step(cfg, P, 0, step++, "adv_translate_inf", 0, 0, "skip=1");
        }

        if (g_api.RegInstallW) {
            volatile DWORD seh = 0;
            volatile LONG hr = 0;
            /* Safe non-destructive probe: NULL module + nonexistent section */
            SF_TRY { hr = g_api.RegInstallW(NULL, L"NonExistentFuzzSec_1440", NULL); }
            SF_CATCH(seh) {} SF_TRY_END;
            sf_log_step(cfg, P, 0, step++, "adv_reginstall_bad", (int64_t)hr, 0,
                        "seh=0x%08lx", (unsigned long)seh);
        } else {
            sf_log_step(cfg, P, 0, step++, "adv_reginstall_bad", 0, 0, "skip=1");
        }

        if (g_api.OpenINFEngineW && g_api.CloseINFEngine) {
            void *hinf = NULL;
            volatile DWORD seh = 0;
            volatile LONG hr1 = 0, hr2 = 0;
            SF_TRY {
                hr1 = g_api.OpenINFEngineW(inf_path, NULL, 0, &hinf, NULL);
                if (hr1 == S_OK && hinf) hr2 = g_api.CloseINFEngine(hinf);
            } SF_CATCH(seh) {} SF_TRY_END;
            sf_log_step(cfg, P, 0, step++, "adv_inf_engine", (int64_t)hr1, 0,
                        "cls=0x%lx,seh=0x%08lx", (unsigned long)hr2, (unsigned long)seh);
        } else {
            sf_log_step(cfg, P, 0, step++, "adv_inf_engine", 0, 0, "skip=1");
        }

        if (g_api.GetVersionFromFileW) {
            DWORD ms = 0, ls = 0;
            volatile DWORD seh = 0;
            volatile LONG hr = 0;
            SF_TRY { hr = g_api.GetVersionFromFileW(L"Z:\\no_such_1440\\x.dll", &ms, &ls, TRUE); }
            SF_CATCH(seh) {} SF_TRY_END;
            sf_log_step(cfg, P, 0, step++, "adv_filever_bad", (int64_t)hr, 0,
                        "seh=0x%08lx", (unsigned long)seh);
        } else {
            sf_log_step(cfg, P, 0, step++, "adv_filever_bad", 0, 0, "skip=1");
        }

        if (g_api.SfcIsFileProtected && g_api.SfcIsKeyProtected) {
            volatile DWORD seh = 0;
            volatile BOOL f1 = FALSE, f2 = FALSE, k1 = FALSE;
            SF_TRY {
                f1 = g_api.SfcIsFileProtected(NULL, NULL);
                f2 = g_api.SfcIsFileProtected(NULL, inf_path);
                k1 = g_api.SfcIsKeyProtected(HKEY_LOCAL_MACHINE, L"SOFTWARE\\TitaniaFuzzNoSuch_1440", 0);
            } SF_CATCH(seh) {} SF_TRY_END;
            sf_log_step(cfg, P, 0, step++, "sfc_protected", (int64_t)((f1 ? 1 : 0) | (f2 ? 2 : 0) | (k1 ? 4 : 0)),
                        0, "seh=0x%08lx", (unsigned long)seh);
        } else {
            sf_log_step(cfg, P, 0, step++, "sfc_protected", 0, 0, "skip=1");
        }
    }

    /* 3. imagehlp boundary sweeps */
    if (g_api.CheckSumMappedFile && g_api.MapAndLoad && g_api.UnMapAndLoad &&
        g_api.ImageEnumerateCertificates && g_api.ImageGetCertificateHeader) {
        char pe_path[MAX_PATH + 64];
        snprintf(pe_path, sizeof(pe_path), "%s\\s1_seed.exe", g_tmp_root_a);
        write_file_a(pe_path, kSeedPe, (DWORD)sizeof(kSeedPe));

        DWORD hsum = 0, csum = 0;
        void *nt = g_api.CheckSumMappedFile((void *)kSeedPe, (DWORD)sizeof(kSeedPe), &hsum, &csum);
        sf_log_step(cfg, P, 0, step++, "imghlp_checksum", nt ? 1 : 0, 0,
                    "hsum=0x%lx,csum=0x%lx", (unsigned long)hsum, (unsigned long)csum);

        P8_LOADED_IMAGE li;
        memset(&li, 0, sizeof(li));
        BOOL ml_bad = g_api.MapAndLoad("Z:\\no_such_1440\\missing.exe", NULL, &li, FALSE, TRUE);
        sf_log_step(cfg, P, 0, step++, "imghlp_map_bad", ml_bad ? 1 : 0, 0, "ok=1");

        memset(&li, 0, sizeof(li));
        BOOL ml_ok = g_api.MapAndLoad(pe_path, NULL, &li, FALSE, TRUE);
        DWORD unused_sz = 0, unused_off = 0;
        ULONG nsec = 0;
        if (ml_ok) {
            nsec = li.NumberOfSections;
            if (g_api.GetImageUnusedHeaderBytes)
                unused_off = g_api.GetImageUnusedHeaderBytes(&li, &unused_sz);
            g_api.UnMapAndLoad(&li);
        }
        sf_log_step(cfg, P, 0, step++, "imghlp_map_ok", ml_ok ? 1 : 0, 0,
                    "nsec=%lu,uoff=%lu,usz=%lu",
                    (unsigned long)nsec,
                    (unsigned long)unused_off, (unsigned long)unused_sz);

        HANDLE hf = CreateFileA(pe_path, GENERIC_READ, FILE_SHARE_READ, NULL,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD cnt = 99;
        BOOL ec1 = g_api.ImageEnumerateCertificates(INVALID_HANDLE_VALUE, 0xFFFF, &cnt, NULL, 0);
        cnt = 99;
        BOOL ec2 = (hf != INVALID_HANDLE_VALUE)
            ? g_api.ImageEnumerateCertificates(hf, 0xFFFF, &cnt, NULL, 0) : FALSE;
        P8_WIN_CERTIFICATE wc;
        memset(&wc, 0, sizeof(wc));
        BOOL gc = (hf != INVALID_HANDLE_VALUE)
            ? g_api.ImageGetCertificateHeader(hf, 0, &wc) : FALSE;
        if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
        sf_log_step(cfg, P, 0, step++, "imghlp_certs", (int64_t)((ec1 ? 1 : 0) | (ec2 ? 2 : 0) | (gc ? 4 : 0)),
                    0, "cnt=%lu", (unsigned long)cnt);
    } else {
        for (int i = 0; i < 4; i++)
            sf_log_step(cfg, P, 0, step++, "imghlp_skip", 0, 0, "skip=1");
    }

    /* 4. msi boundary sweeps (records, db, views, summary info, export/import, preview, package) */
    if (g_api.MsiCreateRecord && g_api.MsiOpenDatabaseW && g_api.MsiCloseHandle &&
        g_api.MsiGetSummaryInformationW && g_api.MsiDatabaseOpenViewW) {
        DWORD rec = g_api.MsiCreateRecord(3);
        UINT fc = rec ? g_api.MsiRecordGetFieldCount(rec) : 0;
        UINT r_si = g_api.MsiRecordSetInteger(rec, 1, 1440);
        int  v_i  = g_api.MsiRecordGetInteger(rec, 1);
        UINT r_ss = g_api.MsiRecordSetStringW(rec, 2, L"AlphaVal");
        WCHAR buf[64] = {0};
        DWORD blen = 64;
        UINT r_gs = g_api.MsiRecordGetStringW(rec, 2, buf, &blen);
        BOOL is_n3 = g_api.MsiRecordIsNull(rec, 3);
        UINT ds2 = g_api.MsiRecordDataSize(rec, 2);
        UINT r_cl = g_api.MsiRecordClearData(rec);
        BOOL is_n1_after = g_api.MsiRecordIsNull(rec, 1);
        UINT r_cls = g_api.MsiCloseHandle(rec);
        UINT r_dbl = g_api.MsiCloseHandle(rec);
        sf_log_step(cfg, P, 0, step++, "msi_rec_ops", (int64_t)(rec != 0), 0,
                    "fc=%u,si=%u,vi=%d,ss=%u,gs=%u,bl=%lu,n3=%d,ds=%u,cl=%u,na=%d,c1=%u,c2=%u",
                    fc, r_si, v_i, r_ss, r_gs, (unsigned long)blen, is_n3 ? 1 : 0,
                    ds2, r_cl, is_n1_after ? 1 : 0, r_cls, r_dbl);

        WCHAR db_path[MAX_PATH];
        _snwprintf(db_path, MAX_PATH, L"%ls\\s1_test.msi", g_tmp_root);
        DWORD hdb = 0;
        /* MSIDBOPEN_CREATEDIRECT = (LPCWSTR)4 */
        UINT r_db = g_api.MsiOpenDatabaseW(db_path, (LPCWSTR)(uintptr_t)4, &hdb);
        DWORD hsum = 0;
        UINT r_sum = 0, r_sp = 0, r_gp = 0, r_pc = 0, r_per = 0, pcnt = 0, pt = 0;
        WCHAR sbuf[64] = {0};
        DWORD slen = 64;
        if (r_db == ERROR_SUCCESS && hdb) {
            r_sum = g_api.MsiGetSummaryInformationW(hdb, NULL, 8, &hsum);
            if (r_sum == ERROR_SUCCESS && hsum) {
                /* PID_TITLE=2 (VT_LPSTR=30), PID_PAGECOUNT=14 (VT_I4=3) */
                r_sp = g_api.MsiSummaryInfoSetPropertyW(hsum, 2, 30, 0, NULL, L"FuzzPkg");
                g_api.MsiSummaryInfoSetPropertyW(hsum, 14, 3, 200, NULL, NULL);
                r_gp = g_api.MsiSummaryInfoGetPropertyW(hsum, 2, &pt, NULL, NULL, sbuf, &slen);
                r_pc = g_api.MsiSummaryInfoGetPropertyCount(hsum, &pcnt);
                r_per = g_api.MsiSummaryInfoPersist(hsum);
                g_api.MsiCloseHandle(hsum);
            }
        }
        sf_log_step(cfg, P, 0, step++, "msi_summary", (int64_t)r_db, 0,
                    "sum=%u,sp=%u,gp=%u,pt=%u,pc=%u,cnt=%u,per=%u,h=%016llx",
                    r_sum, r_sp, r_gp, pt, r_pc, pcnt, r_per,
                    (unsigned long long)sf_hash_bytes(sbuf, (r_gp == ERROR_SUCCESS && slen <= 64) ? (size_t)slen * sizeof(WCHAR) : 0));

        /* View SQL + Export/Import + OpenPackageEx + ExtractPatchXML (omit headless MsiEnableUIPreview/PreviewDialogW!) */
        volatile UINT r_cr = 1, r_ins = 1, r_sel = 1;
        volatile UINT r_exp = 1, r_imp = 1;
        volatile DWORD seh_v = 0, seh_io = 0;
        volatile int is_pers = -1, fetched = 0;
        if (r_db == ERROR_SUCCESS && hdb) {
            volatile DWORD hv_open = 0, hr_open = 0;
            SF_TRY {
                DWORD hv = 0;
                r_cr = g_api.MsiDatabaseOpenViewW(hdb,
                    L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)", &hv);
                hv_open = hv;
                if (r_cr == ERROR_SUCCESS && hv) {
                    r_cr = g_api.MsiViewExecute(hv, 0);
                    g_api.MsiViewClose(hv);
                    g_api.MsiCloseHandle(hv);
                    hv_open = 0;
                }
                hv = 0;
                r_ins = g_api.MsiDatabaseOpenViewW(hdb,
                    L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductName', 'TitaniaFuzz')", &hv);
                hv_open = hv;
                if (r_ins == ERROR_SUCCESS && hv) {
                    r_ins = g_api.MsiViewExecute(hv, 0);
                    g_api.MsiViewClose(hv);
                    g_api.MsiCloseHandle(hv);
                    hv_open = 0;
                }
                hv = 0;
                r_sel = g_api.MsiDatabaseOpenViewW(hdb, L"SELECT `Property`, `Value` FROM `Property`", &hv);
                hv_open = hv;
                if (r_sel == ERROR_SUCCESS && hv) {
                    if (g_api.MsiViewExecute(hv, 0) == ERROR_SUCCESS) {
                        DWORD hr = 0;
                        if (g_api.MsiViewFetch(hv, &hr) == ERROR_SUCCESS && hr) {
                            hr_open = hr;
                            fetched = 1;
                            g_api.MsiCloseHandle(hr);
                            hr_open = 0;
                        }
                    }
                    g_api.MsiViewClose(hv);
                    g_api.MsiCloseHandle(hv);
                    hv_open = 0;
                }
                if (g_api.MsiDatabaseIsTablePersistentW)
                    is_pers = g_api.MsiDatabaseIsTablePersistentW(hdb, L"Property");
            } SF_CATCH(seh_v) {} SF_TRY_END;
            if (hr_open) { g_api.MsiCloseHandle(hr_open); hr_open = 0; }
            if (hv_open) { g_api.MsiViewClose(hv_open); g_api.MsiCloseHandle(hv_open); hv_open = 0; }

            WCHAR idt_path[MAX_PATH], imp_db_path[MAX_PATH];
            _snwprintf(idt_path, MAX_PATH, L"%ls\\Property.idt", g_tmp_root);
            _snwprintf(imp_db_path, MAX_PATH, L"%ls\\s1_imp.msi", g_tmp_root);
            volatile DWORD hdb_imp = 0;
            SF_TRY {
                if (g_api.MsiDatabaseExportW)
                    r_exp = g_api.MsiDatabaseExportW(hdb, L"Property", g_tmp_root, L"Property.idt");
                if (g_api.MsiDatabaseImportW && r_exp == ERROR_SUCCESS) {
                    DWORD lhimp = 0;
                    if (g_api.MsiOpenDatabaseW(imp_db_path, (LPCWSTR)(uintptr_t)4, &lhimp) == ERROR_SUCCESS && lhimp) {
                        hdb_imp = lhimp;
                        r_imp = g_api.MsiDatabaseImportW(lhimp, g_tmp_root, L"Property.idt");
                    }
                }
            } SF_CATCH(seh_io) {} SF_TRY_END;
            if (hdb_imp) { g_api.MsiCloseHandle(hdb_imp); hdb_imp = 0; }
            DeleteFileW(idt_path);
            DeleteFileW(imp_db_path);

            volatile DWORD seh_cl = 0;
            SF_TRY {
                g_api.MsiDatabaseCommit(hdb);
                g_api.MsiCloseHandle(hdb);
            } SF_CATCH(seh_cl) {} SF_TRY_END;
            if (seh_cl && !seh_v) seh_v = seh_cl;
            hdb = 0;
        }
        sf_log_step(cfg, P, 0, step++, "msi_view_ext", (int64_t)r_sel, 0,
                    "cr=%u,ins=%u,f=%d,p=%d,exp=%u,imp=%u,seh=%08lx/%08lx",
                    (unsigned)r_cr, (unsigned)r_ins, (int)fetched, (int)is_pers,
                    (unsigned)r_exp, (unsigned)r_imp,
                    (unsigned long)seh_v, (unsigned long)seh_io);

        /* Package open + Property + EvaluateCondition + ExtractPatchXMLDataW (suppress UI on headless CI) */
        if (g_api.MsiOpenPackageExW && g_api.MsiGetPropertyW &&
            g_api.MsiSetPropertyW && g_api.MsiEvaluateConditionW) {
            typedef UINT (WINAPI *fn_setui)(UINT, HWND *);
            fn_setui pSetUI = g_api.hMsi ? (fn_setui)(void *)GetProcAddress(g_api.hMsi, "MsiSetInternalUI") : NULL;
            if (pSetUI) pSetUI(2u /* INSTALLUILEVEL_NONE */, NULL);
            volatile DWORD hpkg = 0;
            volatile UINT r_op = 1, r_sp2 = 0, r_gp2 = 0;
            volatile int cond1 = -1, cond2 = -1, has_adb = 0;
            volatile DWORD seh_pkg = 0;
            WCHAR pval[64] = {0};
            volatile DWORD plen_out = 0;
            SF_TRY {
                DWORD lhpkg = 0;
                /* MSIOPENPACKAGEFLAGS_IGNOREMACHINESTATE = 1 */
                r_op = g_api.MsiOpenPackageExW(db_path, 1u, &lhpkg);
                hpkg = lhpkg;
                if (r_op == ERROR_SUCCESS && lhpkg) {
                    if (g_api.MsiGetActiveDatabase) {
                        DWORD adb = g_api.MsiGetActiveDatabase(lhpkg);
                        if (adb) { has_adb = 1; g_api.MsiCloseHandle(adb); }
                    }
                    r_sp2 = g_api.MsiSetPropertyW(lhpkg, L"FUZZKEY", L"42");
                    DWORD lplen = 64;
                    r_gp2 = g_api.MsiGetPropertyW(lhpkg, L"FUZZKEY", pval, &lplen);
                    plen_out = lplen;
                    cond1 = g_api.MsiEvaluateConditionW(lhpkg, L"FUZZKEY = \"42\"");
                    cond2 = g_api.MsiEvaluateConditionW(lhpkg, L"FUZZKEY = \"99\"");
                }
            } SF_CATCH(seh_pkg) {} SF_TRY_END;
            if (hpkg) { g_api.MsiCloseHandle(hpkg); hpkg = 0; }
            UINT r_xp = 0;
            if (g_api.MsiExtractPatchXMLDataW) {
                DWORD xc = 0;
                r_xp = g_api.MsiExtractPatchXMLDataW(L"Z:\\no_such_1440\\x.msp", 0, NULL, &xc);
            }
            sf_log_step(cfg, P, 0, step++, "msi_pkg_ops", (int64_t)r_op, 0,
                        "adb=%d,sp=%u,gp=%u,c1=%d,c2=%d,xp=%u,seh=%08lx,h=%016llx",
                        (int)has_adb, (unsigned)r_sp2, (unsigned)r_gp2, (int)cond1, (int)cond2, r_xp,
                        (unsigned long)seh_pkg,
                        (unsigned long long)sf_hash_bytes(pval, (r_gp2 == ERROR_SUCCESS && plen_out <= 64) ? (size_t)plen_out * sizeof(WCHAR) : 0));
        } else {
            sf_log_step(cfg, P, 0, step++, "msi_pkg_ops", 0, 0, "skip=1");
        }
    } else {
        for (int i = 0; i < 4; i++)
            sf_log_step(cfg, P, 0, step++, "msi_skip", 0, 0, "skip=1");
    }
}

static void app_msi_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *P = "app_msi";
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0xA1100001ULL);

    DWORD recs[4] = {0};
    DWORD hdb = 0, hsum = 0, hv = 0;
    P8_PDB sdbs[2] = {0};
    int sdb_w[2] = {0};

    WCHAR db_path[MAX_PATH], sdb_path[2][MAX_PATH], inf_path[MAX_PATH];
    char  pe_path[MAX_PATH + 64];
    _snwprintf(db_path, MAX_PATH, L"%ls\\s2_%llu.msi", g_tmp_root, (unsigned long long)seed);
    _snwprintf(sdb_path[0], MAX_PATH, L"%ls\\s2_%llu_0.sdb", g_tmp_root, (unsigned long long)seed);
    _snwprintf(sdb_path[1], MAX_PATH, L"%ls\\s2_%llu_1.sdb", g_tmp_root, (unsigned long long)seed);
    _snwprintf(inf_path, MAX_PATH, L"%ls\\s2_%llu.inf", g_tmp_root, (unsigned long long)seed);
    snprintf(pe_path, sizeof(pe_path), "%s\\s2_%llu.exe", g_tmp_root_a, (unsigned long long)seed);
    write_file_w(inf_path, kSeedInf, (DWORD)(sizeof(kSeedInf) - 1));
    write_file_a(pe_path, kSeedPe, (DWORD)sizeof(kSeedPe));

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&rng) % 8u;
        uint32_t idx = sf_rng_u32(&rng) % 4u;
        uint32_t val = sf_rng_u32(&rng) % 1000u;
        sf_set_ctx(cfg, P, seed, step, "s2");

        if (op == 0 && g_api.MsiCreateRecord && g_api.MsiCloseHandle) {
            if (recs[idx]) { g_api.MsiCloseHandle(recs[idx]); recs[idx] = 0; }
            recs[idx] = g_api.MsiCreateRecord(1u + (val % 6u));
            sf_log_step(cfg, P, seed, step, "msi_rec_new", recs[idx] ? 1 : 0, 0, "idx=%u", idx);
        } else if (op == 1 && g_api.MsiRecordSetInteger && g_api.MsiRecordGetInteger &&
                   g_api.MsiRecordSetStringW && g_api.MsiRecordGetStringW) {
            if (recs[idx]) {
                UINT f = 1u + (val % 2u);
                UINT r1 = g_api.MsiRecordSetInteger(recs[idx], f, (int)val);
                int got = g_api.MsiRecordGetInteger(recs[idx], f);
                WCHAR s[24], out[32] = {0};
                DWORD olen = 32;
                _snwprintf(s, 24, L"V_%u", val);
                UINT r2 = g_api.MsiRecordSetStringW(recs[idx], 1, s);
                UINT r3 = g_api.MsiRecordGetStringW(recs[idx], 1, out, &olen);
                sf_log_step(cfg, P, seed, step, "msi_rec_rw", (int64_t)(r1 | r2 | r3), 0,
                            "got=%d,ol=%lu", got, (unsigned long)olen);
            } else {
                sf_log_step(cfg, P, seed, step, "msi_rec_rw", -1, 0, "empty=1");
            }
        } else if (op == 2 && g_api.MsiOpenDatabaseW && g_api.MsiCloseHandle) {
            if (!hdb) {
                UINT r = g_api.MsiOpenDatabaseW(db_path, (LPCWSTR)(uintptr_t)4, &hdb);
                sf_log_step(cfg, P, seed, step, "msi_db_open", (int64_t)r, 0, "ok=%d", hdb ? 1 : 0);
            } else {
                if (hv) { g_api.MsiViewClose(hv); g_api.MsiCloseHandle(hv); hv = 0; }
                if (hsum) { g_api.MsiCloseHandle(hsum); hsum = 0; }
                UINT r = g_api.MsiDatabaseCommit(hdb);
                g_api.MsiCloseHandle(hdb);
                hdb = 0;
                sf_log_step(cfg, P, seed, step, "msi_db_close", (int64_t)r, 0, "ok=1");
            }
        } else if (op == 3 && g_api.MsiGetSummaryInformationW && g_api.MsiSummaryInfoSetPropertyW &&
                   g_api.MsiSummaryInfoGetPropertyW && g_api.MsiSummaryInfoPersist) {
            if (hdb) {
                if (!hsum) g_api.MsiGetSummaryInformationW(hdb, NULL, 6, &hsum);
                if (hsum) {
                    WCHAR t[24], out[32] = {0};
                    DWORD olen = 32;
                    UINT pt = 0;
                    _snwprintf(t, 24, L"T_%u", val);
                    UINT r1 = g_api.MsiSummaryInfoSetPropertyW(hsum, 2, 30, 0, NULL, t);
                    UINT r2 = g_api.MsiSummaryInfoGetPropertyW(hsum, 2, &pt, NULL, NULL, out, &olen);
                    UINT r3 = g_api.MsiSummaryInfoPersist(hsum);
                    sf_log_step(cfg, P, seed, step, "msi_sum_rw", (int64_t)(r1 | r2 | r3), 0,
                                "pt=%u,ol=%lu", pt, (unsigned long)olen);
                } else {
                    sf_log_step(cfg, P, seed, step, "msi_sum_rw", -1, 0, "nosum=1");
                }
            } else {
                sf_log_step(cfg, P, seed, step, "msi_sum_rw", -1, 0, "nodb=1");
            }
        } else if (op == 4 && g_api.MsiDatabaseOpenViewW && g_api.MsiViewExecute && g_api.MsiViewFetch) {
            if (hdb) {
                if (hv) { g_api.MsiViewClose(hv); g_api.MsiCloseHandle(hv); hv = 0; }
                UINT r = g_api.MsiDatabaseOpenViewW(hdb, L"SELECT `Name` FROM `_Tables`", &hv);
                int nf = 0;
                if (r == ERROR_SUCCESS && hv) {
                    if (g_api.MsiViewExecute(hv, 0) == ERROR_SUCCESS) {
                        DWORD hr = 0;
                        while (nf < 4 && g_api.MsiViewFetch(hv, &hr) == ERROR_SUCCESS && hr) {
                            nf++;
                            g_api.MsiCloseHandle(hr);
                            hr = 0;
                        }
                    }
                    g_api.MsiViewClose(hv);
                    g_api.MsiCloseHandle(hv);
                    hv = 0;
                }
                sf_log_step(cfg, P, seed, step, "msi_view_tables", (int64_t)r, 0, "nf=%d", nf);
            } else {
                sf_log_step(cfg, P, seed, step, "msi_view_tables", -1, 0, "nodb=1");
            }
        } else if (op == 5 && g_api.SdbCreateDatabase && g_api.SdbBeginWriteListTag &&
                   g_api.SdbWriteDWORDTag && g_api.SdbEndWriteListTag && g_api.SdbCloseDatabaseWrite &&
                   g_api.SdbOpenDatabase && g_api.SdbCloseDatabase) {
            uint32_t si = idx & 1u;
            if (sdbs[si]) {
                if (sdb_w[si]) g_api.SdbCloseDatabaseWrite(sdbs[si]);
                else g_api.SdbCloseDatabase(sdbs[si]);
                sdbs[si] = NULL;
                sdb_w[si] = 0;
                sf_log_step(cfg, P, seed, step, "sdb_close", 1, 0, "si=%u", si);
            } else if ((val & 1u) == 0) {
                P8_PDB p = g_api.SdbCreateDatabase(sdb_path[si], 0);
                int ok = 0;
                if (p) {
                    P8_TAGID ti = g_api.SdbBeginWriteListTag(p, 0x7001u);
                    if (ti) {
                        g_api.SdbWriteDWORDTag(p, 0x4001u, val);
                        if (g_api.SdbWriteStringTag) g_api.SdbWriteStringTag(p, 0x6001u, L"FuzzEntry");
                        g_api.SdbEndWriteListTag(p, ti);
                    }
                    sdbs[si] = p;
                    sdb_w[si] = 1;
                    ok = 1;
                }
                sf_log_step(cfg, P, seed, step, "sdb_create", ok, 0, "si=%u", si);
            } else {
                write_file_w(sdb_path[si], kSeedSdb, (DWORD)sizeof(kSeedSdb));
                P8_PDB p = g_api.SdbOpenDatabase(sdb_path[si], 0);
                DWORD dw = 0;
                if (p) {
                    P8_TAGID db = g_api.SdbGetFirstChild(p, 0);
                    P8_TAGID ch = g_api.SdbFindFirstTag ? g_api.SdbFindFirstTag(p, db, 0x4001u) : 0;
                    if (ch) dw = g_api.SdbReadDWORDTag(p, ch, 0);
                    sdbs[si] = p;
                    sdb_w[si] = 0;
                }
                sf_log_step(cfg, P, seed, step, "sdb_read", p ? 1 : 0, 0, "dw=0x%lx", (unsigned long)dw);
            }
        } else if (op == 6 && g_api.MapAndLoad && g_api.UnMapAndLoad && g_api.CheckSumMappedFile) {
            P8_LOADED_IMAGE li;
            memset(&li, 0, sizeof(li));
            BOOL ok = g_api.MapAndLoad(pe_path, NULL, &li, FALSE, TRUE);
            DWORD hs = 0, cs = 0;
            if (ok) {
                g_api.CheckSumMappedFile(li.MappedAddress, (DWORD)sizeof(kSeedPe), &hs, &cs);
                g_api.UnMapAndLoad(&li);
            }
            sf_log_step(cfg, P, seed, step, "imghlp_cycle", ok ? 1 : 0, 0, "cs=0x%lx", (unsigned long)cs);
        } else if (g_api.TranslateInfStringW) {
            WCHAR out[64] = {0};
            DWORD req = 0;
            LONG hr = g_api.TranslateInfStringW(inf_path, NULL, L"Strings",
                                                (val & 1u) ? L"Greeting" : L"AppTitle",
                                                out, 64, &req, NULL);
            sf_log_step(cfg, P, seed, step, "adv_trans", (int64_t)hr, 0, "req=%lu", (unsigned long)req);
        } else {
            sf_log_step(cfg, P, seed, step, "app_msi_skip", 0, 0, "skip=1");
        }
    }

    for (int i = 0; i < 4; i++) if (recs[i]) g_api.MsiCloseHandle(recs[i]);
    if (hv) { g_api.MsiViewClose(hv); g_api.MsiCloseHandle(hv); }
    if (hsum) g_api.MsiCloseHandle(hsum);
    if (hdb) g_api.MsiCloseHandle(hdb);
    for (int i = 0; i < 2; i++) {
        if (sdbs[i]) {
            if (sdb_w[i]) g_api.SdbCloseDatabaseWrite(sdbs[i]);
            else g_api.SdbCloseDatabase(sdbs[i]);
        }
    }
    DeleteFileW(db_path);
    DeleteFileW(sdb_path[0]);
    DeleteFileW(sdb_path[1]);
    DeleteFileW(inf_path);
    DeleteFileA(pe_path);
}

static void app_msi_stage3a(sf_config_t *cfg) {
    const char *P = "app_msi";
    uint32_t step = 0;
    sf_rng_t rng;
    sf_rng_seed(&rng, 0x3A011440ULL);

    /* Mutated .sdb blobs */
    for (uint32_t i = 0; i < cfg->num_seeds; i++) {
        uint8_t buf[256];
        memset(buf, 0, sizeof(buf));
        memcpy(buf, kSeedSdb, sizeof(kSeedSdb));
        size_t len = sf_mutate_blob(&rng, buf, sizeof(kSeedSdb), sizeof(buf) - 8);
        if (g_api.SdbOpenDatabase && g_api.SdbCloseDatabase && g_api.SdbGetFirstChild &&
            g_api.SdbGetNextChild && g_api.SdbGetTagFromTagID && g_api.SdbReadDWORDTag) {
            WCHAR p[MAX_PATH];
            _snwprintf(p, MAX_PATH, L"%ls\\m_%u.sdb", g_tmp_root, i);
            write_file_w(p, buf, (DWORD)len);
            volatile DWORD seh = 0, dw = 0;
            volatile int opened = 0, nch = 0;
            P8_PDB volatile db = NULL;
            SF_TRY {
                db = g_api.SdbOpenDatabase(p, 0);
                if (db) {
                    opened = 1;
                    P8_TAGID cur = g_api.SdbGetFirstChild(db, 0);
                    while (cur && nch < 8) {
                        nch++;
                        P8_TAG t = g_api.SdbGetTagFromTagID(db, cur);
                        if ((t & 0xF000u) == 0x4000u) dw ^= g_api.SdbReadDWORDTag(db, cur, 0);
                        else if ((t & 0xF000u) == 0x7000u) {
                            P8_TAGID sub = g_api.SdbGetFirstChild(db, cur);
                            if (sub) {
                                dw ^= g_api.SdbReadDWORDTag(db, sub, 0);
                                if (g_api.SdbReadStringTag) {
                                    WCHAR sbuf[32];
                                    g_api.SdbReadStringTag(db, sub, sbuf, 32);
                                }
                            }
                        }
                        cur = g_api.SdbGetNextChild(db, 0, cur);
                    }
                }
            } SF_CATCH(seh) {} SF_TRY_END;
            if (db) { g_api.SdbCloseDatabase(db); db = NULL; }
            DeleteFileW(p);
            sf_log_step(cfg, P, 0, 5000u + step++, "blob_sdb", opened, 0,
                        "n=%d,dw=0x%lx,seh=0x%08lx", nch, (unsigned long)dw, (unsigned long)seh);
        } else {
            sf_log_step(cfg, P, 0, 5000u + step++, "blob_sdb", 0, 0, "skip=1");
        }
    }

    /* Mutated PE blobs -> CheckSumMappedFile + MapAndLoad + CertEnum */
    for (uint32_t i = 0; i < cfg->num_seeds; i++) {
        uint8_t buf[640];
        memset(buf, 0, sizeof(buf));
        memcpy(buf, kSeedPe, sizeof(kSeedPe));
        size_t len = sf_mutate_blob(&rng, buf, sizeof(kSeedPe), sizeof(buf) - 8);
        if (g_api.CheckSumMappedFile && g_api.MapAndLoad && g_api.UnMapAndLoad &&
            g_api.ImageEnumerateCertificates) {
            char pa[MAX_PATH + 64];
            snprintf(pa, sizeof(pa), "%s\\m_%u.exe", g_tmp_root_a, i);
            write_file_a(pa, buf, (DWORD)len);
            volatile DWORD seh = 0, hs = 0, cs = 0, certs = 0;
            volatile int has_nt = 0, mapped = 0, mapped_open = 0;
            P8_LOADED_IMAGE li;
            memset(&li, 0, sizeof(li));
            HANDLE volatile hf = INVALID_HANDLE_VALUE;
            SF_TRY {
                DWORD lhs = 0, lcs = 0;
                void *nt = g_api.CheckSumMappedFile(buf, (DWORD)len, &lhs, &lcs);
                has_nt = nt ? 1 : 0;
                hs = lhs; cs = lcs;
                if (g_api.MapAndLoad(pa, NULL, &li, FALSE, TRUE)) {
                    mapped = 1;
                    mapped_open = 1;
                    g_api.UnMapAndLoad(&li);
                    mapped_open = 0;
                }
                hf = CreateFileA(pa, GENERIC_READ, FILE_SHARE_READ, NULL,
                                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hf != INVALID_HANDLE_VALUE) {
                    DWORD cnt = 0;
                    if (g_api.ImageEnumerateCertificates(hf, 0xFFFF, &cnt, NULL, 0)) certs = cnt;
                }
            } SF_CATCH(seh) {} SF_TRY_END;
            if (mapped_open) g_api.UnMapAndLoad(&li);
            if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
            DeleteFileA(pa);
            sf_log_step(cfg, P, 0, 5000u + step++, "blob_pe", (int64_t)(has_nt | (mapped << 1)), 0,
                        "hs=0x%lx,cs=0x%lx,c=%lu,seh=0x%08lx",
                        (unsigned long)hs, (unsigned long)cs, (unsigned long)certs, (unsigned long)seh);
        } else {
            sf_log_step(cfg, P, 0, 5000u + step++, "blob_pe", 0, 0, "skip=1");
        }
    }

    /* Mutated INF blobs -> TranslateInfStringW */
    for (uint32_t i = 0; i < 8u; i++) {
        uint8_t buf[256];
        memset(buf, 0, sizeof(buf));
        size_t sl = sizeof(kSeedInf) - 1;
        memcpy(buf, kSeedInf, sl);
        size_t len = sf_mutate_blob(&rng, buf, sl, sizeof(buf) - 8);
        if (g_api.TranslateInfStringW) {
            WCHAR p[MAX_PATH];
            _snwprintf(p, MAX_PATH, L"%ls\\m_%u.inf", g_tmp_root, i);
            write_file_w(p, buf, (DWORD)len);
            WCHAR out[64] = {0};
            DWORD req = 0;
            volatile DWORD seh = 0;
            volatile LONG hr = 0;
            SF_TRY { hr = g_api.TranslateInfStringW(p, NULL, L"Strings", L"Greeting", out, 64, &req, NULL); }
            SF_CATCH(seh) {} SF_TRY_END;
            DeleteFileW(p);
            sf_log_step(cfg, P, 0, 5000u + step++, "blob_inf", (int64_t)hr, 0,
                        "req=%lu,seh=0x%08lx", (unsigned long)req, (unsigned long)seh);
        } else {
            sf_log_step(cfg, P, 0, 5000u + step++, "blob_inf", 0, 0, "skip=1");
        }
    }
}

static DWORD WINAPI app_msi_mt_worker(void *arg) {
    DWORD idx = (DWORD)(uintptr_t)arg;
    DWORD start = GetTickCount();
    while ((DWORD)(GetTickCount() - start) < 120u) {
        if (idx == 0 && g_api.MsiCreateRecord && g_api.MsiRecordSetInteger && g_api.MsiCloseHandle) {
            DWORD r = g_api.MsiCreateRecord(3);
            if (r) {
                g_api.MsiRecordSetInteger(r, 1, 77);
                g_api.MsiCloseHandle(r);
            }
        } else if (idx == 1 && g_api.SdbCreateDatabase && g_api.SdbCloseDatabaseWrite) {
            WCHAR mt_sdb[MAX_PATH];
            _snwprintf(mt_sdb, MAX_PATH, L"%ls\\mt_sdb.sdb", g_tmp_root);
            P8_PDB db = g_api.SdbCreateDatabase(mt_sdb, 0);
            if (db) {
                if (g_api.SdbBeginWriteListTag && g_api.SdbWriteDWORDTag && g_api.SdbEndWriteListTag) {
                    P8_TAGID ti = g_api.SdbBeginWriteListTag(db, 0x7001u);
                    if (ti) { g_api.SdbWriteDWORDTag(db, 0x4001u, 123); g_api.SdbEndWriteListTag(db, ti); }
                }
                g_api.SdbCloseDatabaseWrite(db);
                DeleteFileW(mt_sdb);
            }
        } else if (g_api.CheckSumMappedFile) {
            DWORD hs = 0, cs = 0;
            g_api.CheckSumMappedFile((void *)kSeedPe, (DWORD)sizeof(kSeedPe), &hs, &cs);
        } else {
            Sleep(1);
        }
    }
    return 0;
}

static void app_msi_stage3b(sf_config_t *cfg) {
    HANDLE th[3] = {0};
    for (int i = 0; i < 3; i++)
        th[i] = CreateThread(NULL, 0, app_msi_mt_worker, (void *)(uintptr_t)i, 0, NULL);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], INFINITE); CloseHandle(th[i]); }
    }
    sf_log_step(cfg, "app_msi", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* ============================================================================
 * POOL 2: icu_scr (icu.dll __cdecl, esent.dll Jet DB/table/tx/cursor)
 * ============================================================================ */

static int jet_setup_instance(const WCHAR *tag, ULONG_PTR *out_inst, WCHAR *out_dir, DWORD dir_cap) {
    if (!g_api.JetCreateInstanceW || !g_api.JetSetSystemParameterW || !g_api.JetInit) return 0;
    _snwprintf(out_dir, dir_cap, L"%ls\\jet_%ls\\", g_tmp_root, tag);
    CreateDirectoryW(out_dir, NULL);
    ULONG_PTR inst = 0;
    if (g_api.JetCreateInstanceW(&inst, tag) != 0) return 0;
    g_api.JetSetSystemParameterW(&inst, 0, P8_JET_paramSystemPath, 0, out_dir);
    g_api.JetSetSystemParameterW(&inst, 0, P8_JET_paramTempPath, 0, out_dir);
    g_api.JetSetSystemParameterW(&inst, 0, P8_JET_paramLogFilePath, 0, out_dir);
    g_api.JetSetSystemParameterW(&inst, 0, P8_JET_paramCreatePathIfNotExist, 1, NULL);
    g_api.JetSetSystemParameterW(&inst, 0, P8_JET_paramCircularLog, 1, NULL);
    g_api.JetSetSystemParameterW(&inst, 0, P8_JET_paramRecovery, 0, L"Off");
    if (g_api.JetInit(&inst) != 0) {
        if (g_api.JetTerm) g_api.JetTerm(inst);
        return 0;
    }
    *out_inst = inst;
    return 1;
}

static void icu_scr_stage1(sf_config_t *cfg) {
    const char *P = "icu_scr";
    uint32_t step = 0;

    /* 1. icu.dll boundary sweeps */
    if (g_api.ucnv_open && g_api.ucnv_toUChars && g_api.ucnv_fromUChars && g_api.ucnv_close) {
        P8_UErrorCode ec = 0;
        void *bad = g_api.ucnv_open("NoSuchCharset_1440", &ec);
        if (bad) g_api.ucnv_close(bad);
        sf_log_step(cfg, P, 0, step++, "icu_ucnv_bad", bad ? 1 : 0, 0, "ec=%d", (int)ec);

        ec = 0;
        void *cnv = g_api.ucnv_open("UTF-8", &ec);
        int32_t ulen = 0, blen = 0;
        P8_UChar ubuf[64] = {0};
        char cbuf[64] = {0};
        P8_UErrorCode ec1 = 0, ec2 = 0;
        if (cnv && ec <= 0) {
            ulen = g_api.ucnv_toUChars(cnv, ubuf, 64, (const char *)kSeedUtf8, (int32_t)(sizeof(kSeedUtf8) - 1), &ec1);
            blen = g_api.ucnv_fromUChars(cnv, cbuf, 64, ubuf, ulen, &ec2);
            g_api.ucnv_close(cnv);
        }
        sf_log_step(cfg, P, 0, step++, "icu_ucnv_rt", (int64_t)ec, 0,
                    "ul=%d,e1=%d,bl=%d,e2=%d,h=%016llx",
                    (int)ulen, (int)ec1, (int)blen, (int)ec2,
                    (unsigned long long)sf_hash_bytes(cbuf, blen > 0 ? (size_t)blen : 0));
    } else {
        sf_log_step(cfg, P, 0, step++, "icu_ucnv_bad", 0, 0, "skip=1");
        sf_log_step(cfg, P, 0, step++, "icu_ucnv_rt", 0, 0, "skip=1");
    }

    if (g_api.ucol_open && g_api.ucol_strcoll && g_api.ucol_close) {
        P8_UErrorCode ec = 0;
        void *col = g_api.ucol_open("en-US", &ec);
        int cmp1 = 99, cmp2 = 99;
        if (col && ec <= 0) {
            static const P8_UChar a[] = { 'a','p','p','l','e' };
            static const P8_UChar b[] = { 'b','a','n','a','n','a' };
            cmp1 = g_api.ucol_strcoll(col, a, 5, b, 6);
            cmp2 = g_api.ucol_strcoll(col, a, 5, a, 5);
            g_api.ucol_close(col);
        }
        sf_log_step(cfg, P, 0, step++, "icu_ucol", (int64_t)(ec <= 0 ? 0 : ec), 0,
                    "c1=%d,c2=%d", cmp1, cmp2);
    } else {
        sf_log_step(cfg, P, 0, step++, "icu_ucol", 0, 0, "skip=1");
    }

    if (g_api.ubrk_open && g_api.ubrk_first && g_api.ubrk_next && g_api.ubrk_close) {
        P8_UErrorCode ec = 0;
        /* UBRK_WORD = 1 */
        void *brk = g_api.ubrk_open(1, "en-US", kSeedUtf16, (int32_t)(sizeof(kSeedUtf16) / 2), &ec);
        int32_t first = -2, cnt = 0;
        if (brk && ec <= 0) {
            first = g_api.ubrk_first(brk);
            while (cnt < 32 && g_api.ubrk_next(brk) != -1) cnt++;
            g_api.ubrk_close(brk);
        }
        sf_log_step(cfg, P, 0, step++, "icu_ubrk", (int64_t)(ec <= 0 ? 0 : ec), 0,
                    "f=%d,cnt=%d", (int)first, (int)cnt);
    } else {
        sf_log_step(cfg, P, 0, step++, "icu_ubrk", 0, 0, "skip=1");
    }

    if (g_api.unorm2_getNFCInstance && g_api.unorm2_normalize) {
        P8_UErrorCode ec = 0, ec2 = 0;
        const void *nfc = g_api.unorm2_getNFCInstance(&ec);
        P8_UChar out[32] = {0};
        int32_t nlen = 0;
        if (nfc && ec <= 0)
            nlen = g_api.unorm2_normalize(nfc, kSeedUtf16, (int32_t)(sizeof(kSeedUtf16) / 2), out, 32, &ec2);
        sf_log_step(cfg, P, 0, step++, "icu_unorm2", (int64_t)(ec2 <= 0 ? 0 : ec2), 0,
                    "n=%d,h=%016llx", (int)nlen,
                    (unsigned long long)sf_hash_bytes(out, nlen > 0 ? (size_t)nlen * 2 : 0));
    } else {
        sf_log_step(cfg, P, 0, step++, "icu_unorm2", 0, 0, "skip=1");
    }

    if (g_api.uregex_open && g_api.uregex_setText && g_api.uregex_find && g_api.uregex_close) {
        static const P8_UChar bad_pat[] = { '[','a' };
        static const P8_UChar ok_pat[]  = { '[','0','-','9',']','+' };
        P8_UErrorCode eb = 0, eo = 0, es = 0, ef = 0;
        void *rb = g_api.uregex_open(bad_pat, 2, 0, NULL, &eb);
        if (rb) g_api.uregex_close(rb);
        void *ro = g_api.uregex_open(ok_pat, 6, 0, NULL, &eo);
        signed char found = -1;
        if (ro && eo <= 0) {
            g_api.uregex_setText(ro, kSeedUtf16, (int32_t)(sizeof(kSeedUtf16) / 2), &es);
            if (es <= 0) found = g_api.uregex_find(ro, 0, &ef);
            g_api.uregex_close(ro);
        }
        sf_log_step(cfg, P, 0, step++, "icu_uregex", (int64_t)(eb > 0 ? 1 : 0), 0,
                    "eo=%d,es=%d,ef=%d,f=%d", (int)eo, (int)es, (int)ef, (int)found);
    } else {
        sf_log_step(cfg, P, 0, step++, "icu_uregex", 0, 0, "skip=1");
    }

    /* 2. esent boundary sweeps & full Jet lifecycle */
    if (g_api.JetCreateInstanceW && g_api.JetInit && g_api.JetBeginSessionW &&
        g_api.JetCreateDatabaseW && g_api.JetBeginTransaction && g_api.JetCreateTableW &&
        g_api.JetAddColumnW && g_api.JetPrepareUpdate && g_api.JetSetColumn &&
        g_api.JetUpdate && g_api.JetMove && g_api.JetRetrieveColumn &&
        g_api.JetCommitTransaction && g_api.JetRollback && g_api.JetEndSession && g_api.JetTerm) {
        LONG eb1 = g_api.JetEndSession(0, 0);
        LONG eb2 = g_api.JetBeginTransaction(0);
        sf_log_step(cfg, P, 0, step++, "jet_bad_handles", (int64_t)eb1, 0, "tx=%ld", (long)eb2);

        ULONG_PTR inst = 0;
        WCHAR jdir[MAX_PATH];
        int up = jet_setup_instance(L"s1", &inst, jdir, MAX_PATH);
        LONG r_ses = -1, r_db = -1, r_tx = -1, r_tbl = -1, r_c1 = -1, r_c2 = -1;
        LONG r_pu = -1, r_sc = -1, r_upd = -1, r_mv = -1, r_ret = -1, r_cm = -1, r_rb = -1;
        ULONG actual = 0;
        char rbuf[32] = {0};
        if (up) {
            ULONG_PTR ses = 0, tbl = 0;
            ULONG dbid = 0, col_id = 0, col_txt = 0;
            WCHAR edb[MAX_PATH];
            _snwprintf(edb, MAX_PATH, L"%lsdb1.edb", jdir);
            r_ses = g_api.JetBeginSessionW(inst, &ses, NULL, NULL);
            if (r_ses == 0) {
                r_db = g_api.JetCreateDatabaseW(ses, edb, NULL, &dbid, 0);
                if (r_db == 0) {
                    r_tx = g_api.JetBeginTransaction(ses);
                    r_tbl = g_api.JetCreateTableW(ses, dbid, L"Items", 1, 80, &tbl);
                    if (r_tbl == 0) {
                        P8_JET_COLUMNDEF cd;
                        memset(&cd, 0, sizeof(cd));
                        cd.cbStruct = sizeof(cd);
                        cd.coltyp = P8_JET_coltypLong;
                        cd.cbMax = 4;
                        r_c1 = g_api.JetAddColumnW(ses, tbl, L"Id", &cd, NULL, 0, &col_id);
                        memset(&cd, 0, sizeof(cd));
                        cd.cbStruct = sizeof(cd);
                        cd.coltyp = P8_JET_coltypText;
                        cd.cp = 1252;
                        cd.cbMax = 64;
                        r_c2 = g_api.JetAddColumnW(ses, tbl, L"Name", &cd, NULL, 0, &col_txt);

                        DWORD idv = 1440;
                        const char *nm = "JetSeed";
                        r_pu = g_api.JetPrepareUpdate(ses, tbl, P8_JET_prepInsert);
                        r_sc = g_api.JetSetColumn(ses, tbl, col_id, &idv, sizeof(idv), 0, NULL);
                        g_api.JetSetColumn(ses, tbl, col_txt, nm, 7, 0, NULL);
                        r_upd = g_api.JetUpdate(ses, tbl, NULL, 0, NULL);
                        r_cm = g_api.JetCommitTransaction(ses, 0);

                        /* Rollback transaction test */
                        if (g_api.JetBeginTransaction(ses) == 0) {
                            DWORD id2 = 9999;
                            g_api.JetPrepareUpdate(ses, tbl, P8_JET_prepInsert);
                            g_api.JetSetColumn(ses, tbl, col_id, &id2, sizeof(id2), 0, NULL);
                            g_api.JetUpdate(ses, tbl, NULL, 0, NULL);
                            r_rb = g_api.JetRollback(ses, 0);
                        }

                        r_mv = g_api.JetMove(ses, tbl, P8_JET_MoveFirst, 0);
                        r_ret = g_api.JetRetrieveColumn(ses, tbl, col_txt, rbuf, sizeof(rbuf), &actual, 0, NULL);
                        g_api.JetCloseTable(ses, tbl);
                    }
                    g_api.JetCloseDatabase(ses, dbid, 0);
                }
                g_api.JetEndSession(ses, 0);
            }
            g_api.JetTerm(inst);
            sf_rm_tree(jdir);
        }
        sf_log_step(cfg, P, 0, step++, "jet_lifecycle", (int64_t)up, 0,
                    "s=%ld,d=%ld,t=%ld,tb=%ld,c=%ld/%ld,u=%ld/%ld/%ld,cm=%ld,rb=%ld,mv=%ld,rt=%ld,al=%lu,h=%016llx",
                    (long)r_ses, (long)r_db, (long)r_tx, (long)r_tbl, (long)r_c1, (long)r_c2,
                    (long)r_pu, (long)r_sc, (long)r_upd, (long)r_cm, (long)r_rb,
                    (long)r_mv, (long)r_ret, (unsigned long)actual,
                    (unsigned long long)sf_hash_bytes(rbuf, actual <= sizeof(rbuf) ? actual : 0));
    } else {
        sf_log_step(cfg, P, 0, step++, "jet_bad_handles", 0, 0, "skip=1");
        sf_log_step(cfg, P, 0, step++, "jet_lifecycle", 0, 0, "skip=1");
    }
}

static void icu_scr_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *P = "icu_scr";
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0xB2200002ULL);

    void *cnvs[2] = {0};
    void *cols[2] = {0};
    void *brks[2] = {0};
    void *regs[2] = {0};

    /* 1 self-contained Jet DB per seed for fast, clean multi-step tx/cursor walk */
    ULONG_PTR jinst = 0, jses = 0, jtbl = 0;
    ULONG jdb = 0, jcol_k = 0, jcol_v = 0;
    WCHAR jdir[MAX_PATH] = {0};
    int jet_ready = 0, in_tx = 0;
    WCHAR jtag[32];
    _snwprintf(jtag, 32, L"s2_%llu", (unsigned long long)seed);
    if (jet_setup_instance(jtag, &jinst, jdir, MAX_PATH)) {
        WCHAR edb[MAX_PATH];
        _snwprintf(edb, MAX_PATH, L"%lsd.edb", jdir);
        if (g_api.JetBeginSessionW(jinst, &jses, NULL, NULL) == 0 &&
            g_api.JetCreateDatabaseW(jses, edb, NULL, &jdb, 0) == 0 &&
            g_api.JetCreateTableW(jses, jdb, L"KV", 1, 80, &jtbl) == 0) {
            P8_JET_COLUMNDEF cd;
            memset(&cd, 0, sizeof(cd));
            cd.cbStruct = sizeof(cd); cd.coltyp = P8_JET_coltypLong; cd.cbMax = 4;
            g_api.JetAddColumnW(jses, jtbl, L"K", &cd, NULL, 0, &jcol_k);
            memset(&cd, 0, sizeof(cd));
            cd.cbStruct = sizeof(cd); cd.coltyp = P8_JET_coltypBinary; cd.cbMax = 64;
            g_api.JetAddColumnW(jses, jtbl, L"V", &cd, NULL, 0, &jcol_v);
            jet_ready = 1;
        }
    }

    static const char *const kCharsets[4] = { "UTF-8", "ISO-8859-1", "US-ASCII", "UTF-16LE" };
    static const char *const kLocales[3]  = { "en-US", "root", "de-DE" };

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&rng) % 8u;
        uint32_t si = sf_rng_u32(&rng) & 1u;
        uint32_t val = sf_rng_u32(&rng);
        sf_set_ctx(cfg, P, seed, step, "s2");

        if (op == 0) {
            if (g_api.ucnv_open && g_api.ucnv_toUChars && g_api.ucnv_close) {
                if (cnvs[si]) { g_api.ucnv_close(cnvs[si]); cnvs[si] = NULL; }
                P8_UErrorCode ec = 0, ec2 = 0;
                cnvs[si] = g_api.ucnv_open(kCharsets[val & 3u], &ec);
                int32_t ul = 0;
                P8_UChar ub[32] = {0};
                if (cnvs[si] && ec <= 0)
                    ul = g_api.ucnv_toUChars(cnvs[si], ub, 32, "Abc123", 6, &ec2);
                sf_log_step(cfg, P, seed, step, "icu_cnv", (int64_t)(ec <= 0 ? 0 : ec), 0,
                            "ul=%d,e2=%d", (int)ul, (int)ec2);
            } else {
                sf_log_step(cfg, P, seed, step, "icu_cnv", 0, 0, "skip=1");
            }
        } else if (op == 1) {
            if (g_api.ucol_open && g_api.ucol_strcoll && g_api.ucol_close) {
                if (!cols[si]) {
                    P8_UErrorCode ec = 0;
                    cols[si] = g_api.ucol_open(kLocales[val % 3u], &ec);
                }
                int cmp = 99;
                if (cols[si]) {
                    P8_UChar s1[4] = { (P8_UChar)('a' + (val & 7u)), 'b', 'c', 0 };
                    P8_UChar s2[4] = { (P8_UChar)('a' + ((val >> 3) & 7u)), 'b', 'c', 0 };
                    cmp = g_api.ucol_strcoll(cols[si], s1, 3, s2, 3);
                }
                sf_log_step(cfg, P, seed, step, "icu_col", (int64_t)cmp, 0, "si=%u", si);
            } else {
                sf_log_step(cfg, P, seed, step, "icu_col", 0, 0, "skip=1");
            }
        } else if (op == 2) {
            if (g_api.ubrk_open && g_api.ubrk_first && g_api.ubrk_next && g_api.ubrk_close) {
                if (brks[si]) { g_api.ubrk_close(brks[si]); brks[si] = NULL; }
                P8_UErrorCode ec = 0;
                brks[si] = g_api.ubrk_open((int)(val & 3u), "en-US", kSeedUtf16,
                                           (int32_t)(sizeof(kSeedUtf16) / 2), &ec);
                int32_t cnt = 0;
                if (brks[si] && ec <= 0) {
                    g_api.ubrk_first(brks[si]);
                    while (cnt < 32 && g_api.ubrk_next(brks[si]) != -1) cnt++;
                }
                sf_log_step(cfg, P, seed, step, "icu_brk", (int64_t)(ec <= 0 ? 0 : ec), 0, "cnt=%d", (int)cnt);
            } else {
                sf_log_step(cfg, P, seed, step, "icu_brk", 0, 0, "skip=1");
            }
        } else if (op == 3) {
            if (g_api.uregex_open && g_api.uregex_setText && g_api.uregex_find && g_api.uregex_close) {
                if (regs[si]) { g_api.uregex_close(regs[si]); regs[si] = NULL; }
                static const P8_UChar p0[] = { '[','0','-','9',']','+' };
                static const P8_UChar p1[] = { '[','A','-','Z',']','[','a','-','z',']','+' };
                P8_UErrorCode ec = 0, es = 0, ef = 0;
                regs[si] = (val & 1u) ? g_api.uregex_open(p1, 11, 0, NULL, &ec)
                                      : g_api.uregex_open(p0, 6, 0, NULL, &ec);
                signed char f = -1;
                if (regs[si] && ec <= 0) {
                    g_api.uregex_setText(regs[si], kSeedUtf16, (int32_t)(sizeof(kSeedUtf16) / 2), &es);
                    if (es <= 0) f = g_api.uregex_find(regs[si], 0, &ef);
                }
                sf_log_step(cfg, P, seed, step, "icu_regex", (int64_t)f, 0, "ec=%d,ef=%d", (int)ec, (int)ef);
            } else {
                sf_log_step(cfg, P, seed, step, "icu_regex", 0, 0, "skip=1");
            }
        } else if (op == 4) {
            if (jet_ready) {
                LONG r = 0;
                if (!in_tx) { r = g_api.JetBeginTransaction(jses); if (r == 0) in_tx = 1; }
                else if (val & 1u) { r = g_api.JetCommitTransaction(jses, 0); in_tx = 0; }
                else { r = g_api.JetRollback(jses, 0); in_tx = 0; }
                sf_log_step(cfg, P, seed, step, "jet_tx", (int64_t)r, 0, "tx=%d", in_tx);
            } else {
                sf_log_step(cfg, P, seed, step, "jet_tx", 0, 0, "skip=1");
            }
        } else if (op == 5) {
            if (jet_ready) {
                DWORD k = val & 0xFFu;
                BYTE pay[8];
                for (int b = 0; b < 8; b++) pay[b] = (BYTE)((val >> (b * 3)) ^ (b * 17));
                LONG r1 = g_api.JetPrepareUpdate(jses, jtbl, P8_JET_prepInsert);
                LONG r2 = (r1 == 0) ? g_api.JetSetColumn(jses, jtbl, jcol_k, &k, sizeof(k), 0, NULL) : r1;
                if (r2 == 0) g_api.JetSetColumn(jses, jtbl, jcol_v, pay, 8, 0, NULL);
                LONG r3 = (r2 == 0) ? g_api.JetUpdate(jses, jtbl, NULL, 0, NULL) : r2;
                sf_log_step(cfg, P, seed, step, "jet_insert", (int64_t)r3, 0, "r1=%ld", (long)r1);
            } else {
                sf_log_step(cfg, P, seed, step, "jet_insert", 0, 0, "skip=1");
            }
        } else if (op == 6) {
            if (jet_ready) {
                LONG rm = g_api.JetMove(jses, jtbl, (val & 1u) ? P8_JET_MoveFirst : P8_JET_MoveNext, 0);
                BYTE out[16] = {0};
                ULONG act = 0;
                LONG rr = (rm == 0) ? g_api.JetRetrieveColumn(jses, jtbl, jcol_v, out, sizeof(out), &act, 0, NULL) : rm;
                sf_log_step(cfg, P, seed, step, "jet_read", (int64_t)rr, 0,
                            "rm=%ld,al=%lu,h=%016llx", (long)rm, (unsigned long)act,
                            (unsigned long long)sf_hash_bytes(out, act <= sizeof(out) ? act : 0));
            } else {
                sf_log_step(cfg, P, seed, step, "jet_read", 0, 0, "skip=1");
            }
        } else {
            if (jet_ready) {
                LONG rm = g_api.JetMove(jses, jtbl, P8_JET_MoveFirst, 0);
                LONG ru = rm;
                if (rm == 0) {
                    ru = g_api.JetPrepareUpdate(jses, jtbl, P8_JET_prepReplace);
                    if (ru == 0) {
                        if (val & 1u) {
                            DWORD nk = (val >> 8) & 0xFFu;
                            g_api.JetSetColumn(jses, jtbl, jcol_k, &nk, sizeof(nk), 0, NULL);
                            ru = g_api.JetUpdate(jses, jtbl, NULL, 0, NULL);
                        } else {
                            ru = g_api.JetPrepareUpdate(jses, jtbl, P8_JET_prepCancel);
                        }
                    }
                }
                sf_log_step(cfg, P, seed, step, "jet_replace", (int64_t)ru, 0, "rm=%ld", (long)rm);
            } else {
                sf_log_step(cfg, P, seed, step, "jet_replace", 0, 0, "skip=1");
            }
        }
    }

    for (int i = 0; i < 2; i++) {
        if (cnvs[i]) g_api.ucnv_close(cnvs[i]);
        if (cols[i]) g_api.ucol_close(cols[i]);
        if (brks[i]) g_api.ubrk_close(brks[i]);
        if (regs[i]) g_api.uregex_close(regs[i]);
    }
    if (jet_ready) {
        if (in_tx) g_api.JetRollback(jses, 0);
        g_api.JetCloseTable(jses, jtbl);
        g_api.JetCloseDatabase(jses, jdb, 0);
        g_api.JetEndSession(jses, 0);
        g_api.JetTerm(jinst);
        sf_rm_tree(jdir);
    } else if (jinst) {
        if (jtbl) g_api.JetCloseTable(jses, jtbl);
        if (jdb) g_api.JetCloseDatabase(jses, jdb, 0);
        if (jses) g_api.JetEndSession(jses, 0);
        g_api.JetTerm(jinst);
        if (jdir[0]) sf_rm_tree(jdir);
    }
}

static void icu_scr_stage3a(sf_config_t *cfg) {
    const char *P = "icu_scr";
    uint32_t step = 0;
    sf_rng_t rng;
    sf_rng_seed(&rng, 0x3A021440ULL);

    /* Mutated UTF-8 -> ucnv_toUChars -> unorm2_normalize */
    for (uint32_t i = 0; i < cfg->num_seeds; i++) {
        uint8_t buf[96];
        memset(buf, 0, sizeof(buf));
        memcpy(buf, kSeedUtf8, sizeof(kSeedUtf8) - 1);
        size_t len = sf_mutate_blob(&rng, buf, sizeof(kSeedUtf8) - 1, sizeof(buf) - 8);
        if (g_api.ucnv_open && g_api.ucnv_toUChars && g_api.ucnv_close &&
            g_api.unorm2_getNFCInstance && g_api.unorm2_normalize) {
            P8_UErrorCode ec = 0, ec2 = 0, ec3 = 0;
            void *cnv = g_api.ucnv_open("UTF-8", &ec);
            P8_UChar u1[96] = {0}, u2[96] = {0};
            int32_t l1 = 0, l2 = 0;
            if (cnv && ec <= 0) {
                l1 = g_api.ucnv_toUChars(cnv, u1, 96, (const char *)buf, (int32_t)len, &ec2);
                const void *nfc = g_api.unorm2_getNFCInstance(&ec3);
                if (nfc && ec3 <= 0 && l1 > 0 && l1 <= 96)
                    l2 = g_api.unorm2_normalize(nfc, u1, l1, u2, 96, &ec3);
                g_api.ucnv_close(cnv);
            }
            sf_log_step(cfg, P, 0, 5000u + step++, "blob_icu_utf8", (int64_t)(ec2 <= 0 ? 0 : ec2), 0,
                        "l1=%d,l2=%d,e3=%d,h=%016llx", (int)l1, (int)l2, (int)ec3,
                        (unsigned long long)sf_hash_bytes(u2, (l2 > 0 && l2 <= 96) ? (size_t)l2 * 2 : 0));
        } else {
            sf_log_step(cfg, P, 0, 5000u + step++, "blob_icu_utf8", 0, 0, "skip=1");
        }
    }

    /* Mutated bounded regex patterns (<= 24 chars, short target <= 24 chars -> no ReDoS) */
    for (uint32_t i = 0; i < cfg->num_seeds; i++) {
        uint8_t buf[32];
        memset(buf, 0, sizeof(buf));
        size_t sl = sizeof(kSeedRegexAscii) - 1;
        memcpy(buf, kSeedRegexAscii, sl);
        size_t len = sf_mutate_blob(&rng, buf, sl, 24);
        P8_UChar pat[28];
        for (size_t k = 0; k < len; k++) pat[k] = (P8_UChar)(0x20u + (buf[k] % 95u));
        pat[len] = 0;
        if (g_api.uregex_open && g_api.uregex_setText && g_api.uregex_find && g_api.uregex_close) {
            P8_UErrorCode eo = 0, es = 0, ef = 0;
            signed char found = -1;
            void *re = g_api.uregex_open(pat, (int32_t)len, 0, NULL, &eo);
            if (re && eo <= 0) {
                g_api.uregex_setText(re, kSeedUtf16, (int32_t)(sizeof(kSeedUtf16) / 2), &es);
                if (es <= 0) found = g_api.uregex_find(re, 0, &ef);
                g_api.uregex_close(re);
            }
            sf_log_step(cfg, P, 0, 5000u + step++, "blob_icu_regex", (int64_t)(eo <= 0 ? 0 : 1), 0,
                        "f=%d,ef=%d", (int)found, (int)ef);
        } else {
            sf_log_step(cfg, P, 0, 5000u + step++, "blob_icu_regex", 0, 0, "skip=1");
        }
    }
}

static DWORD WINAPI icu_scr_mt_worker(void *arg) {
    DWORD idx = (DWORD)(uintptr_t)arg;
    DWORD start = GetTickCount();
    if (idx < 2 && g_api.ucnv_open && g_api.ucnv_toUChars && g_api.ucnv_close) {
        while ((DWORD)(GetTickCount() - start) < 120u) {
            P8_UErrorCode ec = 0, ec2 = 0;
            void *c = g_api.ucnv_open("UTF-8", &ec);
            if (c) {
                P8_UChar u[32];
                g_api.ucnv_toUChars(c, u, 32, (const char *)kSeedUtf8, (int32_t)(sizeof(kSeedUtf8) - 1), &ec2);
                g_api.ucnv_close(c);
            }
        }
    } else if (idx == 2 && g_api.JetBeginSessionW && g_api.JetCreateDatabaseW &&
               g_api.JetCloseDatabase && g_api.JetCreateTableW && g_api.JetCloseTable &&
               g_api.JetAddColumnW && g_api.JetPrepareUpdate && g_api.JetSetColumn &&
               g_api.JetUpdate && g_api.JetEndSession && g_api.JetTerm) {
        ULONG_PTR inst = 0;
        WCHAR jdir[MAX_PATH] = {0};
        if (jet_setup_instance(L"mt", &inst, jdir, MAX_PATH)) {
            ULONG_PTR ses = 0, tbl = 0;
            ULONG db = 0, col = 0;
            int db_open = 0;
            WCHAR edb[MAX_PATH];
            _snwprintf(edb, MAX_PATH, L"%lsmt.edb", jdir);
            if (g_api.JetBeginSessionW(inst, &ses, NULL, NULL) == 0 &&
                g_api.JetCreateDatabaseW(ses, edb, NULL, &db, 0) == 0) {
                db_open = 1;
                if (g_api.JetCreateTableW(ses, db, L"T", 1, 80, &tbl) == 0) {
                    P8_JET_COLUMNDEF cd;
                    memset(&cd, 0, sizeof(cd));
                    cd.cbStruct = sizeof(cd); cd.coltyp = P8_JET_coltypLong; cd.cbMax = 4;
                    g_api.JetAddColumnW(ses, tbl, L"C", &cd, NULL, 0, &col);
                    DWORD v = 1;
                    while ((DWORD)(GetTickCount() - start) < 120u && v < 64u) {
                        if (g_api.JetPrepareUpdate(ses, tbl, P8_JET_prepInsert) == 0) {
                            g_api.JetSetColumn(ses, tbl, col, &v, sizeof(v), 0, NULL);
                            g_api.JetUpdate(ses, tbl, NULL, 0, NULL);
                        }
                        v++;
                    }
                    g_api.JetCloseTable(ses, tbl);
                }
                if (db_open) g_api.JetCloseDatabase(ses, db, 0);
            }
            if (ses) g_api.JetEndSession(ses, 0);
            g_api.JetTerm(inst);
            sf_rm_tree(jdir);
        }
    } else {
        Sleep(1);
    }
    return 0;
}

static void icu_scr_stage3b(sf_config_t *cfg) {
    HANDLE th[3] = {0};
    for (int i = 0; i < 3; i++)
        th[i] = CreateThread(NULL, 0, icu_scr_mt_worker, (void *)(uintptr_t)i, 0, NULL);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], INFINITE); CloseHandle(th[i]); }
    }
    sf_log_step(cfg, "icu_scr", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* ============================================================================
 * POOL 3: sat_dlls (chakra, inetcomm, msdrm, atmlib, gameux, dxtrans,
 *                   rtutils, winbrand, ntprint, shell32 ordinals_win26100)
 * ============================================================================ */

static void free_address_list(P8_ADDRESSLIST *al) {
    if (!al || !al->prgAdr) return;
    if (g_api.MimeOleGetAllocator) {
        P8_IMimeAllocator *volatile alloc = NULL;
        volatile DWORD exc = 0;
        SF_TRY {
            P8_IMimeAllocator *lalloc = NULL;
            if (SUCCEEDED(g_api.MimeOleGetAllocator((void **)&lalloc)) && lalloc) {
                alloc = lalloc;
                lalloc->lpVtbl->FreeAddressList(lalloc, al);
            }
        } SF_CATCH(exc) {} SF_TRY_END;
        (void)exc;
        if (alloc) alloc->lpVtbl->Release(alloc);
    }
    /* Fallback when FreeAddressList leaves prgAdr populated (no-op impl) */
    if (al->prgAdr) {
        for (ULONG i = 0; i < al->cAdrs; i++) {
            if (al->prgAdr[i].pszFriendly)  CoTaskMemFree(al->prgAdr[i].pszFriendly);
            if (al->prgAdr[i].pwszReserved) CoTaskMemFree(al->prgAdr[i].pwszReserved);
            if (al->prgAdr[i].pszEmail)     CoTaskMemFree(al->prgAdr[i].pszEmail);
        }
        CoTaskMemFree(al->prgAdr);
        al->prgAdr = NULL;
        al->cAdrs = 0;
    }
}

static void sat_dlls_stage1(sf_config_t *cfg) {
    const char *P = "sat_dlls";
    uint32_t step = 0;

    /* 1. chakra.dll boundary sweeps */
    if (g_api.JsCreateRuntime && g_api.JsCreateContext && g_api.JsSetCurrentContext &&
        g_api.JsRunScript && g_api.JsDisposeRuntime && g_api.JsConvertValueToString &&
        g_api.JsStringToPointer) {
        volatile UINT r_null = 99u;
        volatile DWORD exc_js = 0;
        SF_TRY { r_null = g_api.JsCreateRuntime(0, NULL, NULL); } SF_CATCH(exc_js) {} SF_TRY_END;
        (void)exc_js;
        void *rt = NULL;
        P8_JsRef ctx = NULL, res = NULL, strv = NULL;
        UINT r_cr = g_api.JsCreateRuntime(0, NULL, &rt);
        UINT r_cc = (r_cr == 0 && rt) ? g_api.JsCreateContext(rt, &ctx) : 99u;
        UINT r_sc = (r_cc == 0 && ctx) ? g_api.JsSetCurrentContext(ctx) : 99u;
        UINT r_run = 99u, r_syn = 99u;
        uint64_t h_out = 0;
        if (r_sc == 0) {
            r_run = g_api.JsRunScript(L"var a = 6 * 7; 'ans=' + a;", 0, L"s1.js", &res);
            if (r_run == 0 && res && g_api.JsConvertValueToString(res, &strv) == 0 && strv) {
                LPCWSTR ptr = NULL;
                size_t slen = 0;
                if (g_api.JsStringToPointer(strv, &ptr, &slen) == 0 && ptr)
                    h_out = sf_hash_bytes(ptr, slen * sizeof(WCHAR));
            }
            P8_JsRef badr = NULL, exc = NULL;
            r_syn = g_api.JsRunScript(L"function ( { @@@", 1, L"bad.js", &badr);
            if (g_api.JsGetAndClearException) g_api.JsGetAndClearException(&exc);
            g_api.JsSetCurrentContext(NULL);
        }
        UINT r_disp = rt ? g_api.JsDisposeRuntime(rt) : 99u;
        sf_log_step(cfg, P, 0, step++, "chakra_s1", (int64_t)r_run, 0,
                    "null=%u,cr=%u,cc=%u,syn=%u,disp=%u,h=%016llx",
                    r_null, r_cr, r_cc, r_syn, r_disp, (unsigned long long)h_out);
    } else {
        sf_log_step(cfg, P, 0, step++, "chakra_s1", 0, 0, "skip=1");
    }

    /* 2. inetcomm.dll (MimeOleCreateMessage, PropertySet, RFC822 parser) */
    if (g_api.MimeOleCreateMessage) {
        IUnknown *msg = NULL;
        volatile DWORD seh = 0;
        volatile HRESULT hr_bad = E_FAIL;
        SF_TRY {
            /* Pass NULL ppMessage (never bogus pUnkOuter=0x1, whose Release AVs outside SF_TRY on Win11). */
            hr_bad = g_api.MimeOleCreateMessage(NULL, NULL);
        } SF_CATCH(seh) {} SF_TRY_END;
        HRESULT hr_ok = g_api.MimeOleCreateMessage(NULL, (void **)&msg);
        HRESULT hr_qi = E_FAIL;
        if (SUCCEEDED(hr_ok) && msg) {
            IUnknown *u2 = NULL;
            hr_qi = IUnknown_QueryInterface(msg, &kIID_UnknownBogus, (void **)&u2);
            if (SUCCEEDED(hr_qi) && u2) IUnknown_Release(u2);
            IUnknown_Release(msg);
        }
        sf_log_step(cfg, P, 0, step++, "inetcomm_msg", (int64_t)hr_ok, 0,
                    "bad=0x%lx,qi=0x%lx,seh=0x%08lx",
                    (unsigned long)hr_bad, (unsigned long)hr_qi, (unsigned long)seh);
    } else {
        sf_log_step(cfg, P, 0, step++, "inetcomm_msg", 0, 0, "skip=1");
    }

    if (g_api.MimeOleCreatePropertySet && g_api.MimeOleParseRfc822Address) {
        IUnknown *ps = NULL;
        HRESULT hr_ps = g_api.MimeOleCreatePropertySet(NULL, (void **)&ps);
        if (SUCCEEDED(hr_ps) && ps) IUnknown_Release(ps);
        P8_ADDRESSLIST al;
        memset(&al, 0, sizeof(al));
        volatile DWORD seh = 0;
        volatile HRESULT hr_adr = E_FAIL;
        SF_TRY {
            hr_adr = g_api.MimeOleParseRfc822Address(0x00000008u, 0, kSeedRfc822, &al);
        } SF_CATCH(seh) {} SF_TRY_END;
        ULONG cadr = al.cAdrs;
        free_address_list(&al);
        sf_log_step(cfg, P, 0, step++, "inetcomm_rfc822", (int64_t)hr_adr, 0,
                    "ps=0x%lx,n=%lu,seh=0x%08lx", (unsigned long)hr_ps,
                    (unsigned long)cadr, (unsigned long)seh);
    } else {
        sf_log_step(cfg, P, 0, step++, "inetcomm_rfc822", 0, 0, "skip=1");
    }

    /* 3. msdrm.dll (DRMIsActivated, DRMGetClientVersion, DRMCloseSession) */
    if (g_api.DRMIsActivated && g_api.DRMGetClientVersion && g_api.DRMCloseSession) {
        volatile DWORD seh = 0;
        volatile HRESULT h1 = E_FAIL, h2 = E_FAIL, h3 = E_FAIL;
        P8_DRM_CLIENT_VERSION_INFO vi;
        memset(&vi, 0, sizeof(vi));
        vi.uStructVersion = 1;
        SF_TRY {
            h1 = g_api.DRMIsActivated(0, 0, NULL);
            h2 = g_api.DRMGetClientVersion(&vi);
            h3 = g_api.DRMCloseSession(0);
        } SF_CATCH(seh) {} SF_TRY_END;
        sf_log_step(cfg, P, 0, step++, "msdrm_s1", (int64_t)h1, 0,
                    "ver=0x%lx,cls=0x%lx,seh=0x%08lx",
                    (unsigned long)h2, (unsigned long)h3, (unsigned long)seh);
    } else {
        sf_log_step(cfg, P, 0, step++, "msdrm_s1", 0, 0, "skip=1");
    }

    /* 4. atmlib.dll (ATMProperlyLoaded, ATMGetVersion) */
    if (g_api.ATMProperlyLoaded) {
        BOOL ld = g_api.ATMProperlyLoaded();
        WORD ver = g_api.ATMGetVersion ? g_api.ATMGetVersion() : 0;
        sf_log_step(cfg, P, 0, step++, "atmlib_s1", (int64_t)ld, 0, "ver=0x%x", (unsigned)ver);
    } else {
        sf_log_step(cfg, P, 0, step++, "atmlib_s1", 0, 0, "skip=1");
    }

    /* 5. gameux.dll (CLSID_GameExplorer safe QI) */
    {
        IUnknown *ge = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_GameExplorer, NULL, CLSCTX_INPROC_SERVER,
                                      &IID_IUnknown, (void **)&ge);
        HRESULT q1 = E_FAIL, q2 = E_FAIL, qb = E_FAIL;
        if (SUCCEEDED(hr) && ge) {
            IUnknown *p1 = NULL, *p2 = NULL, *pb = NULL;
            q1 = IUnknown_QueryInterface(ge, &kIID_IGameExplorer, (void **)&p1);
            if (SUCCEEDED(q1) && p1) IUnknown_Release(p1);
            q2 = IUnknown_QueryInterface(ge, &kIID_IGameExplorer2, (void **)&p2);
            if (SUCCEEDED(q2) && p2) IUnknown_Release(p2);
            qb = IUnknown_QueryInterface(ge, &kIID_UnknownBogus, (void **)&pb);
            if (SUCCEEDED(qb) && pb) IUnknown_Release(pb);
            IUnknown_Release(ge);
        }
        sf_log_step(cfg, P, 0, step++, "gameux_qi", (int64_t)hr, 0,
                    "q1=0x%lx,q2=0x%lx,qb=0x%lx",
                    (unsigned long)q1, (unsigned long)q2, (unsigned long)qb);
    }

    /* 6. dxtrans.dll (DllGetClassObject + safe QI + LockServer) */
    if (g_api.DxTransDllGetClassObject && g_api.DxTransDllCanUnloadNow) {
        IClassFactory *cf = NULL;
        HRESULT hr_bad = g_api.DxTransDllGetClassObject(&kIID_UnknownBogus, &IID_IClassFactory, (void **)&cf);
        HRESULT hr_ok  = g_api.DxTransDllGetClassObject(&kCLSID_DXTransformFactory, &IID_IClassFactory, (void **)&cf);
        HRESULT hr_ci = E_FAIL, hr_lk = E_FAIL;
        if (SUCCEEDED(hr_ok) && cf) {
            IUnknown *inst = NULL;
            hr_lk = IClassFactory_LockServer(cf, TRUE);
            IClassFactory_LockServer(cf, FALSE);
            hr_ci = IClassFactory_CreateInstance(cf, NULL, &kIID_UnknownBogus, (void **)&inst);
            if (SUCCEEDED(hr_ci) && inst) IUnknown_Release(inst);
            IClassFactory_Release(cf);
        }
        HRESULT hr_un = g_api.DxTransDllCanUnloadNow();
        sf_log_step(cfg, P, 0, step++, "dxtrans_s1", (int64_t)hr_ok, 0,
                    "bad=0x%lx,ci=0x%lx,lk=0x%lx,un=0x%lx",
                    (unsigned long)hr_bad, (unsigned long)hr_ci,
                    (unsigned long)hr_lk, (unsigned long)hr_un);
    } else {
        sf_log_step(cfg, P, 0, step++, "dxtrans_s1", 0, 0, "skip=1");
    }

    /* 7. rtutils.dll + winbrand.dll + ntprint.dll (p4_satellites / p4_tail_w1 / p4_tail_w2) */
    if (g_api.TraceRegisterExW && g_api.TraceDeregisterW) {
        DWORD tid = g_api.TraceRegisterExW(L"TitaniaFuzz1440", 0);
        DWORD r_d = (tid != 0xFFFFFFFFu) ? g_api.TraceDeregisterW(tid) : 1u;
        volatile DWORD r_b = 0;
        volatile DWORD exc_rt = 0;
        SF_TRY { r_b = g_api.TraceDeregisterW(0xFFFFFFFFu); } SF_CATCH(exc_rt) { r_b = exc_rt; } SF_TRY_END;
        sf_log_step(cfg, P, 0, step++, "rtutils_s1", (int64_t)(tid != 0xFFFFFFFFu), 0,
                    "d=%lu,b=%lu", (unsigned long)r_d, (unsigned long)r_b);
    } else {
        sf_log_step(cfg, P, 0, step++, "rtutils_s1", 0, 0, "skip=1");
    }

    if (g_api.BrandingFormatString) {
        LPWSTR s1 = g_api.BrandingFormatString(L"StaticBrand_1440");
        LPWSTR s2 = g_api.BrandingFormatString(L"%WINDOWS_GENERIC%");
        uint64_t h1 = s1 ? sf_hash_bytes(s1, wcslen(s1) * sizeof(WCHAR)) : 0;
        uint64_t h2 = s2 ? sf_hash_bytes(s2, wcslen(s2) * sizeof(WCHAR)) : 0;
        if (s1) GlobalFree(s1);
        if (s2) GlobalFree(s2);
        sf_log_step(cfg, P, 0, step++, "winbrand_s1", (int64_t)((s1 != NULL) | ((s2 != NULL) << 1)), 0,
                    "h1=%016llx,h2=%016llx", (unsigned long long)h1, (unsigned long long)h2);
    } else {
        sf_log_step(cfg, P, 0, step++, "winbrand_s1", 0, 0, "skip=1");
    }

    /* p4_tail_w1.cpp: winbrand!BrandingFormatStringForEdition & BrandingLoadString */
    if (g_api.BrandingFormatStringForEdition && g_api.BrandingLoadString) {
        LPWSTR se = g_api.BrandingFormatStringForEdition(L"Ed_%WINDOWS_GENERIC%", L"Professional", 0);
        uint64_t he = se ? sf_hash_bytes(se, wcslen(se) * sizeof(WCHAR)) : 0;
        if (se) GlobalFree(se);
        WCHAR lb[64] = {0};
        int r_bad = g_api.BrandingLoadString(L"", 10, lb, 64);
        int r_ok  = g_api.BrandingLoadString(L"Basebrd", 10, lb, 64);
        sf_log_step(cfg, P, 0, step++, "winbrand_w1_s1", (int64_t)(se != NULL), 0,
                    "he=%016llx,rb=%d,ro=%d", (unsigned long long)he, r_bad, r_ok > 0 ? 1 : 0);
    } else {
        sf_log_step(cfg, P, 0, step++, "winbrand_w1_s1", 0, 0, "skip=1");
    }

    if (g_api.PSetupThisPlatform && g_api.PSetupCreatePrinterDeviceInfoList &&
        g_api.PSetupDestroyPrinterDeviceInfoList) {
        DWORD plat = g_api.PSetupThisPlatform();
        HANDLE dl = g_api.PSetupCreatePrinterDeviceInfoList(NULL);
        BOOL des = (dl && dl != INVALID_HANDLE_VALUE)
            ? g_api.PSetupDestroyPrinterDeviceInfoList(dl) : FALSE;
        sf_log_step(cfg, P, 0, step++, "ntprint_s1", (int64_t)(plat != 0), 0,
                    "dl=%d,des=%d", (dl && dl != INVALID_HANDLE_VALUE) ? 1 : 0, des ? 1 : 0);
    } else {
        sf_log_step(cfg, P, 0, step++, "ntprint_s1", 0, 0, "skip=1");
    }

    /* 8. ordinals_win26100.cpp safe shell32 ordinal spot-checks (#128, #145, #159, #251, #703) */
    if (g_api.OrdPathIsDirectoryW && g_api.OrdPathRemoveArgsW && g_api.OrdGUIDFromStringA &&
        g_api.OrdPathFindOnPathW && g_api.OrdShellDllGetClassObject) {
        BOOL d_ok  = g_api.OrdPathIsDirectoryW(g_tmp_root);
        BOOL d_bad = g_api.OrdPathIsDirectoryW(L"Z:\\no_such_1440_dir");
        WCHAR cmd[64];
        wcscpy(cmd, L"foo.exe /arg1 /arg2");
        g_api.OrdPathRemoveArgsW(cmd);
        GUID g, g_fail;
        memset(&g, 0, sizeof(g));
        memset(&g_fail, 0, sizeof(g_fail));
        BOOL g_ok  = g_api.OrdGUIDFromStringA("{9A5EA990-3034-4D6F-9128-01F3C61022BC}", &g);
        BOOL g_bad = g_api.OrdGUIDFromStringA("not-a-guid", &g_fail);
        WCHAR fn[64];
        wcscpy(fn, L"no_such_1440_bin.exe");
        BOOL fp = g_api.OrdPathFindOnPathW(fn, NULL);
        void *cf = NULL;
        HRESULT hr_co = g_api.OrdShellDllGetClassObject(&kIID_UnknownBogus, &IID_IClassFactory, &cf);
        if (SUCCEEDED(hr_co) && cf) IUnknown_Release((IUnknown *)cf);
        sf_log_step(cfg, P, 0, step++, "ord_shell32_s1",
                    (int64_t)((d_ok ? 1 : 0) | (d_bad ? 2 : 0) | (g_ok ? 4 : 0) | (g_bad ? 8 : 0) | (fp ? 16 : 0)),
                    0, "h=%016llx,g=%016llx,co=0x%lx",
                    (unsigned long long)sf_hash_bytes(cmd, wcslen(cmd) * sizeof(WCHAR)),
                    (unsigned long long)sf_hash_bytes(&g, sizeof(g)),
                    (unsigned long)hr_co);
    } else {
        sf_log_step(cfg, P, 0, step++, "ord_shell32_s1", 0, 0, "skip=1");
    }
}

static void sat_dlls_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *P = "sat_dlls";
    sf_rng_t rng;
    sf_rng_seed(&rng, seed ^ 0xC3300003ULL);

    void *js_rt = NULL;
    P8_JsRef js_ctx = NULL;
    IUnknown *msgs[2] = {0};
    DWORD traces[2] = { 0xFFFFFFFFu, 0xFFFFFFFFu };

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t op = sf_rng_u32(&rng) % 7u;
        uint32_t si = sf_rng_u32(&rng) & 1u;
        uint32_t val = sf_rng_u32(&rng) % 256u;
        sf_set_ctx(cfg, P, seed, step, "s2");

        if (op == 0) {
            if (g_api.JsCreateRuntime && g_api.JsCreateContext && g_api.JsSetCurrentContext &&
                g_api.JsRunScript && g_api.JsDisposeRuntime && g_api.JsConvertValueToString &&
                g_api.JsStringToPointer) {
                if (!js_rt) {
                    UINT r = g_api.JsCreateRuntime(0, NULL, &js_rt);
                    if (r == 0 && js_rt) g_api.JsCreateContext(js_rt, &js_ctx);
                    sf_log_step(cfg, P, seed, step, "chakra_init", (int64_t)r, 0, "ok=%d", js_ctx ? 1 : 0);
                } else {
                    WCHAR src[64];
                    _snwprintf(src, 64, L"var v = %u; (v * 3 + 1) + '';", val);
                    g_api.JsSetCurrentContext(js_ctx);
                    P8_JsRef res = NULL, sv = NULL;
                    UINT r = g_api.JsRunScript(src, step, L"s2.js", &res);
                    uint64_t h = 0;
                    if (r == 0 && res && g_api.JsConvertValueToString(res, &sv) == 0 && sv) {
                        LPCWSTR p = NULL; size_t l = 0;
                        if (g_api.JsStringToPointer(sv, &p, &l) == 0 && p)
                            h = sf_hash_bytes(p, l * sizeof(WCHAR));
                    }
                    g_api.JsSetCurrentContext(NULL);
                    sf_log_step(cfg, P, seed, step, "chakra_eval", (int64_t)r, 0,
                                "h=%016llx", (unsigned long long)h);
                }
            } else {
                sf_log_step(cfg, P, seed, step, "chakra_op", 0, 0, "skip=1");
            }
        } else if (op == 1) {
            if (g_api.MimeOleCreateMessage) {
                if (msgs[si]) { IUnknown_Release(msgs[si]); msgs[si] = NULL; }
                HRESULT hr = g_api.MimeOleCreateMessage(NULL, (void **)&msgs[si]);
                sf_log_step(cfg, P, seed, step, "inet_msg_new", (int64_t)hr, 0, "si=%u", si);
            } else {
                sf_log_step(cfg, P, seed, step, "inet_msg_new", 0, 0, "skip=1");
            }
        } else if (op == 2) {
            if (g_api.TraceRegisterExW && g_api.TraceDeregisterW) {
                if (traces[si] != 0xFFFFFFFFu) {
                    DWORD rd = g_api.TraceDeregisterW(traces[si]);
                    traces[si] = 0xFFFFFFFFu;
                    sf_log_step(cfg, P, seed, step, "rtutils_dereg", (int64_t)rd, 0, "si=%u", si);
                } else {
                    WCHAR nm[32];
                    _snwprintf(nm, 32, L"FuzzT_%u", val);
                    traces[si] = g_api.TraceRegisterExW(nm, 0);
                    sf_log_step(cfg, P, seed, step, "rtutils_reg",
                                (int64_t)(traces[si] != 0xFFFFFFFFu), 0, "si=%u", si);
                }
            } else {
                sf_log_step(cfg, P, seed, step, "rtutils_op", 0, 0, "skip=1");
            }
        } else if (op == 3) {
            if (g_api.DxTransDllGetClassObject) {
                IClassFactory *cf = NULL;
                HRESULT hr = g_api.DxTransDllGetClassObject(&kCLSID_DXTransformFactory,
                                                            &IID_IClassFactory, (void **)&cf);
                if (SUCCEEDED(hr) && cf) IClassFactory_Release(cf);
                sf_log_step(cfg, P, seed, step, "dxtrans_cf", (int64_t)hr, 0, "ok=1");
            } else {
                sf_log_step(cfg, P, seed, step, "dxtrans_cf", 0, 0, "skip=1");
            }
        } else if (op == 4) {
            if (g_api.BrandingFormatString) {
                WCHAR fmt[48];
                _snwprintf(fmt, 48, L"Item_%u_%%WINDOWS_GENERIC%%", val);
                LPWSTR out = (g_api.BrandingFormatStringForEdition && (val & 1u))
                    ? g_api.BrandingFormatStringForEdition(fmt, L"Professional", 0)
                    : g_api.BrandingFormatString(fmt);
                uint64_t h = out ? sf_hash_bytes(out, wcslen(out) * sizeof(WCHAR)) : 0;
                if (out) GlobalFree(out);
                sf_log_step(cfg, P, seed, step, "winbrand_fmt", (int64_t)(out != NULL), 0,
                            "h=%016llx", (unsigned long long)h);
            } else {
                sf_log_step(cfg, P, seed, step, "winbrand_fmt", 0, 0, "skip=1");
            }
        } else if (op == 5) {
            if (g_api.DRMIsActivated && g_api.ATMProperlyLoaded) {
                volatile HRESULT hr = E_FAIL;
                volatile DWORD exc = 0;
                SF_TRY { hr = g_api.DRMIsActivated(0, val & 3u, NULL); } SF_CATCH(exc) { hr = (HRESULT)exc; } SF_TRY_END;
                BOOL atm = g_api.ATMProperlyLoaded();
                sf_log_step(cfg, P, seed, step, "drm_atm", (int64_t)hr, 0, "atm=%d,seh=0x%08lx",
                            atm ? 1 : 0, (unsigned long)exc);
            } else {
                sf_log_step(cfg, P, seed, step, "drm_atm", 0, 0, "skip=1");
            }
        } else {
            if (g_api.OrdPathRemoveArgsW && g_api.OrdGUIDFromStringA) {
                WCHAR s[48];
                _snwprintf(s, 48, L"app%u.exe -f %u", val, val);
                g_api.OrdPathRemoveArgsW(s);
                GUID g;
                memset(&g, 0, sizeof(g));
                char gs[48];
                snprintf(gs, sizeof(gs), "{%08X-3034-4D6F-9128-01F3C61022BC}", (unsigned)val);
                BOOL ok = g_api.OrdGUIDFromStringA(gs, &g);
                sf_log_step(cfg, P, seed, step, "ord_s2", (int64_t)ok, 0,
                            "h=%016llx,g=%016llx",
                            (unsigned long long)sf_hash_bytes(s, wcslen(s) * sizeof(WCHAR)),
                            (unsigned long long)sf_hash_bytes(&g, sizeof(g)));
            } else {
                sf_log_step(cfg, P, seed, step, "ord_s2", 0, 0, "skip=1");
            }
        }
    }

    if (js_rt) {
        g_api.JsSetCurrentContext(NULL);
        g_api.JsDisposeRuntime(js_rt);
    }
    for (int i = 0; i < 2; i++) {
        if (msgs[i]) IUnknown_Release(msgs[i]);
        if (traces[i] != 0xFFFFFFFFu && g_api.TraceDeregisterW)
            g_api.TraceDeregisterW(traces[i]);
    }
}

static void sat_dlls_stage3a(sf_config_t *cfg) {
    const char *P = "sat_dlls";
    uint32_t step = 0;
    sf_rng_t rng;
    sf_rng_seed(&rng, 0x3A031440ULL);

    /* Mutated JS strings -> Chakra JsRunScript (bounded printable ASCII, no loops) */
    void *rt = NULL;
    P8_JsRef ctx = NULL;
    int chakra_ok = 0;
    if (g_api.JsCreateRuntime && g_api.JsCreateContext && g_api.JsSetCurrentContext &&
        g_api.JsRunScript && g_api.JsDisposeRuntime && g_api.JsGetAndClearException) {
        if (g_api.JsCreateRuntime(0, NULL, &rt) == 0 && rt &&
            g_api.JsCreateContext(rt, &ctx) == 0 && ctx)
            chakra_ok = 1;
    }

    for (uint32_t i = 0; i < cfg->num_seeds; i++) {
        uint8_t buf[64];
        memset(buf, 0, sizeof(buf));
        size_t sl = sizeof(kSeedJs) - 1;
        memcpy(buf, kSeedJs, sl);
        size_t len = sf_mutate_blob(&rng, buf, sl, 48);
        WCHAR wjs[56];
        for (size_t k = 0; k < len; k++) wjs[k] = (WCHAR)(0x20u + (buf[k] % 95u));
        wjs[len] = 0;
        if (chakra_ok) {
            volatile DWORD seh = 0;
            volatile UINT r = 99u;
            SF_TRY {
                g_api.JsSetCurrentContext(ctx);
                P8_JsRef res = NULL, exc = NULL;
                r = g_api.JsRunScript(wjs, 100u + i, L"fuzz.js", &res);
                if (r != 0) g_api.JsGetAndClearException(&exc);
                g_api.JsSetCurrentContext(NULL);
            } SF_CATCH(seh) {} SF_TRY_END;
            sf_log_step(cfg, P, 0, 5000u + step++, "blob_js", (int64_t)(r == 0 ? 0 : 1), 0,
                        "seh=0x%08lx", (unsigned long)seh);
        } else {
            sf_log_step(cfg, P, 0, 5000u + step++, "blob_js", 0, 0, "skip=1");
        }
    }
    if (rt) {
        g_api.JsSetCurrentContext(NULL);
        g_api.JsDisposeRuntime(rt);
    }

    /* Mutated RFC822 MIME address headers -> MimeOleParseRfc822Address */
    for (uint32_t i = 0; i < cfg->num_seeds; i++) {
        uint8_t buf[96];
        memset(buf, 0, sizeof(buf));
        size_t sl = sizeof(kSeedRfc822) - 1;
        memcpy(buf, kSeedRfc822, sl);
        size_t len = sf_mutate_blob(&rng, buf, sl, 72);
        buf[len] = 0;
        if (g_api.MimeOleParseRfc822Address) {
            P8_ADDRESSLIST al;
            memset(&al, 0, sizeof(al));
            volatile DWORD seh = 0;
            volatile HRESULT hr = E_FAIL;
            SF_TRY { hr = g_api.MimeOleParseRfc822Address(0x00000008u, 0, (const char *)buf, &al); }
            SF_CATCH(seh) {} SF_TRY_END;
            ULONG n = al.cAdrs;
            free_address_list(&al);
            sf_log_step(cfg, P, 0, 5000u + step++, "blob_rfc822", (int64_t)hr, 0,
                        "n=%lu,seh=0x%08lx", (unsigned long)n, (unsigned long)seh);
        } else {
            sf_log_step(cfg, P, 0, 5000u + step++, "blob_rfc822", 0, 0, "skip=1");
        }
    }
}

static DWORD WINAPI sat_dlls_mt_worker(void *arg) {
    DWORD idx = (DWORD)(uintptr_t)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    DWORD start = GetTickCount();
    while ((DWORD)(GetTickCount() - start) < 120u) {
        if (idx == 0 && g_api.BrandingFormatString) {
            LPWSTR s = g_api.BrandingFormatString(L"MT_%WINDOWS_GENERIC%");
            if (s) GlobalFree(s);
        } else if (idx == 1 && g_api.MimeOleCreateMessage) {
            IUnknown *m = NULL;
            if (SUCCEEDED(g_api.MimeOleCreateMessage(NULL, (void **)&m)) && m)
                IUnknown_Release(m);
        } else if (g_api.OrdGUIDFromStringA && g_api.OrdPathRemoveArgsW) {
            GUID g;
            g_api.OrdGUIDFromStringA("{9A5EA990-3034-4D6F-9128-01F3C61022BC}", &g);
            WCHAR b[32] = L"x.exe arg";
            g_api.OrdPathRemoveArgsW(b);
        } else {
            Sleep(1);
        }
    }
    CoUninitialize();
    return 0;
}

static void sat_dlls_stage3b(sf_config_t *cfg) {
    HANDLE th[3] = {0};
    for (int i = 0; i < 3; i++)
        th[i] = CreateThread(NULL, 0, sat_dlls_mt_worker, (void *)(uintptr_t)i, 0, NULL);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], INFINITE); CloseHandle(th[i]); }
    }
    sf_log_step(cfg, "sat_dlls", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* ============================================================================
 * Main Entry Point
 * ============================================================================ */

int main(int argc, char **argv) {
    sf_config_t cfg;
    int prc = sf_parse_args(&cfg, argc, argv);
    if (prc > 0) return 0;
    if (prc < 0) return 2;

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    init_api();
    sf_veh_begin();

    if (!sf_make_temp_dir(g_tmp_root, MAX_PATH, L"p8r9_fuzz")) {
        fprintf(stderr, "FAIL: sf_make_temp_dir failed\n");
        return 1;
    }
    WideCharToMultiByte(CP_ACP, 0, g_tmp_root, -1, g_tmp_root_a, MAX_PATH, NULL, NULL);

    HANDLE wd_h = sf_watchdog_start(&cfg);

    if (sf_pool_enabled(&cfg, "app_msi")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) app_msi_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                app_msi_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            app_msi_stage3a(&cfg);
            app_msi_stage3b(&cfg);
        }
    }

    if (sf_pool_enabled(&cfg, "icu_scr")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) icu_scr_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                icu_scr_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            icu_scr_stage3a(&cfg);
            icu_scr_stage3b(&cfg);
        }
    }

    if (sf_pool_enabled(&cfg, "sat_dlls")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) sat_dlls_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                sat_dlls_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            sat_dlls_stage3a(&cfg);
            sat_dlls_stage3b(&cfg);
        }
    }

    sf_watchdog_stop(wd_h);
    sf_veh_end();
    sf_rm_tree(g_tmp_root);
    CoUninitialize();

    if (cfg.failures == 0) {
        if (!cfg.diff_log) {
            printf("TEST_P8R9_FUZZ_INST_SAT_1440 OK (seeds=%llu steps=%llu)\n",
                   (unsigned long long)cfg.total_seeds,
                   (unsigned long long)cfg.total_steps);
        }
        return 0;
    }
    fprintf(stderr, "TEST_P8R9_FUZZ_INST_SAT_1440 FAILED (%u failures)\n", cfg.failures);
    return 1;
}
