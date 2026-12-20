/*
 * Wave 1320 regression test: scrrun:dictionary, scrrun:filesystem, scrobj:scrobj
 * Win11 10.0.26100 conformance closure (-225 Win11 BUGs -> 0) + ActiveScript::Clone.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <dispex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

#define CTL_E_ILLEGALFUNCTIONCALL ((HRESULT)0x800A0005L)
#define CTL_E_FILENOTFOUND        ((HRESULT)0x800A0035L)
#define CTL_E_BADFILEMODE         ((HRESULT)0x800A0036L)
#define CTL_E_FILEALREADYEXISTS   ((HRESULT)0x800A003AL)
#define CTL_E_ENDOFFILE           ((HRESULT)0x800A003EL)
#define CTL_E_DEVICEUNAVAILABLE   ((HRESULT)0x800A0044L)
#define CTL_E_PERMISSIONDENIED    ((HRESULT)0x800A0046L)
#define CTL_E_PATHNOTFOUND        ((HRESULT)0x800A004CL)
#define CTL_E_KEY_ALREADY_EXISTS  ((HRESULT)0x800A01C9L)

static const GUID CLSID_Dictionary_t       = { 0xEE09B103, 0x97E0, 0x11CF, { 0x97, 0x8F, 0x00, 0xA0, 0x24, 0x63, 0xE0, 0x6F } };
static const GUID IID_IDictionary_t        = { 0x42C642C1, 0x97E1, 0x11CF, { 0x97, 0x8F, 0x00, 0xA0, 0x24, 0x63, 0xE0, 0x6F } };
static const GUID CLSID_FileSystemObject_t = { 0x0D43FE01, 0xF093, 0x11CF, { 0x89, 0x40, 0x00, 0xA0, 0xC9, 0x05, 0x42, 0x28 } };
static const GUID IID_IFileSystem3_t       = { 0x2A0B9D10, 0x4B87, 0x11D3, { 0xA9, 0x7A, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F } };
static const GUID IID_IFolder_t            = { 0xC7C3F5A2, 0x88A3, 0x11D0, { 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0 } };
static const GUID IID_IFile_t              = { 0xC7C3F5A4, 0x88A3, 0x11D0, { 0xAB, 0xCB, 0x00, 0xA0, 0xC9, 0x0F, 0xFF, 0xC0 } };

/* ---- Minimal scrrun COM ABI declarations ---- */
typedef struct IDictionaryT IDictionaryT;
typedef struct IDictionaryTVtbl {
    HRESULT (WINAPI *QueryInterface)(IDictionaryT *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDictionaryT *);
    ULONG   (WINAPI *Release)(IDictionaryT *);
    HRESULT (WINAPI *GetTypeInfoCount)(IDictionaryT *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IDictionaryT *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IDictionaryT *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IDictionaryT *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *putref_Item)(IDictionaryT *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *put_Item)(IDictionaryT *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *get_Item)(IDictionaryT *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *Add)(IDictionaryT *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *get_Count)(IDictionaryT *, LONG *);
    HRESULT (WINAPI *Exists)(IDictionaryT *, VARIANT *, VARIANT_BOOL *);
    HRESULT (WINAPI *Items)(IDictionaryT *, VARIANT *);
    HRESULT (WINAPI *put_Key)(IDictionaryT *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *Keys)(IDictionaryT *, VARIANT *);
    HRESULT (WINAPI *Remove)(IDictionaryT *, VARIANT *);
    HRESULT (WINAPI *RemoveAll)(IDictionaryT *);
    HRESULT (WINAPI *put_CompareMode)(IDictionaryT *, LONG);
    HRESULT (WINAPI *get_CompareMode)(IDictionaryT *, LONG *);
    HRESULT (WINAPI *_NewEnum)(IDictionaryT *, IUnknown **);
    HRESULT (WINAPI *get_HashVal)(IDictionaryT *, VARIANT *, VARIANT *);
} IDictionaryTVtbl;
struct IDictionaryT { const IDictionaryTVtbl *lpVtbl; };

typedef struct ITextStreamT ITextStreamT;
typedef struct ITextStreamTVtbl {
    HRESULT (WINAPI *QueryInterface)(ITextStreamT *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITextStreamT *);
    ULONG   (WINAPI *Release)(ITextStreamT *);
    HRESULT (WINAPI *GetTypeInfoCount)(ITextStreamT *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ITextStreamT *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ITextStreamT *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ITextStreamT *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Line)(ITextStreamT *, LONG *);
    HRESULT (WINAPI *get_Column)(ITextStreamT *, LONG *);
    HRESULT (WINAPI *get_AtEndOfStream)(ITextStreamT *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_AtEndOfLine)(ITextStreamT *, VARIANT_BOOL *);
    HRESULT (WINAPI *Read)(ITextStreamT *, LONG, BSTR *);
    HRESULT (WINAPI *ReadLine)(ITextStreamT *, BSTR *);
    HRESULT (WINAPI *ReadAll)(ITextStreamT *, BSTR *);
    HRESULT (WINAPI *Write)(ITextStreamT *, BSTR);
    HRESULT (WINAPI *WriteLine)(ITextStreamT *, BSTR);
    HRESULT (WINAPI *WriteBlankLines)(ITextStreamT *, LONG);
    HRESULT (WINAPI *Skip)(ITextStreamT *, LONG);
    HRESULT (WINAPI *SkipLine)(ITextStreamT *);
    HRESULT (WINAPI *Close)(ITextStreamT *);
} ITextStreamTVtbl;
struct ITextStreamT { const ITextStreamTVtbl *lpVtbl; };

typedef struct IDriveT IDriveT;
typedef struct IDriveTVtbl {
    HRESULT (WINAPI *QueryInterface)(IDriveT *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDriveT *);
    ULONG   (WINAPI *Release)(IDriveT *);
    HRESULT (WINAPI *GetTypeInfoCount)(IDriveT *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IDriveT *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IDriveT *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IDriveT *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Path)(IDriveT *, BSTR *);
    HRESULT (WINAPI *get_DriveLetter)(IDriveT *, BSTR *);
    HRESULT (WINAPI *get_ShareName)(IDriveT *, BSTR *);
    HRESULT (WINAPI *get_DriveType)(IDriveT *, LONG *);
    HRESULT (WINAPI *get_RootFolder)(IDriveT *, void **);
    HRESULT (WINAPI *get_AvailableSpace)(IDriveT *, VARIANT *);
    HRESULT (WINAPI *get_FreeSpace)(IDriveT *, VARIANT *);
    HRESULT (WINAPI *get_TotalSize)(IDriveT *, VARIANT *);
} IDriveTVtbl;
struct IDriveT { const IDriveTVtbl *lpVtbl; };

typedef struct IFileT IFileT;
typedef struct IFolderT IFolderT;
typedef struct IFolderCollT IFolderCollT;
typedef struct IFileCollT IFileCollT;

typedef struct IFolderCollTVtbl {
    HRESULT (WINAPI *QueryInterface)(IFolderCollT *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IFolderCollT *);
    ULONG   (WINAPI *Release)(IFolderCollT *);
    void   *disp[4];
    HRESULT (WINAPI *Add)(IFolderCollT *, BSTR, IFolderT **);
    HRESULT (WINAPI *get_Item)(IFolderCollT *, VARIANT, IFolderT **);
    HRESULT (WINAPI *get__NewEnum)(IFolderCollT *, IUnknown **);
    HRESULT (WINAPI *get_Count)(IFolderCollT *, LONG *);
} IFolderCollTVtbl;
struct IFolderCollT { const IFolderCollTVtbl *lpVtbl; };

typedef struct IFileCollTVtbl {
    HRESULT (WINAPI *QueryInterface)(IFileCollT *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IFileCollT *);
    ULONG   (WINAPI *Release)(IFileCollT *);
    void   *disp[4];
    HRESULT (WINAPI *get_Item)(IFileCollT *, VARIANT, IFileT **);
    HRESULT (WINAPI *get__NewEnum)(IFileCollT *, IUnknown **);
    HRESULT (WINAPI *get_Count)(IFileCollT *, LONG *);
} IFileCollTVtbl;
struct IFileCollT { const IFileCollTVtbl *lpVtbl; };

typedef struct IFileTVtbl {
    HRESULT (WINAPI *QueryInterface)(IFileT *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IFileT *);
    ULONG   (WINAPI *Release)(IFileT *);
    void   *disp[4];
    HRESULT (WINAPI *get_Path)(IFileT *, BSTR *);
    HRESULT (WINAPI *get_Name)(IFileT *, BSTR *);
    HRESULT (WINAPI *put_Name)(IFileT *, BSTR);
    HRESULT (WINAPI *get_ShortPath)(IFileT *, BSTR *);
    HRESULT (WINAPI *get_ShortName)(IFileT *, BSTR *);
    HRESULT (WINAPI *get_Drive)(IFileT *, IDriveT **);
    HRESULT (WINAPI *get_ParentFolder)(IFileT *, IFolderT **);
    HRESULT (WINAPI *get_Attributes)(IFileT *, LONG *);
    HRESULT (WINAPI *put_Attributes)(IFileT *, LONG);
    HRESULT (WINAPI *get_DateCreated)(IFileT *, DATE *);
    HRESULT (WINAPI *get_DateLastModified)(IFileT *, DATE *);
    HRESULT (WINAPI *get_DateLastAccessed)(IFileT *, DATE *);
    HRESULT (WINAPI *get_Size)(IFileT *, VARIANT *);
    HRESULT (WINAPI *get_Type)(IFileT *, BSTR *);
    HRESULT (WINAPI *Delete)(IFileT *, VARIANT_BOOL);
    HRESULT (WINAPI *Copy)(IFileT *, BSTR, VARIANT_BOOL);
    HRESULT (WINAPI *Move)(IFileT *, BSTR);
    HRESULT (WINAPI *OpenAsTextStream)(IFileT *, LONG, LONG, ITextStreamT **);
} IFileTVtbl;
struct IFileT { const IFileTVtbl *lpVtbl; };

typedef struct IFolderTVtbl {
    HRESULT (WINAPI *QueryInterface)(IFolderT *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IFolderT *);
    ULONG   (WINAPI *Release)(IFolderT *);
    void   *disp[4];
    HRESULT (WINAPI *get_Path)(IFolderT *, BSTR *);
    HRESULT (WINAPI *get_Name)(IFolderT *, BSTR *);
    HRESULT (WINAPI *put_Name)(IFolderT *, BSTR);
    HRESULT (WINAPI *get_ShortPath)(IFolderT *, BSTR *);
    HRESULT (WINAPI *get_ShortName)(IFolderT *, BSTR *);
    HRESULT (WINAPI *get_Drive)(IFolderT *, IDriveT **);
    HRESULT (WINAPI *get_ParentFolder)(IFolderT *, IFolderT **);
    HRESULT (WINAPI *get_Attributes)(IFolderT *, LONG *);
    HRESULT (WINAPI *put_Attributes)(IFolderT *, LONG);
    HRESULT (WINAPI *get_DateCreated)(IFolderT *, DATE *);
    HRESULT (WINAPI *get_DateLastModified)(IFolderT *, DATE *);
    HRESULT (WINAPI *get_DateLastAccessed)(IFolderT *, DATE *);
    HRESULT (WINAPI *get_Type)(IFolderT *, BSTR *);
    HRESULT (WINAPI *Delete)(IFolderT *, VARIANT_BOOL);
    HRESULT (WINAPI *Copy)(IFolderT *, BSTR, VARIANT_BOOL);
    HRESULT (WINAPI *Move)(IFolderT *, BSTR);
    HRESULT (WINAPI *get_IsRootFolder)(IFolderT *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_Size)(IFolderT *, VARIANT *);
    HRESULT (WINAPI *get_SubFolders)(IFolderT *, IFolderCollT **);
    HRESULT (WINAPI *get_Files)(IFolderT *, IFileCollT **);
    HRESULT (WINAPI *CreateTextFile)(IFolderT *, BSTR, VARIANT_BOOL, VARIANT_BOOL, ITextStreamT **);
} IFolderTVtbl;
struct IFolderT { const IFolderTVtbl *lpVtbl; };

typedef struct IFileSystem3T IFileSystem3T;
typedef struct IFileSystem3TVtbl {
    HRESULT (WINAPI *QueryInterface)(IFileSystem3T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IFileSystem3T *);
    ULONG   (WINAPI *Release)(IFileSystem3T *);
    void   *disp[4];
    HRESULT (WINAPI *get_Drives)(IFileSystem3T *, void **);
    HRESULT (WINAPI *BuildPath)(IFileSystem3T *, BSTR, BSTR, BSTR *);
    HRESULT (WINAPI *GetDriveName)(IFileSystem3T *, BSTR, BSTR *);
    HRESULT (WINAPI *GetParentFolderName)(IFileSystem3T *, BSTR, BSTR *);
    HRESULT (WINAPI *GetFileName)(IFileSystem3T *, BSTR, BSTR *);
    HRESULT (WINAPI *GetBaseName)(IFileSystem3T *, BSTR, BSTR *);
    HRESULT (WINAPI *GetExtensionName)(IFileSystem3T *, BSTR, BSTR *);
    HRESULT (WINAPI *GetAbsolutePathName)(IFileSystem3T *, BSTR, BSTR *);
    HRESULT (WINAPI *GetTempName)(IFileSystem3T *, BSTR *);
    HRESULT (WINAPI *DriveExists)(IFileSystem3T *, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *FileExists)(IFileSystem3T *, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *FolderExists)(IFileSystem3T *, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *GetDrive)(IFileSystem3T *, BSTR, IDriveT **);
    HRESULT (WINAPI *GetFile)(IFileSystem3T *, BSTR, IFileT **);
    HRESULT (WINAPI *GetFolder)(IFileSystem3T *, BSTR, IFolderT **);
    HRESULT (WINAPI *GetSpecialFolder)(IFileSystem3T *, LONG, IFolderT **);
    HRESULT (WINAPI *DeleteFile)(IFileSystem3T *, BSTR, VARIANT_BOOL);
    HRESULT (WINAPI *DeleteFolder)(IFileSystem3T *, BSTR, VARIANT_BOOL);
    HRESULT (WINAPI *MoveFile)(IFileSystem3T *, BSTR, BSTR);
    HRESULT (WINAPI *MoveFolder)(IFileSystem3T *, BSTR, BSTR);
    HRESULT (WINAPI *CopyFile)(IFileSystem3T *, BSTR, BSTR, VARIANT_BOOL);
    HRESULT (WINAPI *CopyFolder)(IFileSystem3T *, BSTR, BSTR, VARIANT_BOOL);
    HRESULT (WINAPI *CreateFolder)(IFileSystem3T *, BSTR, IFolderT **);
    HRESULT (WINAPI *CreateTextFile)(IFileSystem3T *, BSTR, VARIANT_BOOL, VARIANT_BOOL, ITextStreamT **);
    HRESULT (WINAPI *OpenTextFile)(IFileSystem3T *, BSTR, LONG, VARIANT_BOOL, LONG, ITextStreamT **);
    HRESULT (WINAPI *GetStandardStream)(IFileSystem3T *, LONG, VARIANT_BOOL, ITextStreamT **);
    HRESULT (WINAPI *GetFileVersion)(IFileSystem3T *, BSTR, BSTR *);
} IFileSystem3TVtbl;
struct IFileSystem3T { const IFileSystem3TVtbl *lpVtbl; };

/* ---- Degenerate COM key for dictionary QI(IID_IUnknown) failure ---- */
typedef struct DegenUnk {
    const IUnknownVtbl *lpVtbl;
    BOOL fail_qi;
} DegenUnk;

static HRESULT WINAPI degen_qi(IUnknown *iface, REFIID riid, void **out) {
    DegenUnk *d = (DegenUnk *)iface;
    if (!d->fail_qi && IsEqualIID(riid, &IID_IUnknown)) { *out = iface; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI degen_ar(IUnknown *iface) { (void)iface; return 2; }
static ULONG WINAPI degen_rl(IUnknown *iface) { (void)iface; return 1; }
static const IUnknownVtbl g_degen_vtbl = { degen_qi, degen_ar, degen_rl };

static void test_dictionary(void)
{
    IDictionaryT *dict = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_Dictionary_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDictionary_t, (void **)&dict);
    CHECK(hr == S_OK && dict != NULL, "CoCreateInstance(Dictionary): 0x%08lx", hr);
    if (!dict) return;

    /* 1. CompareMode accepts arbitrary mode when empty */
    LONG cm = -1;
    CHECK(dict->lpVtbl->put_CompareMode(dict, 10) == S_OK, "put_CompareMode(10)");
    CHECK(dict->lpVtbl->get_CompareMode(dict, &cm) == S_OK && cm == 10, "get_CompareMode=%ld", cm);
    CHECK(dict->lpVtbl->put_CompareMode(dict, 2 /* DatabaseCompare */) == S_OK, "put_CompareMode(DatabaseCompare)");

    /* 2. Exact Windows HashVal mod 1201 (strings, numbers, inf, unsupported VTs, COM ptr) */
    VARIANT k, h, item;
    VariantInit(&k); VariantInit(&h); VariantInit(&item);
    k.vt = VT_BSTR; k.bstrVal = SysAllocString(L"aBCd1");
    CHECK(dict->lpVtbl->get_HashVal(dict, &k, &h) == S_OK && h.vt == VT_I4 && h.lVal == 0x3e8,
          "HashVal(aBCd1, DatabaseCompare) = 0x%lx (expected 0x3e8)", h.lVal);
    dict->lpVtbl->put_CompareMode(dict, 0 /* BinaryCompare */);
    CHECK(dict->lpVtbl->get_HashVal(dict, &k, &h) == S_OK && h.vt == VT_I4 && h.lVal == 0x112,
          "HashVal(aBCd1, BinaryCompare) = 0x%lx (expected 0x112)", h.lVal);
    VariantClear(&k);

    k.vt = VT_BSTR; k.bstrVal = NULL;
    CHECK(dict->lpVtbl->get_HashVal(dict, &k, &h) == S_OK && h.lVal == 0, "HashVal(NULL BSTR) = 0");

    k.vt = VT_I4; k.lVal = -1;
    CHECK(dict->lpVtbl->get_HashVal(dict, &k, &h) == S_OK && h.lVal == 0x3a2, "HashVal(-1) = 0x%lx", h.lVal);
    k.vt = VT_BOOL; k.boolVal = VARIANT_TRUE;
    CHECK(dict->lpVtbl->get_HashVal(dict, &k, &h) == S_OK && h.lVal == 0x3a2, "HashVal(TRUE) = 0x%lx", h.lVal);

    k.vt = VT_R8; k.dblVal = INFINITY;
    CHECK(dict->lpVtbl->get_HashVal(dict, &k, &h) == S_OK && h.lVal == 0, "HashVal(+Inf) = 0");

    /* Large finite double exceeding FLT_MAX must hash to 0 without float-cast UB */
    k.vt = VT_R8; k.dblVal = 1e300;
    CHECK(dict->lpVtbl->get_HashVal(dict, &k, &h) == S_OK && h.vt == VT_I4 && h.lVal == 0,
          "HashVal(1e300) = 0 (got 0x%lx)", h.lVal);

    k.vt = VT_I8; k.llVal = 1;
    CHECK(dict->lpVtbl->get_HashVal(dict, &k, &h) == CTL_E_ILLEGALFUNCTIONCALL && h.vt == VT_I4 && (ULONG)h.lVal == ~0u,
          "HashVal(VT_I8) must fail with ~0u");

    DegenUnk du = { &g_degen_vtbl, FALSE };
    k.vt = VT_UNKNOWN; k.punkVal = (IUnknown *)&du;
    DWORD expPtr = (DWORD)(uintptr_t)&du;
#ifdef _WIN64
    expPtr ^= (DWORD)((uintptr_t)&du >> 32);
#endif
    expPtr %= 1201u;
    CHECK(dict->lpVtbl->get_HashVal(dict, &k, &h) == S_OK && (DWORD)h.lVal == expPtr,
          "HashVal(COM ptr) = 0x%lx (expected 0x%lx)", h.lVal, expPtr);
    item.vt = VT_I4; item.lVal = 42;
    CHECK(dict->lpVtbl->Add(dict, &k, &item) == S_OK, "Add(COM key)");
    du.fail_qi = TRUE;
    VARIANT_BOOL ex = VARIANT_FALSE;
    CHECK(dict->lpVtbl->Exists(dict, &k, &ex) == CTL_E_ILLEGALFUNCTIONCALL, "Exists(degenerate COM)");
    CHECK(dict->lpVtbl->Remove(dict, &k) == CTL_E_ILLEGALFUNCTIONCALL, "Remove(degenerate COM)");
    du.fail_qi = FALSE;
    CHECK(dict->lpVtbl->Remove(dict, &k) == S_OK, "Remove(restored COM)");

    /* 3. Empty/Null/0/False/"" key bridging + NULL out params */
    CHECK(dict->lpVtbl->Exists(dict, &k, NULL) == CTL_E_ILLEGALFUNCTIONCALL, "Exists(NULL) -> ILLEGALFUNCTIONCALL");
    CHECK(dict->lpVtbl->Keys(dict, NULL) == S_OK, "Keys(NULL) -> S_OK");

    k.vt = VT_I2; k.iVal = 0;
    CHECK(dict->lpVtbl->Add(dict, &k, &item) == S_OK, "Add(I2 0)");
    k.vt = VT_EMPTY;
    CHECK(dict->lpVtbl->Exists(dict, &k, &ex) == S_OK && ex == VARIANT_TRUE, "Empty matches I2 0");
    k.vt = VT_NULL;
    CHECK(dict->lpVtbl->Add(dict, &k, &item) == S_OK, "Null distinct from Empty/0");
    k.vt = VT_BSTR; k.bstrVal = SysAllocString(L"");
    CHECK(dict->lpVtbl->Add(dict, &k, &item) == S_OK, "Empty string distinct from I2 0");
    VariantClear(&k);
    CHECK(dict->lpVtbl->RemoveAll(dict) == S_OK, "RemoveAll");

    /* 4. Live IEnumVARIANT enumeration across Add/Remove/end-latch */
    IUnknown *eu = NULL; IEnumVARIANT *ev = NULL;
    CHECK(dict->lpVtbl->_NewEnum(dict, &eu) == S_OK && eu != NULL, "_NewEnum");
    CHECK(IUnknown_QueryInterface(eu, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev != NULL, "QI(IEnumVARIANT)");
    IUnknown_Release(eu);
    CHECK(IEnumVARIANT_Skip(ev, 1) == S_FALSE, "Skip(1) on empty -> S_FALSE");
    k.vt = VT_I2; k.iVal = 1; dict->lpVtbl->Add(dict, &k, &item);
    k.vt = VT_I2; k.iVal = 2; dict->lpVtbl->Add(dict, &k, &item);
    CHECK(IEnumVARIANT_Reset(ev) == S_OK, "Reset");
    k.vt = VT_I2; k.iVal = 1;
    CHECK(dict->lpVtbl->Remove(dict, &k) == S_OK, "Remove(1) while enumerating");
    VARIANT outk; ULONG fetched = 0;
    VariantInit(&outk);
    CHECK(IEnumVARIANT_Next(ev, 1, &outk, &fetched) == S_OK && fetched == 1 && outk.vt == VT_I2 && outk.iVal == 2,
          "Live Next sees key 2 after Remove(1)");
    CHECK(IEnumVARIANT_Next(ev, 1, &outk, &fetched) == S_FALSE, "Next hits end -> S_FALSE");
    k.vt = VT_I2; k.iVal = 3; dict->lpVtbl->Add(dict, &k, &item);
    CHECK(IEnumVARIANT_Next(ev, 1, &outk, &fetched) == S_FALSE, "Latched at end until Reset");
    IEnumVARIANT_Release(ev);
    dict->lpVtbl->Release(dict);
}

static void test_filesystem(void)
{
    IFileSystem3T *fs = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FileSystemObject_t, NULL, CLSCTX_INPROC_SERVER, &IID_IFileSystem3_t, (void **)&fs);
    CHECK(hr == S_OK && fs != NULL, "CoCreateInstance(FileSystemObject): 0x%08lx", hr);
    if (!fs) return;

    /* 1. GetFileVersion: non-empty on kernel32.dll, untouched out-param on missing file */
    WCHAR sysdir[MAX_PATH], k32[MAX_PATH], missing[MAX_PATH];
    GetSystemDirectoryW(sysdir, MAX_PATH);
    wsprintfW(k32, L"%s\\kernel32.dll", sysdir);
    wsprintfW(missing, L"%s\\no_such_w1320_file.dll", sysdir);
    BSTR bp = SysAllocString(k32), ver = NULL;
    CHECK(fs->lpVtbl->GetFileVersion(fs, bp, &ver) == S_OK && ver && ver[0] != 0,
          "GetFileVersion(kernel32.dll) = '%ls'", ver ? ver : L"(null)");
    SysFreeString(ver); SysFreeString(bp);

    bp = SysAllocString(missing);
    ver = (BSTR)(uintptr_t)0xdeadbeef;
    CHECK(fs->lpVtbl->GetFileVersion(fs, bp, &ver) == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) &&
          ver == (BSTR)(uintptr_t)0xdeadbeef,
          "GetFileVersion(missing) preserves out-param and returns ERROR_FILE_NOT_FOUND");
    SysFreeString(bp);

    /* 2. GetDrive unavailable -> CTL_E_DEVICEUNAVAILABLE; AvailableSpace VT_I4 vs VT_R8 */
    WCHAR unusedRoot[4] = L"?:\\";
    for (WCHAR ch = 'A'; ch <= 'Z'; ++ch) {
        unusedRoot[0] = ch;
        if (GetDriveTypeW(unusedRoot) == DRIVE_NO_ROOT_DIR) break;
    }
    if (unusedRoot[0] <= 'Z') {
        bp = SysAllocString(unusedRoot);
        IDriveT *drv = (IDriveT *)(uintptr_t)0xdeadbeef;
        CHECK(fs->lpVtbl->GetDrive(fs, bp, &drv) == CTL_E_DEVICEUNAVAILABLE && drv == NULL,
              "GetDrive(unused) -> CTL_E_DEVICEUNAVAILABLE");
        SysFreeString(bp);
    }

    bp = SysAllocString(L"C:");
    IDriveT *cdrv = NULL;
    if (fs->lpVtbl->GetDrive(fs, bp, &cdrv) == S_OK && cdrv) {
        VARIANT sz; VariantInit(&sz);
        CHECK(cdrv->lpVtbl->get_AvailableSpace(cdrv, &sz) == S_OK &&
              ((sz.vt == VT_I4 && sz.lVal >= 0) || (sz.vt == VT_R8 && sz.dblVal > (double)INT_MAX)),
              "Drive.AvailableSpace VT=%u matches INT_MAX threshold", sz.vt);
        cdrv->lpVtbl->Release(cdrv);
    }
    SysFreeString(bp);

    /* 3. Folder root ParentFolder == NULL, dates > 0, ShortPath/ShortName, enum refcount + Clone reset */
    WCHAR tmpDir[MAX_PATH], rootDir[MAX_PATH], sub1[MAX_PATH], sub2[MAX_PATH], f1[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpDir);
    wsprintfW(rootDir, L"%sw1320_scrrun_longfolder_%lu", tmpDir, GetCurrentProcessId());
    CreateDirectoryW(rootDir, NULL);
    wsprintfW(sub1, L"%s\\sub1", rootDir);
    wsprintfW(sub2, L"%s\\sub2", rootDir);
    CreateDirectoryW(sub1, NULL);
    CreateDirectoryW(sub2, NULL);
    wsprintfW(f1, L"%s\\ro.txt", rootDir);
    HANDLE hf = CreateFileW(f1, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_READONLY, NULL);
    if (hf != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(hf, "abc", 3, &w, NULL); CloseHandle(hf); }

    bp = SysAllocString(L"C:\\");
    IFolderT *croot = NULL;
    if (fs->lpVtbl->GetFolder(fs, bp, &croot) == S_OK && croot) {
        IFolderT *par = (IFolderT *)(uintptr_t)0xdeadbeef;
        CHECK(croot->lpVtbl->get_ParentFolder(croot, &par) == S_OK && par == NULL,
              "Root Folder.ParentFolder must be NULL");
        croot->lpVtbl->Release(croot);
    }
    SysFreeString(bp);

    bp = SysAllocString(rootDir);
    IFolderT *fld = NULL;
    CHECK(fs->lpVtbl->GetFolder(fs, bp, &fld) == S_OK && fld != NULL, "GetFolder(rootDir)");
    SysFreeString(bp);
    if (fld) {
        DATE d1 = 0, d2 = 0, d3 = 0;
        CHECK(fld->lpVtbl->get_DateCreated(fld, &d1) == S_OK && d1 > 0.0, "Folder.DateCreated=%f", d1);
        CHECK(fld->lpVtbl->get_DateLastModified(fld, &d2) == S_OK && d2 > 0.0, "Folder.DateLastModified=%f", d2);
        CHECK(fld->lpVtbl->get_DateLastAccessed(fld, &d3) == S_OK && d3 > 0.0, "Folder.DateLastAccessed=%f", d3);

        WCHAR expShort[MAX_PATH];
        DWORD sl = GetShortPathNameW(rootDir, expShort, MAX_PATH);
        BSTR sp = NULL, sn = NULL;
        CHECK(sl > 0 && fld->lpVtbl->get_ShortPath(fld, &sp) == S_OK && !lstrcmpW(sp, expShort),
              "Folder.ShortPath mismatch");
        WCHAR *leaf = wcsrchr(expShort, '\\');
        CHECK(leaf && fld->lpVtbl->get_ShortName(fld, &sn) == S_OK && !lstrcmpW(sn, leaf + 1),
              "Folder.ShortName mismatch");
        SysFreeString(sp); SysFreeString(sn);

        IFolderCollT *subs = NULL;
        CHECK(fld->lpVtbl->get_SubFolders(fld, &subs) == S_OK && subs != NULL, "get_SubFolders");
        if (subs) {
            subs->lpVtbl->AddRef(subs);
            ULONG r1 = subs->lpVtbl->Release(subs);
            IUnknown *eu = NULL; IEnumVARIANT *ev = NULL, *cl = NULL;
            CHECK(subs->lpVtbl->get__NewEnum(subs, &eu) == S_OK && eu != NULL, "SubFolders._NewEnum");
            subs->lpVtbl->AddRef(subs);
            ULONG r2 = subs->lpVtbl->Release(subs);
            CHECK(r2 == r1 + 1, "SubFolders._NewEnum holds parent ref (%lu vs %lu)", r2, r1);
            IUnknown_QueryInterface(eu, &IID_IEnumVARIANT, (void **)&ev);
            IUnknown_Release(eu);
            VARIANT v1, v2; ULONG fch = 0;
            VariantInit(&v1); VariantInit(&v2);
            CHECK(IEnumVARIANT_Next(ev, 1, &v1, &fch) == S_OK && fch == 1, "SubFolders Next");
            CHECK(IEnumVARIANT_Clone(ev, &cl) == S_OK && cl != NULL, "SubFolders Clone");
            CHECK(IEnumVARIANT_Next(cl, 1, &v2, &fch) == S_OK && v1.pdispVal == v2.pdispVal,
                  "SubFolders Clone resets to 0 and preserves dispatch identity");
            VariantClear(&v1); VariantClear(&v2);
            IEnumVARIANT_Release(cl); IEnumVARIANT_Release(ev);
            subs->lpVtbl->Release(subs);
        }
        /* Readonly child blocks Delete(FALSE) with CTL_E_PERMISSIONDENIED */
        CHECK(fld->lpVtbl->Delete(fld, VARIANT_FALSE) == CTL_E_PERMISSIONDENIED,
              "Folder.Delete(FALSE) with readonly child -> CTL_E_PERMISSIONDENIED");
        fld->lpVtbl->Release(fld);
    }

    /* 4. IFile dates + readonly Delete(FALSE/TRUE) */
    bp = SysAllocString(f1);
    IFileT *fil = NULL;
    CHECK(fs->lpVtbl->GetFile(fs, bp, &fil) == S_OK && fil != NULL, "GetFile(ro.txt)");
    if (fil) {
        DATE d = 0;
        CHECK(fil->lpVtbl->get_DateCreated(fil, &d) == S_OK && d > 0.0, "File.DateCreated=%f", d);
        CHECK(fil->lpVtbl->Delete(fil, VARIANT_FALSE) == CTL_E_PERMISSIONDENIED, "File.Delete(FALSE) readonly");
        CHECK(fil->lpVtbl->Delete(fil, VARIANT_TRUE) == S_OK, "File.Delete(TRUE) readonly");
        fil->lpVtbl->Release(fil);
    }
    SysFreeString(bp);

    /* 5. ITextStream Read(0), S_FALSE on partial/ReadAll, CTL_E_ENDOFFILE, double Close -> S_FALSE */
    WCHAR txtPath[MAX_PATH], missingTxt[MAX_PATH];
    wsprintfW(txtPath, L"%s\\ts.txt", rootDir);
    wsprintfW(missingTxt, L"%s\\no_dir\\ts.txt", rootDir);
    bp = SysAllocString(missingTxt);
    ITextStreamT *ts = NULL;
    CHECK(fs->lpVtbl->CreateTextFile(fs, bp, VARIANT_TRUE, VARIANT_FALSE, &ts) == CTL_E_PATHNOTFOUND,
          "CreateTextFile in missing dir -> CTL_E_PATHNOTFOUND");
    SysFreeString(bp);

    bp = SysAllocString(txtPath);
    CHECK(fs->lpVtbl->CreateTextFile(fs, bp, VARIANT_TRUE, VARIANT_FALSE, &ts) == S_OK && ts != NULL, "CreateTextFile");
    if (ts) {
        BSTR content = SysAllocString(L"hello");
        CHECK(ts->lpVtbl->Write(ts, content) == S_OK, "TextStream.Write");
        SysFreeString(content);
        CHECK(ts->lpVtbl->Close(ts) == S_OK, "TextStream.Close #1 -> S_OK");
        BSTR dummy = NULL;
        CHECK(ts->lpVtbl->Read(ts, 1, &dummy) == CTL_E_BADFILEMODE, "TextStream.Read on closed write stream");
        CHECK(ts->lpVtbl->Close(ts) == S_FALSE, "TextStream.Close #2 -> S_FALSE");
        ts->lpVtbl->Release(ts);
    }
    CHECK(fs->lpVtbl->OpenTextFile(fs, bp, 1 /* ForReading */, VARIANT_FALSE, 0, &ts) == S_OK && ts != NULL, "OpenTextFile");
    if (ts) {
        BSTR out = (BSTR)(uintptr_t)0xdeadbeef;
        CHECK(ts->lpVtbl->Read(ts, 0, &out) == S_OK && out == NULL, "TextStream.Read(0) -> S_OK, NULL");
        CHECK(ts->lpVtbl->Read(ts, 100, &out) == S_FALSE && out && !wcscmp(out, L"hello"),
              "TextStream.Read(100) partial -> S_FALSE");
        SysFreeString(out);
        out = (BSTR)(uintptr_t)0xdeadbeef;
        CHECK(ts->lpVtbl->ReadAll(ts, &out) == CTL_E_ENDOFFILE && out == NULL,
              "TextStream.ReadAll at EOF -> CTL_E_ENDOFFILE, NULL");
        ts->lpVtbl->Release(ts);
    }
    SysFreeString(bp);

    /* 6. CopyFolder & MoveFolder (trailing sep, overwrite, wildcard sorted order) */
    WCHAR cfDst[MAX_PATH], mvSrc[MAX_PATH], mvDst[MAX_PATH];
    wsprintfW(cfDst, L"%s\\copy_dst", rootDir);
    BSTR bsrc = SysAllocString(sub1), bdst = SysAllocString(cfDst);
    CHECK(fs->lpVtbl->CopyFolder(fs, bsrc, bdst, VARIANT_TRUE) == S_OK, "CopyFolder");
    CHECK(fs->lpVtbl->CopyFolder(fs, bsrc, bdst, VARIANT_TRUE) == S_OK, "CopyFolder overwrite");
    SysFreeString(bsrc); SysFreeString(bdst);

    /* CopyFolder into self or descendant must fail with CTL_E_PERMISSIONDENIED without creating dirs */
    WCHAR selfSub[MAX_PATH];
    wsprintfW(selfSub, L"%s\\nested_never_created", sub1);
    bsrc = SysAllocString(sub1); bdst = SysAllocString(selfSub);
    CHECK(fs->lpVtbl->CopyFolder(fs, bsrc, bdst, VARIANT_TRUE) == CTL_E_PERMISSIONDENIED,
          "CopyFolder(sub1, sub1\\nested) -> CTL_E_PERMISSIONDENIED");
    CHECK(GetFileAttributesW(selfSub) == INVALID_FILE_ATTRIBUTES,
          "CopyFolder(self/subpath) must not create nested directory");
    SysFreeString(bsrc); SysFreeString(bdst);

    wsprintfW(mvSrc, L"%s\\sub1\\", rootDir);
    wsprintfW(mvDst, L"%s\\mv_dst", rootDir);
    bsrc = SysAllocString(mvSrc); bdst = SysAllocString(mvDst);
    CHECK(fs->lpVtbl->MoveFolder(fs, bsrc, bdst) == CTL_E_ILLEGALFUNCTIONCALL,
          "MoveFolder trailing backslash on src -> CTL_E_ILLEGALFUNCTIONCALL");
    SysFreeString(bsrc); SysFreeString(bdst);

    /* Wildcard MoveFolder sorted order partial failure stops at conflict */
    WCHAR g1[MAX_PATH], g2[MAX_PATH], g3[MAX_PATH], gdst[MAX_PATH], gdst2[MAX_PATH], gpat[MAX_PATH], gdst1[MAX_PATH];
    wsprintfW(g1, L"%s\\g_1", rootDir); CreateDirectoryW(g1, NULL);
    wsprintfW(g2, L"%s\\g_2", rootDir); CreateDirectoryW(g2, NULL);
    wsprintfW(g3, L"%s\\g_3", rootDir); CreateDirectoryW(g3, NULL);
    wsprintfW(gdst, L"%s\\gdst", rootDir); CreateDirectoryW(gdst, NULL);
    wsprintfW(gdst2, L"%s\\g_2", gdst); CreateDirectoryW(gdst2, NULL);
    wsprintfW(gpat, L"%s\\g_*", rootDir);
    bsrc = SysAllocString(gpat); bdst = SysAllocString(gdst);
    CHECK(fs->lpVtbl->MoveFolder(fs, bsrc, bdst) == CTL_E_FILEALREADYEXISTS,
          "Wildcard MoveFolder stops at g_2 conflict -> CTL_E_FILEALREADYEXISTS");
    SysFreeString(bsrc); SysFreeString(bdst);
    wsprintfW(gdst1, L"%s\\g_1", gdst);
    CHECK(GetFileAttributesW(gdst1) != INVALID_FILE_ATTRIBUTES, "g_1 was moved before g_2 conflict");
    CHECK(GetFileAttributesW(g3) != INVALID_FILE_ATTRIBUTES, "g_3 remained unmoved after g_2 conflict");

    /* Cleanup temp directory */
    bp = SysAllocString(rootDir);
    CHECK(fs->lpVtbl->DeleteFolder(fs, bp, VARIANT_TRUE) == S_OK, "Cleanup DeleteFolder(rootDir)");
    SysFreeString(bp);
    fs->lpVtbl->Release(fs);
}

static void test_scrobj(void)
{
    HMODULE hm = LoadLibraryA("scrobj.dll");
    CHECK(hm != NULL, "LoadLibrary(scrobj.dll)");
    if (!hm) return;
    typedef HRESULT (WINAPI *fn_DllInstall)(BOOL, LPCWSTR);
    fn_DllInstall pDllInstall = (fn_DllInstall)GetProcAddress(hm, "DllInstall");
    CHECK(pDllInstall != NULL, "GetProcAddress(DllInstall)");
    if (!pDllInstall) { FreeLibrary(hm); return; }

    static const GUID CLSID_W1320 = { 0x62c49e13, 0x3b71, 0x4a2f, { 0x91, 0x0d, 0x45, 0x7c, 0x88, 0x13, 0x20, 0x01 } };
    static const char wsc_xml[] =
        "<?xml version=\"1.0\"?>\r\n"
        "<component>\r\n"
        "  <registration description=\"Wave1320 WSC\" progid=\"Wave1320.Test\" version=\"1.0\" "
        "classid=\"{62c49e13-3b71-4a2f-910d-457c88132001}\"/>\r\n"
        "  <public>\r\n"
        "    <method name=\"vbAddOne\"/>\r\n"
        "    <method name=\"jsAddTwo\"/>\r\n"
        "    <property name=\"jsProp\"><get/><put/></property>\r\n"
        "    <property name=\"roProp\"><get/></property>\r\n"
        "    <property name=\"woProp\"><put/></property>\r\n"
        "  </public>\r\n"
        "  <script language=\"VBScript\"><![CDATA[\r\n"
        "Function vbAddOne(n)\r\n"
        "  vbAddOne = n + 1\r\n"
        "End Function\r\n"
        "]]></script>\r\n"
        "  <script language=\"JScript\">\r\n"
        "var g_val = 7;\r\n"
        "function jsAddTwo(n) { return n + 2; }\r\n"
        "function get_jsProp() { return g_val; }\r\n"
        "function put_jsProp(v) { g_val = v; }\r\n"
        "function get_roProp() { return 123; }\r\n"
        "function put_woProp(v) { g_val = v; }\r\n"
        "  </script>\r\n"
        "</component>\r\n";

    WCHAR tmpDir[MAX_PATH], wscPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpDir);
    wsprintfW(wscPath, L"%sw1320_%lu.wsc", tmpDir, GetCurrentProcessId());
    HANDLE hf = CreateFileW(wscPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "Create temp .wsc");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, wsc_xml, (DWORD)strlen(wsc_xml), &wr, NULL);
        CloseHandle(hf);
    }

    HRESULT hr = pDllInstall(TRUE, wscPath);
    CHECK(hr == S_OK, "scrobj!DllInstall(TRUE) hr=0x%08lx", hr);

    IClassFactory *cf = NULL;
    hr = CoGetClassObject(&CLSID_W1320, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "CoGetClassObject(W1320 WSC) hr=0x%08lx", hr);
    if (cf) {
        /* Test two instances to verify ActiveScript::Clone preserves persistent scripts */
        for (int inst = 0; inst < 2; ++inst) {
            IDispatchEx *dex = NULL;
            hr = IClassFactory_CreateInstance(cf, NULL, &IID_IDispatchEx, (void **)&dex);
            CHECK(hr == S_OK && dex != NULL, "CreateInstance #%d hr=0x%08lx", inst, hr);
            if (!dex) continue;

            DISPID idVb = -1, idJs = -1, idProp = -1, idBad = -1;
            BSTR bVb = SysAllocString(L"vbAddOne");
            BSTR bVbLo = SysAllocString(L"vbaddone");
            BSTR bJs = SysAllocString(L"jsAddTwo");
            BSTR bProp = SysAllocString(L"jsProp");
            CHECK(IDispatchEx_GetDispID(dex, bVb, fdexNameCaseSensitive, &idVb) == S_OK, "GetDispID(vbAddOne)");
            CHECK(IDispatchEx_GetDispID(dex, bVbLo, fdexNameCaseSensitive, &idBad) == DISP_E_UNKNOWNNAME,
                  "GetDispID(vbaddone, case-sensitive) -> UNKNOWNNAME");
            CHECK(IDispatchEx_GetDispID(dex, bVbLo, fdexNameCaseInsensitive, &idBad) == S_OK && idBad == idVb,
                  "GetDispID(vbaddone, case-insensitive) matches");
            CHECK(IDispatchEx_GetDispID(dex, bJs, fdexNameCaseSensitive, &idJs) == S_OK, "GetDispID(jsAddTwo)");
            CHECK(IDispatchEx_GetDispID(dex, bProp, fdexNameCaseSensitive, &idProp) == S_OK, "GetDispID(jsProp)");
            SysFreeString(bVb); SysFreeString(bVbLo); SysFreeString(bJs); SysFreeString(bProp);

            VARIANT arg, res;
            DISPPARAMS dp;
            EXCEPINFO ei;
            memset(&ei, 0, sizeof(ei));
            memset(&dp, 0, sizeof(dp));
            VariantInit(&arg); VariantInit(&res);
            arg.vt = VT_I4; arg.lVal = 2 + inst * 10;
            dp.cArgs = 1; dp.rgvarg = &arg;
            hr = IDispatchEx_InvokeEx(dex, idVb, 0, DISPATCH_METHOD | DISPATCH_PROPERTYGET, &dp, &res, &ei, NULL);
            CHECK(hr == S_OK && res.vt == VT_I4 && res.lVal == 3 + inst * 10,
                  "inst#%d vbAddOne(%ld) -> hr=0x%08lx vt=%u val=%ld", inst, arg.lVal, hr, res.vt, res.lVal);
            VariantClear(&res);

            arg.vt = VT_I4; arg.lVal = 4 + inst * 10;
            hr = IDispatchEx_InvokeEx(dex, idJs, 0, DISPATCH_METHOD | DISPATCH_PROPERTYGET, &dp, &res, &ei, NULL);
            CHECK(hr == S_OK && res.vt == VT_I4 && res.lVal == 6 + inst * 10,
                  "inst#%d jsAddTwo(%ld) -> hr=0x%08lx vt=%u val=%ld", inst, arg.lVal, hr, res.vt, res.lVal);
            VariantClear(&res);

            /* Property get/put via get_jsProp / put_jsProp (strips DISPID_PROPERTYPUT) */
            DISPID pidPut = DISPID_PROPERTYPUT;
            arg.vt = VT_I4; arg.lVal = 99 + inst;
            dp.cArgs = 1; dp.rgvarg = &arg; dp.cNamedArgs = 1; dp.rgdispidNamedArgs = &pidPut;
            hr = IDispatchEx_InvokeEx(dex, idProp, 0, DISPATCH_PROPERTYPUT, &dp, &res, &ei, NULL);
            CHECK(hr == S_OK, "inst#%d put jsProp hr=0x%08lx", inst, hr);

            memset(&dp, 0, sizeof(dp));
            VariantInit(&res);
            hr = IDispatchEx_InvokeEx(dex, idProp, 0, DISPATCH_PROPERTYGET, &dp, &res, &ei, NULL);
            CHECK(hr == S_OK && res.vt == VT_I4 && res.lVal == 99 + inst,
                  "inst#%d get jsProp -> hr=0x%08lx vt=%u val=%ld", inst, hr, res.vt, res.lVal);
            VariantClear(&res);

            CHECK(IDispatchEx_InvokeEx(dex, idJs, 0, DISPATCH_PROPERTYGET, &dp, &res, &ei, NULL) == DISP_E_MEMBERNOTFOUND,
                  "Method pure PROPERTYGET -> DISP_E_MEMBERNOTFOUND");

            if (inst == 0) {
                /* Read-only / write-only WSC properties reject missing accessor */
                DISPID idRo = -1, idWo = -1;
                BSTR bRo = SysAllocString(L"roProp"), bWo = SysAllocString(L"woProp");
                CHECK(IDispatchEx_GetDispID(dex, bRo, fdexNameCaseSensitive, &idRo) == S_OK, "GetDispID(roProp)");
                CHECK(IDispatchEx_GetDispID(dex, bWo, fdexNameCaseSensitive, &idWo) == S_OK, "GetDispID(woProp)");
                SysFreeString(bRo); SysFreeString(bWo);
                arg.vt = VT_I4; arg.lVal = 5;
                dp.cArgs = 1; dp.rgvarg = &arg; dp.cNamedArgs = 1; dp.rgdispidNamedArgs = &pidPut;
                CHECK(IDispatchEx_InvokeEx(dex, idRo, 0, DISPATCH_PROPERTYPUT, &dp, &res, &ei, NULL) == DISP_E_MEMBERNOTFOUND,
                      "Put on read-only WSC prop -> DISP_E_MEMBERNOTFOUND");
                memset(&dp, 0, sizeof(dp));
                CHECK(IDispatchEx_InvokeEx(dex, idWo, 0, DISPATCH_PROPERTYGET, &dp, &res, &ei, NULL) == DISP_E_MEMBERNOTFOUND,
                      "Get on write-only WSC prop -> DISP_E_MEMBERNOTFOUND");

                /* Bad guest pointers in ScriptletObj::InvokeEx fail cleanly without faulting */
                DISPPARAMS badArgDp = { (VARIANT *)(uintptr_t)0x1000, NULL, 1, 0 };
                CHECK(IDispatchEx_InvokeEx(dex, idJs, 0, DISPATCH_METHOD, (DISPPARAMS *)(uintptr_t)0x1000, &res, &ei, NULL) == E_POINTER,
                      "InvokeEx bad pdp -> E_POINTER");
                CHECK(IDispatchEx_InvokeEx(dex, idJs, 0, DISPATCH_METHOD, &badArgDp, &res, &ei, NULL) == E_POINTER,
                      "InvokeEx bad rgvarg -> E_POINTER");
                CHECK(IDispatchEx_InvokeEx(dex, idJs, 0, DISPATCH_METHOD, &dp, &res, (EXCEPINFO *)(uintptr_t)0x1000, NULL) == E_POINTER,
                      "InvokeEx bad pei -> E_POINTER");
            }

            IDispatchEx_Release(dex);
        }
        IClassFactory_Release(cf);
    }

    /* ActiveScript::Clone after Close -> E_UNEXPECTED and *ppscript == NULL */
    {
        static const GUID CLSID_JScript_t = { 0xF414C260, 0x6AC0, 0x11CF, { 0xB6, 0xD1, 0x00, 0xAA, 0x00, 0xBB, 0xBB, 0x58 } };
        static const GUID IID_IActiveScript_t = { 0xBB1A2AE1, 0xA4F9, 0x11CF, { 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64 } };
        typedef struct IActScrT IActScrT;
        typedef struct IActScrTVtbl {
            HRESULT (WINAPI *QueryInterface)(IActScrT *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(IActScrT *);
            ULONG   (WINAPI *Release)(IActScrT *);
            void   *res1[4];
            HRESULT (WINAPI *Close)(IActScrT *);
            void   *res2[7];
            HRESULT (WINAPI *Clone)(IActScrT *, IActScrT **);
        } IActScrTVtbl;
        struct IActScrT { const IActScrTVtbl *lpVtbl; };
        IActScrT *js = NULL;
        hr = CoCreateInstance(&CLSID_JScript_t, NULL, CLSCTX_INPROC_SERVER, &IID_IActiveScript_t, (void **)&js);
        CHECK(hr == S_OK && js != NULL, "CoCreateInstance(JScript) for Clone-after-Close");
        if (js) {
            CHECK(js->lpVtbl->Close(js) == S_OK, "JScript.Close");
            IActScrT *cloned = (IActScrT *)(uintptr_t)0xdeadbeef;
            CHECK(js->lpVtbl->Clone(js, &cloned) == E_UNEXPECTED && cloned == NULL,
                  "JScript.Clone after Close -> E_UNEXPECTED & NULL");
            js->lpVtbl->Release(js);
        }
    }

    CHECK(pDllInstall(FALSE, wscPath) == S_OK, "scrobj!DllInstall(FALSE)");
    DeleteFileW(wscPath);
    FreeLibrary(hm);
}

int main(void)
{
    CoInitialize(NULL);
    test_dictionary();
    test_filesystem();
    test_scrobj();
    CoUninitialize();

    printf("wave_1320_scrrun_scrobj_conformance: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_1320 OK\n");
    return g_fail ? 1 : 0;
}
