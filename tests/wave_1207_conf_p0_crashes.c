/* Wave 1207: Wine/Win11 26100 conformance P0 crash & parity fixes:
 *  - dwrite: IDWriteInMemoryFontFileLoader 0-based ref keys & slot retention on unregistered factory,
 *            IDWriteFactory3::CreateFontSetBuilder factory refcount,
 *            IDWriteFontFaceReference1::Equals axis-value comparison & GetFontAxisValues E_NOT_SUFFICIENT_BUFFER.
 *  - scrrun: IFileSystem3::BuildPath non-NULL empty BSTR & drive-relative ':' handling,
 *            IFileSystem3::GetBaseName leading-dot empty BSTR vs NULL,
 *            IFileSystem3::DriveExists spec validation,
 *            ITextStream::get_AtEndOfLine VARIANT_FALSE on CTL_E_BADFILEMODE & BOM auto-detect on ForAppending/ForReading.
 *  - crypt32: CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_MICROSOFT_ROOT) lChainIndex/lElementIndex == 0 on success.
 */
#define COBJMACROS
#include <initguid.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <wincrypt.h>
#include <dwrite_3.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define BAD_PTR ((void *)(ULONG_PTR)0xdeadbeef)

typedef struct {
    IUnknown iface;
    LONG refs;
} TestOwner;

static HRESULT STDMETHODCALLTYPE owner_qi(IUnknown *u, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown)) { IUnknown_AddRef(u); *o = u; return S_OK; }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE owner_addref(IUnknown *u) { return (ULONG)InterlockedIncrement(&((TestOwner *)u)->refs); }
static ULONG STDMETHODCALLTYPE owner_release(IUnknown *u) { return (ULONG)InterlockedDecrement(&((TestOwner *)u)->refs); }
static IUnknownVtbl owner_vtbl = { owner_qi, owner_addref, owner_release };

typedef HRESULT (WINAPI *pDWriteCreateFactory_t)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);

static ULONG refcount_of(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

static void test_dwrite(void)
{
    HMODULE mod = LoadLibraryA("dwrite.dll");
    CHECK(mod != NULL);
    if (!mod) return;
    pDWriteCreateFactory_t create_factory = (pDWriteCreateFactory_t)GetProcAddress(mod, "DWriteCreateFactory");
    CHECK(create_factory != NULL);
    if (!create_factory) return;

    IDWriteFactory6 *f6 = NULL;
    CHECK(create_factory(DWRITE_FACTORY_TYPE_ISOLATED, &IID_IDWriteFactory6, (IUnknown **)&f6) == S_OK && f6);
    if (!f6) return;
    IDWriteFactory *f0 = (IDWriteFactory *)f6;
    IDWriteFactory3 *f3 = (IDWriteFactory3 *)f6;
    IDWriteFactory5 *f5 = (IDWriteFactory5 *)f6;

    /* 1. CreateFontSetBuilder holds a reference on factory (Win11 26100 dwrite:font) */
    ULONG r0 = refcount_of((IUnknown *)f3);
    IDWriteFontSetBuilder *b0 = NULL;
    CHECK(IDWriteFactory3_CreateFontSetBuilder(f3, &b0) == S_OK && b0);
    CHECK(refcount_of((IUnknown *)f3) == r0 + 1);
    IDWriteFontSetBuilder_Release(b0);
    CHECK(refcount_of((IUnknown *)f3) == r0);

    IDWriteFontSetBuilder1 *b1 = NULL;
    CHECK(IDWriteFactory5_CreateFontSetBuilder(f5, &b1) == S_OK && b1);
    CHECK(refcount_of((IUnknown *)f5) == r0 + 1);
    IDWriteFontSetBuilder1_Release(b1);
    CHECK(refcount_of((IUnknown *)f5) == r0);

    /* Grab a real font file + bytes from system font set */
    IDWriteFontSet1 *ss = NULL;
    CHECK(IDWriteFactory6_GetSystemFontSet(f6, FALSE, &ss) == S_OK && ss);
    CHECK(IDWriteFontSet1_GetFontCount(ss) > 0);
    IDWriteFontFaceReference1 *sref = NULL;
    CHECK(IDWriteFontSet1_GetFontFaceReference(ss, 0, &sref) == S_OK && sref);
    IDWriteFontFile *sfile = NULL;
    CHECK(IDWriteFontFaceReference1_GetFontFile(sref, &sfile) == S_OK && sfile);

    const void *skey = NULL; UINT32 skey_sz = 0;
    IDWriteFontFileLoader *sldr = NULL;
    IDWriteFontFileStream *sstream = NULL;
    CHECK(IDWriteFontFile_GetReferenceKey(sfile, &skey, &skey_sz) == S_OK);
    CHECK(IDWriteFontFile_GetLoader(sfile, &sldr) == S_OK && sldr);
    CHECK(IDWriteFontFileLoader_CreateStreamFromKey(sldr, skey, skey_sz, &sstream) == S_OK && sstream);
    UINT64 fsz = 0;
    CHECK(IDWriteFontFileStream_GetFileSize(sstream, &fsz) == S_OK && fsz > 64);
    const void *fdata = NULL; void *fctx = NULL;
    CHECK(IDWriteFontFileStream_ReadFileFragment(sstream, &fdata, 0, fsz, &fctx) == S_OK && fdata);

    /* 2. InMemoryFontFileLoader: unregistered fails E_INVALIDARG but retains slot 0; 0-based keys */
    IDWriteInMemoryFontFileLoader *ldr = NULL;
    CHECK(IDWriteFactory5_CreateInMemoryFontFileLoader(f5, &ldr) == S_OK && ldr);
    CHECK(IDWriteInMemoryFontFileLoader_GetFileCount(ldr) == 0);

    IDWriteFontFile *ff1 = (IDWriteFontFile *)BAD_PTR;
    CHECK(IDWriteInMemoryFontFileLoader_CreateInMemoryFontFileReference(ldr, f0, fdata, (UINT32)fsz, NULL, &ff1) == E_INVALIDARG);
    CHECK(ff1 == NULL);
    CHECK(IDWriteInMemoryFontFileLoader_GetFileCount(ldr) == 1);

    CHECK(IDWriteFactory5_RegisterFontFileLoader(f5, (IDWriteFontFileLoader *)ldr) == S_OK);
    TestOwner owner = { { &owner_vtbl }, 1 };
    CHECK(IDWriteInMemoryFontFileLoader_CreateInMemoryFontFileReference(ldr, f0, fdata, (UINT32)fsz, &owner.iface, &ff1) == S_OK && ff1);
    CHECK(IDWriteInMemoryFontFileLoader_GetFileCount(ldr) == 2);
    CHECK(owner.refs == 2);

    const void *k = NULL; UINT32 ks = 0;
    CHECK(IDWriteFontFile_GetReferenceKey(ff1, &k, &ks) == S_OK && ks == 4 && k && *(const DWORD *)k == 1);

    IDWriteFontFile *ff2 = NULL;
    CHECK(IDWriteInMemoryFontFileLoader_CreateInMemoryFontFileReference(ldr, f0, fdata, (UINT32)fsz, &owner.iface, &ff2) == S_OK && ff2);
    CHECK(IDWriteInMemoryFontFileLoader_GetFileCount(ldr) == 3);
    CHECK(IDWriteFontFile_GetReferenceKey(ff2, &k, &ks) == S_OK && ks == 4 && k && *(const DWORD *)k == 2);

    IDWriteFontFile_Release(ff1);
    IDWriteFontFile_Release(ff2);
    CHECK(owner.refs == 3);
    CHECK(IDWriteFactory5_UnregisterFontFileLoader(f5, (IDWriteFontFileLoader *)ldr) == S_OK);
    CHECK(IDWriteInMemoryFontFileLoader_Release(ldr) == 0);
    CHECK(owner.refs == 1);

    /* Fresh registered loader: key 0 works with CreateStreamFromKey (the dwrite:font crash site!) */
    CHECK(IDWriteFactory5_CreateInMemoryFontFileLoader(f5, &ldr) == S_OK && ldr);
    CHECK(IDWriteFactory5_RegisterFontFileLoader(f5, (IDWriteFontFileLoader *)ldr) == S_OK);
    DWORD rk = 0;
    IDWriteFontFileStream *st = (IDWriteFontFileStream *)BAD_PTR;
    CHECK(IDWriteInMemoryFontFileLoader_CreateStreamFromKey(ldr, &rk, sizeof(rk), &st) == E_INVALIDARG && st == NULL);

    CHECK(IDWriteInMemoryFontFileLoader_CreateInMemoryFontFileReference(ldr, f0, fdata, (UINT32)fsz, &owner.iface, &ff1) == S_OK && ff1);
    CHECK(IDWriteInMemoryFontFileLoader_CreateStreamFromKey(ldr, &rk, sizeof(rk), &st) == S_OK && st != NULL);
    const void *frag = NULL; void *fctx2 = BAD_PTR;
    CHECK(IDWriteFontFileStream_ReadFileFragment(st, &frag, 0, fsz, &fctx2) == S_OK);
    CHECK(fctx2 == NULL && frag == fdata);
    UINT64 wt = 1;
    CHECK(IDWriteFontFileStream_GetLastWriteTime(st, &wt) == E_NOTIMPL && wt == 0);
    IDWriteFontFileStream_Release(st);

    CHECK(IDWriteInMemoryFontFileLoader_CreateInMemoryFontFileReference(ldr, f0, fdata, (UINT32)fsz, NULL, &ff2) == S_OK && ff2);
    rk = 1;
    CHECK(IDWriteInMemoryFontFileLoader_CreateStreamFromKey(ldr, &rk, sizeof(rk), &st) == S_OK && st != NULL);
    frag = NULL; fctx2 = BAD_PTR;
    CHECK(IDWriteFontFileStream_ReadFileFragment(st, &frag, 0, fsz, &fctx2) == S_OK);
    CHECK(fctx2 == NULL && frag != NULL && frag != fdata);
    IDWriteFontFileStream_Release(st);

    IDWriteFontFile_Release(ff1);
    IDWriteFontFile_Release(ff2);
    CHECK(IDWriteFactory5_UnregisterFontFileLoader(f5, (IDWriteFontFileLoader *)ldr) == S_OK);
    CHECK(IDWriteInMemoryFontFileLoader_Release(ldr) == 0);
    CHECK(owner.refs == 1);

    /* 3. IDWriteFontFaceReference1::Equals axis comparison + GetFontAxisValues E_NOT_SUFFICIENT_BUFFER */
    DWRITE_FONT_AXIS_VALUE ax1[2] = {
        { DWRITE_FONT_AXIS_TAG_WEIGHT, 400.0f },
        { DWRITE_FONT_AXIS_TAG_ITALIC, 1.0f }
    };
    DWRITE_FONT_AXIS_VALUE ax_order[2] = {
        { DWRITE_FONT_AXIS_TAG_ITALIC, 1.0f },
        { DWRITE_FONT_AXIS_TAG_WEIGHT, 400.0f }
    };
    DWRITE_FONT_AXIS_VALUE ax_val[2] = {
        { DWRITE_FONT_AXIS_TAG_WEIGHT, 401.0f },
        { DWRITE_FONT_AXIS_TAG_ITALIC, 1.0f }
    };
    IDWriteFontFaceReference1 *r_ax = NULL, *r_empty = NULL, *r_ord = NULL, *r_val = NULL, *r_same = NULL;
    CHECK(IDWriteFactory6_CreateFontFaceReference(f6, sfile, 0, DWRITE_FONT_SIMULATIONS_NONE, ax1, 2, &r_ax) == S_OK && r_ax);
    CHECK(IDWriteFactory6_CreateFontFaceReference(f6, sfile, 0, DWRITE_FONT_SIMULATIONS_NONE, NULL, 0, &r_empty) == S_OK && r_empty);
    CHECK(IDWriteFactory6_CreateFontFaceReference(f6, sfile, 0, DWRITE_FONT_SIMULATIONS_NONE, ax_order, 2, &r_ord) == S_OK && r_ord);
    CHECK(IDWriteFactory6_CreateFontFaceReference(f6, sfile, 0, DWRITE_FONT_SIMULATIONS_NONE, ax_val, 2, &r_val) == S_OK && r_val);
    CHECK(IDWriteFactory6_CreateFontFaceReference(f6, sfile, 0, DWRITE_FONT_SIMULATIONS_NONE, ax1, 2, &r_same) == S_OK && r_same);

    CHECK(!IDWriteFontFaceReference1_Equals(r_ax, (IDWriteFontFaceReference *)r_empty));
    CHECK(!IDWriteFontFaceReference1_Equals(r_ax, (IDWriteFontFaceReference *)r_ord));
    CHECK(!IDWriteFontFaceReference1_Equals(r_ax, (IDWriteFontFaceReference *)r_val));
    CHECK(IDWriteFontFaceReference1_Equals(r_ax, (IDWriteFontFaceReference *)r_same));

    DWRITE_FONT_AXIS_VALUE out_ax[2];
    memset(out_ax, 0, sizeof(out_ax));
    CHECK(IDWriteFontFaceReference1_GetFontAxisValues(r_ax, out_ax, 1) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER));
    CHECK(out_ax[0].axisTag == 0);
    CHECK(IDWriteFontFaceReference1_GetFontAxisValues(r_ax, out_ax, 2) == S_OK);
    CHECK(out_ax[0].axisTag == DWRITE_FONT_AXIS_TAG_WEIGHT && out_ax[0].value == 400.0f);
    CHECK(out_ax[1].axisTag == DWRITE_FONT_AXIS_TAG_ITALIC && out_ax[1].value == 1.0f);

    IDWriteFontFaceReference1_Release(r_ax);
    IDWriteFontFaceReference1_Release(r_empty);
    IDWriteFontFaceReference1_Release(r_ord);
    IDWriteFontFaceReference1_Release(r_val);
    IDWriteFontFaceReference1_Release(r_same);

    IDWriteFontFileStream_ReleaseFileFragment(sstream, fctx);
    IDWriteFontFileStream_Release(sstream);
    IDWriteFontFileLoader_Release(sldr);
    IDWriteFontFile_Release(sfile);
    IDWriteFontFaceReference1_Release(sref);
    IDWriteFontSet1_Release(ss);
    IDWriteFactory6_Release(f6);
}

/* ---- scrrun IFileSystem3 / ITextStream C vtables ---- */
static const GUID CLSID_FileSystemObject_ = { 0x0D43FE01, 0xF093, 0x11CF, { 0x89, 0x40, 0x00, 0xA0, 0xC9, 0x05, 0x42, 0x28 } };
static const GUID IID_IFileSystem3_       = { 0x2A0B9D10, 0x4B87, 0x11D3, { 0xA9, 0x7A, 0x00, 0x10, 0x4B, 0x36, 0x5C, 0x9F } };

typedef struct ITextStream_c ITextStream_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ITextStream_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ITextStream_c *);
    ULONG   (WINAPI *Release)(ITextStream_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(ITextStream_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ITextStream_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(ITextStream_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ITextStream_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Line)(ITextStream_c *, LONG *);
    HRESULT (WINAPI *get_Column)(ITextStream_c *, LONG *);
    HRESULT (WINAPI *get_AtEndOfStream)(ITextStream_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_AtEndOfLine)(ITextStream_c *, VARIANT_BOOL *);
    HRESULT (WINAPI *Read)(ITextStream_c *, LONG, BSTR *);
    HRESULT (WINAPI *ReadLine)(ITextStream_c *, BSTR *);
    HRESULT (WINAPI *ReadAll)(ITextStream_c *, BSTR *);
    HRESULT (WINAPI *Write)(ITextStream_c *, BSTR);
    HRESULT (WINAPI *WriteLine)(ITextStream_c *, BSTR);
    HRESULT (WINAPI *WriteBlankLines)(ITextStream_c *, LONG);
    HRESULT (WINAPI *Skip)(ITextStream_c *, LONG);
    HRESULT (WINAPI *SkipLine)(ITextStream_c *);
    HRESULT (WINAPI *Close)(ITextStream_c *);
} ITextStreamVtbl_c;
struct ITextStream_c { const ITextStreamVtbl_c *lpVtbl; };

typedef struct IFileSystem3_c IFileSystem3_c;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IFileSystem3_c *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IFileSystem3_c *);
    ULONG   (WINAPI *Release)(IFileSystem3_c *);
    HRESULT (WINAPI *GetTypeInfoCount)(IFileSystem3_c *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IFileSystem3_c *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IFileSystem3_c *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IFileSystem3_c *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Drives)(IFileSystem3_c *, void **);
    HRESULT (WINAPI *BuildPath)(IFileSystem3_c *, BSTR, BSTR, BSTR *);
    HRESULT (WINAPI *GetDriveName)(IFileSystem3_c *, BSTR, BSTR *);
    HRESULT (WINAPI *GetParentFolderName)(IFileSystem3_c *, BSTR, BSTR *);
    HRESULT (WINAPI *GetFileName)(IFileSystem3_c *, BSTR, BSTR *);
    HRESULT (WINAPI *GetBaseName)(IFileSystem3_c *, BSTR, BSTR *);
    HRESULT (WINAPI *GetExtensionName)(IFileSystem3_c *, BSTR, BSTR *);
    HRESULT (WINAPI *GetAbsolutePathName)(IFileSystem3_c *, BSTR, BSTR *);
    HRESULT (WINAPI *GetTempName)(IFileSystem3_c *, BSTR *);
    HRESULT (WINAPI *DriveExists)(IFileSystem3_c *, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *FileExists)(IFileSystem3_c *, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *FolderExists)(IFileSystem3_c *, BSTR, VARIANT_BOOL *);
    HRESULT (WINAPI *GetDrive)(IFileSystem3_c *, BSTR, void **);
    HRESULT (WINAPI *GetFile)(IFileSystem3_c *, BSTR, void **);
    HRESULT (WINAPI *GetFolder)(IFileSystem3_c *, BSTR, void **);
    HRESULT (WINAPI *GetSpecialFolder)(IFileSystem3_c *, LONG, void **);
    HRESULT (WINAPI *DeleteFile)(IFileSystem3_c *, BSTR, VARIANT_BOOL);
    HRESULT (WINAPI *DeleteFolder)(IFileSystem3_c *, BSTR, VARIANT_BOOL);
    HRESULT (WINAPI *MoveFile)(IFileSystem3_c *, BSTR, BSTR);
    HRESULT (WINAPI *MoveFolder)(IFileSystem3_c *, BSTR, BSTR);
    HRESULT (WINAPI *CopyFile)(IFileSystem3_c *, BSTR, BSTR, VARIANT_BOOL);
    HRESULT (WINAPI *CopyFolder)(IFileSystem3_c *, BSTR, BSTR, VARIANT_BOOL);
    HRESULT (WINAPI *CreateFolder)(IFileSystem3_c *, BSTR, void **);
    HRESULT (WINAPI *CreateTextFile)(IFileSystem3_c *, BSTR, VARIANT_BOOL, VARIANT_BOOL, ITextStream_c **);
    HRESULT (WINAPI *OpenTextFile)(IFileSystem3_c *, BSTR, LONG, VARIANT_BOOL, LONG, ITextStream_c **);
    HRESULT (WINAPI *GetStandardStream)(IFileSystem3_c *, LONG, VARIANT_BOOL, ITextStream_c **);
    HRESULT (WINAPI *GetFileVersion)(IFileSystem3_c *, BSTR, BSTR *);
} IFileSystem3Vtbl_c;
struct IFileSystem3_c { const IFileSystem3Vtbl_c *lpVtbl; };

static void test_scrrun(void)
{
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)));
    IFileSystem3_c *fs3 = NULL;
    CHECK(CoCreateInstance(&CLSID_FileSystemObject_, NULL, CLSCTX_INPROC_SERVER, &IID_IFileSystem3_, (void **)&fs3) == S_OK && fs3);
    if (!fs3) { CoUninitialize(); return; }

    /* 1. BuildPath(NULL, NULL) returns non-NULL empty BSTR (scrrun:filesystem crash site!) */
    BSTR ret = (BSTR)BAD_PTR;
    CHECK(fs3->lpVtbl->BuildPath(fs3, NULL, NULL, &ret) == S_OK);
    CHECK(ret != NULL && *ret == 0);
    SysFreeString(ret);

    /* Drive-relative ':' must not insert backslash */
    BSTR p1 = SysAllocString(L"C:"), n1 = SysAllocString(L"name.tmp");
    ret = NULL;
    CHECK(fs3->lpVtbl->BuildPath(fs3, p1, n1, &ret) == S_OK && ret && wcscmp(ret, L"C:name.tmp") == 0);
    SysFreeString(ret); SysFreeString(p1); SysFreeString(n1);

    p1 = SysAllocString(L"C:"); n1 = SysAllocString(L"\\\\name.tmp");
    ret = NULL;
    CHECK(fs3->lpVtbl->BuildPath(fs3, p1, n1, &ret) == S_OK && ret && wcscmp(ret, L"C:\\\\name.tmp") == 0);
    SysFreeString(ret); SysFreeString(p1); SysFreeString(n1);

    p1 = SysAllocString(L"C:\\path\\"); n1 = SysAllocString(L"\\name.tmp");
    ret = NULL;
    CHECK(fs3->lpVtbl->BuildPath(fs3, p1, n1, &ret) == S_OK && ret && wcscmp(ret, L"C:\\path\\name.tmp") == 0);
    SysFreeString(ret); SysFreeString(p1); SysFreeString(n1);

    /* 2. GetBaseName: ".a" -> non-NULL L""; NULL / "c:" / "/\\" -> NULL */
    p1 = SysAllocString(L".a");
    ret = (BSTR)BAD_PTR;
    CHECK(fs3->lpVtbl->GetBaseName(fs3, p1, &ret) == S_OK && ret != NULL && *ret == 0);
    SysFreeString(ret); SysFreeString(p1);

    p1 = SysAllocString(L"c:");
    ret = (BSTR)BAD_PTR;
    CHECK(fs3->lpVtbl->GetBaseName(fs3, p1, &ret) == S_OK && ret == NULL);
    SysFreeString(p1);

    ret = (BSTR)BAD_PTR;
    CHECK(fs3->lpVtbl->GetBaseName(fs3, NULL, &ret) == S_OK && ret == NULL);

    /* 3. DriveExists spec validation */
    VARIANT_BOOL ex = VARIANT_FALSE;
    p1 = SysAllocString(L"C:");
    CHECK(fs3->lpVtbl->DriveExists(fs3, p1, &ex) == S_OK && ex == VARIANT_TRUE);
    SysFreeString(p1);

    ex = VARIANT_TRUE;
    p1 = SysAllocString(L"C?");
    CHECK(fs3->lpVtbl->DriveExists(fs3, p1, &ex) == S_OK && ex == VARIANT_FALSE);
    SysFreeString(p1);

    ex = VARIANT_TRUE;
    p1 = SysAllocString(L"c?");
    CHECK(fs3->lpVtbl->DriveExists(fs3, p1, &ex) == S_OK && ex == VARIANT_FALSE);
    SysFreeString(p1);

    /* 4. TextStream: get_AtEndOfLine VARIANT_FALSE on CTL_E_BADFILEMODE + BOM on ForAppending/ForReading */
    WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0);
    swprintf(tmpfile, MAX_PATH, L"%swave_1207_scrrun_%lu.txt", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(tmpfile);

    BSTR bfile = SysAllocString(tmpfile);
    ITextStream_c *ts = NULL;
    CHECK(fs3->lpVtbl->OpenTextFile(fs3, bfile, 2 /* ForWriting */, VARIANT_TRUE, 0 /* TristateFalse */, &ts) == S_OK && ts);
    if (ts) {
        VARIANT_BOOL eol = 10;
        CHECK(ts->lpVtbl->get_AtEndOfLine(ts, &eol) == (HRESULT)0x800A0036 /* CTL_E_BADFILEMODE */);
        CHECK(eol == VARIANT_FALSE);
        ts->lpVtbl->Release(ts);
    }

    /* Append with TristateTrue writes BOM; subsequent append with TristateUseDefault detects BOM and writes UTF-16LE */
    ts = NULL;
    CHECK(fs3->lpVtbl->OpenTextFile(fs3, bfile, 8 /* ForAppending */, VARIANT_FALSE, -1 /* TristateTrue */, &ts) == S_OK && ts);
    if (ts) {
        VARIANT_BOOL eol = 10;
        CHECK(ts->lpVtbl->get_AtEndOfLine(ts, &eol) == (HRESULT)0x800A0036);
        CHECK(eol == VARIANT_FALSE);
        ts->lpVtbl->Release(ts);
    }
    ts = NULL;
    CHECK(fs3->lpVtbl->OpenTextFile(fs3, bfile, 8 /* ForAppending */, VARIANT_FALSE, -2 /* TristateUseDefault */, &ts) == S_OK && ts);
    if (ts) {
        BSTR hi = SysAllocString(L"hi");
        CHECK(ts->lpVtbl->Write(ts, hi) == S_OK);
        SysFreeString(hi);
        ts->lpVtbl->Release(ts);
    }
    HANDLE fh = CreateFileW(tmpfile, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE);
    if (fh != INVALID_HANDLE_VALUE) {
        BYTE raw[16] = { 0 }; DWORD rd = 0;
        static const BYTE want[6] = { 0xFF, 0xFE, 'h', 0, 'i', 0 };
        CHECK(ReadFile(fh, raw, sizeof(raw), &rd, NULL) && rd == 6 && memcmp(raw, want, 6) == 0);
        CloseHandle(fh);
    }

    /* ForReading with TristateFalse (explicit ASCII) must NOT strip the BOM */
    ts = NULL;
    CHECK(fs3->lpVtbl->OpenTextFile(fs3, bfile, 1 /* ForReading */, VARIANT_FALSE, 0 /* TristateFalse */, &ts) == S_OK && ts);
    if (ts) {
        BSTR got = NULL;
        CHECK(ts->lpVtbl->Read(ts, 2, &got) == S_OK && got && SysStringLen(got) == 2 && got[0] == 0xFF && got[1] == 0xFE);
        SysFreeString(got);
        ts->lpVtbl->Release(ts);
    }

    SysFreeString(bfile);
    DeleteFileW(tmpfile);
    fs3->lpVtbl->Release(fs3);
    CoUninitialize();
}

static void test_crypt32_msroot(void)
{
    HCERTSTORE root = CertOpenSystemStoreW(0, L"Root");
    CHECK(root != NULL);
    if (!root) return;

    /* Find Microsoft Root Authority (SHA-1 A43489159A520F0D93D032CCAF37E7FE20A8B419) */
    static const BYTE ms_sha1[20] = {
        0xA4, 0x34, 0x89, 0x15, 0x9A, 0x52, 0x0F, 0x0D, 0x93, 0xD0,
        0x32, 0xCC, 0xAF, 0x37, 0xE7, 0xFE, 0x20, 0xA8, 0xB4, 0x19
    };
    CRYPT_HASH_BLOB hb = { sizeof(ms_sha1), (BYTE *)ms_sha1 };
    PCCERT_CONTEXT cert = CertFindCertificateInStore(root, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &hb, NULL);
    CHECK(cert != NULL);
    if (cert) {
        CERT_CHAIN_PARA cp;
        memset(&cp, 0, sizeof(cp));
        cp.cbSize = sizeof(cp);
        PCCERT_CHAIN_CONTEXT ch = NULL;
        CHECK(CertGetCertificateChain(NULL, cert, NULL, NULL, &cp, 0, NULL, &ch) && ch);
        if (ch) {
            CERT_CHAIN_POLICY_PARA pp;
            CERT_CHAIN_POLICY_STATUS ps;
            memset(&pp, 0, sizeof(pp)); pp.cbSize = sizeof(pp);
            memset(&ps, 0, sizeof(ps)); ps.cbSize = sizeof(ps);
            ps.lChainIndex = -1; ps.lElementIndex = -1;
            CHECK(CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_MICROSOFT_ROOT, ch, &pp, &ps));
            CHECK(ps.dwError == 0);
            CHECK(ps.lChainIndex == 0 && ps.lElementIndex == 0);
            CertFreeCertificateChain(ch);
        }
        CertFreeCertificateContext(cert);
    }
    CertCloseStore(root, 0);
}

int main(void)
{
    test_dwrite();
    test_scrrun();
    test_crypt32_msroot();
    if (fails) {
        printf("WAVE_1207 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_1207 OK\n");
    return 0;
}
