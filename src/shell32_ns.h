/*
 * shell32's namespace: the COM interfaces and structures shell32_pidl.cpp and shell32_folder.cpp share, and the
 * item ID lists behind them. An ID list holds Windows' own item formats (src/lnk.cpp writes the file entries):
 * a GUID item for virtual folders, a drive item, one file entry per path component.
 */
#pragma once
#include "com.h"
#include "titania.h"

#include <atomic>
#include <new>
#include <stdint.h>
#include <string>
#include <utility>
#include <vector>

using wstr = std::basic_string<WCHAR>;

/* ------------------------------------------------------------------ GUIDs */

TT_GUID(IID_IStream_s32,         0x0000000c, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IDataObject_s32,     0x0000010e, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumFORMATETC_s32,  0x00000103, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersist_s32,        0x0000010c, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistFolder_s32,  0x000214ea, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistFolder2_s32, 0x1ac3d9f0, 0x175c, 0x11d1, 0x95, 0xbe, 0x00, 0x60, 0x97, 0x97, 0xea, 0x4f);
TT_GUID(IID_IPersistFolder3_s32, 0xcef04fdf, 0xfe72, 0x11d2, 0x87, 0xa5, 0x00, 0xc0, 0x4f, 0x68, 0x37, 0xcf);
TT_GUID(IID_IShellItemImageFactory_s32, 0xbcc18b79, 0xba16, 0x442f, 0x80, 0xc4, 0x8a, 0x59, 0xc3, 0x0c, 0x46, 0x3b);
TT_GUID(IID_IParentAndItem_s32,  0xb3a4b685, 0xb685, 0x4805, 0x99, 0xd9, 0x5d, 0xea, 0xd2, 0x87, 0x32, 0x36);
TT_GUID(IID_IFolderView_s32,     0xcde725b0, 0xccc9, 0x4519, 0x91, 0x7e, 0x32, 0x5d, 0x72, 0xfa, 0xb4, 0xce);
TT_GUID(IID_IPersistIDList_s32,  0x1079acfc, 0x29bd, 0x11d3, 0x8e, 0x0d, 0x00, 0xc0, 0x4f, 0x68, 0x37, 0xd5);
TT_GUID(IID_IEnumIDList_s32,     0x000214f2, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellFolder_s32,    0x000214e6, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellFolder2_s32,   0x93f2f68c, 0x1d1b, 0x11d3, 0xa3, 0x0e, 0x00, 0xc0, 0x4f, 0x79, 0xab, 0xd1);
TT_GUID(IID_IShellItem_s32,      0x43826d1e, 0xe718, 0x42ee, 0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe);
TT_GUID(IID_IShellItem2_s32,     0x7e9fb0d3, 0x919f, 0x4307, 0xab, 0x2e, 0x9b, 0x18, 0x60, 0x31, 0x0c, 0x93);
TT_GUID(IID_IShellItemArray_s32, 0xb63ea76d, 0x1f85, 0x456f, 0xa1, 0x9c, 0x48, 0x15, 0x9e, 0xfa, 0x85, 0x8b);
TT_GUID(IID_IEnumShellItems_s32, 0x70629033, 0xe363, 0x4a28, 0xa5, 0x67, 0x0d, 0xb7, 0x80, 0x06, 0xe6, 0xd7);
TT_GUID(IID_IPropertyStore_s32,  0x886d8eeb, 0x8cf2, 0x4446, 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99);
TT_GUID(CLSID_ShellDesktop_s32,  0x00021400, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_ShellFSFolder_s32, 0xf3364ba0, 0x65b9, 0x11ce, 0xa9, 0xba, 0x00, 0xaa, 0x00, 0x4a, 0xe8, 0x37);
TT_GUID(FOLDERID_Desktop_s32,    0xb4bfcc3a, 0xdb2c, 0x424c, 0xb0, 0x29, 0x7f, 0xe9, 0x9a, 0x87, 0xc6, 0x41);
TT_GUID(BHID_SFObject_s32,       0x3981e224, 0xf559, 0x11d3, 0x8e, 0x3a, 0x00, 0xc0, 0x4f, 0x68, 0x37, 0xd5);
TT_GUID(BHID_SFUIObject_s32,     0x3981e225, 0xf559, 0x11d3, 0x8e, 0x3a, 0x00, 0xc0, 0x4f, 0x68, 0x37, 0xd5);
TT_GUID(BHID_DataObject_s32,     0xb8c0bd9f, 0xed24, 0x455c, 0x83, 0xe6, 0xd5, 0x39, 0x0c, 0x4f, 0xe8, 0xc4);
TT_GUID(BHID_PropertyStore_s32,  0x0384e1a4, 0x1523, 0x439c, 0xa4, 0xc8, 0xab, 0x91, 0x10, 0x52, 0xf5, 0x86);

/* ------------------------------------------------------------------ ABI structs */

struct STRRET_s32 {
    UINT uType;
    union {
        WCHAR *pOleStr;
        UINT uOffset;
        char cStr[260];
    };
};
static_assert(sizeof(STRRET_s32) == (TT_64 ? 272 : 264));

struct FORMATETC_s32 {
    WORD cfFormat;
    void *ptd;
    DWORD dwAspect;
    LONG lindex;
    DWORD tymed;
};
static_assert(sizeof(FORMATETC_s32) == (TT_64 ? 32 : 20));

struct STGMEDIUM_s32 {
    DWORD tymed;
    void *hGlobal;
    tt::IUnknown *pUnkForRelease;
};
static_assert(sizeof(STGMEDIUM_s32) == (TT_64 ? 24 : 12));

struct CIDA_s32 {
    UINT cidl;
    UINT aoffset[1];
};
static_assert(sizeof(CIDA_s32) == 8);

struct SHDESCRIPTIONID_s32 {
    DWORD dwDescriptionId;
    GUID clsid;
};
static_assert(sizeof(SHDESCRIPTIONID_s32) == 20);

struct FILETIME_s32 { DWORD dwLowDateTime, dwHighDateTime; };

struct WIN32_FIND_DATAW_s32 {
    DWORD dwFileAttributes;
    FILETIME_s32 ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
    WCHAR cFileName[260];
    WCHAR cAlternateFileName[14];
};
struct WIN32_FIND_DATAA_s32 {
    DWORD dwFileAttributes;
    FILETIME_s32 ftCreationTime, ftLastAccessTime, ftLastWriteTime;
    DWORD nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
    char cFileName[260];
    char cAlternateFileName[14];
};

/* ------------------------------------------------------------------ COM interfaces (outside anon namespace) */

struct IStream_s32 : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) = 0;
};

struct IPersist_s32 : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
};
struct IPersistFolder_s32 : IPersist_s32 {
    virtual HRESULT WINAPI Initialize(const void *pidl) = 0;
};
struct IPersistFolder2_s32 : IPersistFolder_s32 {
    virtual HRESULT WINAPI GetCurFolder(void **ppidl) = 0;
};
struct IPersistFolder3_s32 : IPersistFolder2_s32 {
    virtual HRESULT WINAPI InitializeEx(void *pbc, const void *pidlRoot, const void *ppfti) = 0;
    virtual HRESULT WINAPI GetFolderTargetInfo(void *ppfti) = 0;
};
struct SIZE_s32 { LONG cx; LONG cy; };
struct IShellItemImageFactory_s32 : tt::IUnknown {
    virtual HRESULT WINAPI GetImage(SIZE_s32 size, int flags, HANDLE *phbm) = 0;
};
struct IParentAndItem_s32 : tt::IUnknown {
    virtual HRESULT WINAPI SetParentAndItem(const void *pidlParent, void *psf, const void *pidlChild) = 0;
    virtual HRESULT WINAPI GetParentAndItem(void **ppidlParent, void **ppsf, void **ppidlChild) = 0;
};
struct IFolderView_s32 : tt::IUnknown {
    virtual HRESULT WINAPI GetCurrentViewMode(UINT *pViewMode) = 0;
    virtual HRESULT WINAPI SetCurrentViewMode(UINT ViewMode) = 0;
    virtual HRESULT WINAPI GetFolder(const GUID &riid, void **ppv) = 0;
};
struct IPersistIDList_s32 : IPersist_s32 {
    virtual HRESULT WINAPI SetIDList(const void *pidl) = 0;
    virtual HRESULT WINAPI GetIDList(void **ppidl) = 0;
};

struct IEnumIDList_s32 : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, void **rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumIDList_s32 **ppenum) = 0;
};

struct IShellFolder_s32 : tt::IUnknown {
    virtual HRESULT WINAPI ParseDisplayName(HWND hwnd, void *pbc, WCHAR *pszDisplayName, ULONG *pchEaten, void **ppidl, ULONG *pdwAttributes) = 0;
    virtual HRESULT WINAPI EnumObjects(HWND hwnd, DWORD grfFlags, IEnumIDList_s32 **ppenumIDList) = 0;
    virtual HRESULT WINAPI BindToObject(const void *pidl, void *pbc, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI BindToStorage(const void *pidl, void *pbc, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI CompareIDs(LPARAM lParam, const void *pidl1, const void *pidl2) = 0;
    virtual HRESULT WINAPI CreateViewObject(HWND hwndOwner, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetAttributesOf(UINT cidl, const void **apidl, ULONG *rgfInOut) = 0;
    virtual HRESULT WINAPI GetUIObjectOf(HWND hwndOwner, UINT cidl, const void **apidl, const GUID &riid, UINT *rgfReserved, void **ppv) = 0;
    virtual HRESULT WINAPI GetDisplayNameOf(const void *pidl, DWORD uFlags, STRRET_s32 *pName) = 0;
    virtual HRESULT WINAPI SetNameOf(HWND hwnd, const void *pidl, const WCHAR *pszName, DWORD uFlags, void **ppidlOut) = 0;
};

struct IShellFolder2_s32 : IShellFolder_s32 {
    virtual HRESULT WINAPI GetDefaultSearchGUID(GUID *pguid) = 0;
    virtual HRESULT WINAPI EnumSearches(void **ppenum) = 0;
    virtual HRESULT WINAPI GetDefaultColumn(DWORD dwRes, ULONG *pSort, ULONG *pDisplay) = 0;
    virtual HRESULT WINAPI GetDefaultColumnState(UINT iColumn, DWORD *pcsFlags) = 0;
    virtual HRESULT WINAPI GetDetailsEx(const void *pidl, const PROPERTYKEY *pscid, void *pv) = 0;
    virtual HRESULT WINAPI GetDetailsOf(const void *pidl, UINT iColumn, void *psd) = 0;
    virtual HRESULT WINAPI MapColumnToSCID(UINT iColumn, PROPERTYKEY *pscid) = 0;
};

struct IPropertyStore_s32 : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(DWORD *cProps) = 0;
    virtual HRESULT WINAPI GetAt(DWORD iProp, PROPERTYKEY *pkey) = 0;
    virtual HRESULT WINAPI GetValue(const PROPERTYKEY *key, PROPVARIANT *pv) = 0;
    virtual HRESULT WINAPI SetValue(const PROPERTYKEY *key, const PROPVARIANT *pv) = 0;
    virtual HRESULT WINAPI Commit() = 0;
};

struct IShellItem_s32 : tt::IUnknown {
    virtual HRESULT WINAPI BindToHandler(void *pbc, const GUID &bhid, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetParent(IShellItem_s32 **ppsi) = 0;
    virtual HRESULT WINAPI GetDisplayName(DWORD sigdnName, WCHAR **ppszName) = 0;
    virtual HRESULT WINAPI GetAttributes(DWORD sfgaoMask, DWORD *psfgaoAttribs) = 0;
    virtual HRESULT WINAPI Compare(IShellItem_s32 *psi, DWORD hint, int *piOrder) = 0;
};

struct IShellItem2_s32 : IShellItem_s32 {
    virtual HRESULT WINAPI GetPropertyStore(DWORD flags, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetPropertyStoreWithCreateObject(DWORD flags, tt::IUnknown *punkCreateObject, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetPropertyStoreForKeys(const PROPERTYKEY *rgKeys, UINT cKeys, DWORD flags, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetPropertyDescriptionList(const PROPERTYKEY &keyType, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI Update(void *pbc) = 0;
    virtual HRESULT WINAPI GetProperty(const PROPERTYKEY *key, PROPVARIANT *ppropvar) = 0;
    virtual HRESULT WINAPI GetCLSID(const PROPERTYKEY *key, GUID *pclsid) = 0;
    virtual HRESULT WINAPI GetFileTime(const PROPERTYKEY *key, FILETIME_s32 *pft) = 0;
    virtual HRESULT WINAPI GetInt32(const PROPERTYKEY *key, int *pi) = 0;
    virtual HRESULT WINAPI GetString(const PROPERTYKEY *key, WCHAR **ppsz) = 0;
    virtual HRESULT WINAPI GetUInt32(const PROPERTYKEY *key, ULONG *pui) = 0;
    virtual HRESULT WINAPI GetUInt64(const PROPERTYKEY *key, ULONGLONG *pull) = 0;
    virtual HRESULT WINAPI GetBool(const PROPERTYKEY *key, BOOL *pf) = 0;
};

struct IEnumShellItems_s32 : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, IShellItem_s32 **rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumShellItems_s32 **ppenum) = 0;
};

struct IShellItemArray_s32 : tt::IUnknown {
    virtual HRESULT WINAPI BindToHandler(void *pbc, const GUID &bhid, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetPropertyStore(int flags, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetPropertyDescriptionList(const PROPERTYKEY &keyType, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI GetAttributes(int AttribFlags, DWORD sfgaoMask, DWORD *psfgaoAttribs) = 0;
    virtual HRESULT WINAPI GetCount(DWORD *pdwNumItems) = 0;
    virtual HRESULT WINAPI GetItemAt(DWORD dwIndex, IShellItem_s32 **ppsi) = 0;
    virtual HRESULT WINAPI EnumItems(IEnumShellItems_s32 **ppenumShellItems) = 0;
};

struct IEnumFORMATETC_s32 : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, FORMATETC_s32 *rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumFORMATETC_s32 **ppenum) = 0;
};

struct IDataObject_s32 : tt::IUnknown {
    virtual HRESULT WINAPI GetData(FORMATETC_s32 *pformatetcIn, STGMEDIUM_s32 *pmedium) = 0;
    virtual HRESULT WINAPI GetDataHere(FORMATETC_s32 *pformatetc, STGMEDIUM_s32 *pmedium) = 0;
    virtual HRESULT WINAPI QueryGetData(FORMATETC_s32 *pformatetc) = 0;
    virtual HRESULT WINAPI GetCanonicalFormatEtc(FORMATETC_s32 *pformatectIn, FORMATETC_s32 *pformatetcOut) = 0;
    virtual HRESULT WINAPI SetData(FORMATETC_s32 *pformatetc, STGMEDIUM_s32 *pmedium, BOOL fRelease) = 0;
    virtual HRESULT WINAPI EnumFormatEtc(DWORD dwDirection, IEnumFORMATETC_s32 **ppenumFormatEtc) = 0;
    virtual HRESULT WINAPI DAdvise(FORMATETC_s32 *pformatetc, DWORD advf, void *pAdvSink, DWORD *pdwConnection) = 0;
    virtual HRESULT WINAPI DUnadvise(DWORD dwConnection) = 0;
    virtual HRESULT WINAPI EnumDAdvise(void **ppenumAdvise) = 0;
};

/* a QueryAssociations object Init'ed with (flags, assoc, key), as IID iid (shlwapi_assoc.cpp) */
HRESULT tt_assoc_create_inited(DWORD flags, const WCHAR *assoc, HANDLE key, const GUID &iid, void **out);

/* ------------------------------------------------------------------ the namespace (shell32_folder.cpp) */

namespace tt_shell {

using Pidl = std::vector<uint8_t>;   /* items + the two-byte terminator; empty = none */

enum class Ns { Invalid, Desktop, Computer, Fs, Virtual };
/* where an ID list leads to */
struct Loc {
    Ns kind = Ns::Desktop;
    GUID guid = {};       /* Virtual: its CLSID */
    wstr path;            /* Fs: the Windows path (a drive with its backslash) */
    wstr parse;           /* what is not in the file system: "::{GUID}\\::{GUID}" */
    bool dir = true;      /* Fs: the ID list says it is a folder */
    bool file = false;    /* the last item is a file or folder by its name, no drive, share or GUID item */
    bool fs_path(wstr &out) const;   /* the folder's path; the desktop's is the desktop directory */
};

/* whether a program's (or our own) memory can be read or written, without a system call: one byte per page is touched */
template <class Touch> inline bool touch_pages(const void *p, size_t n, Touch touch)
{
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (!a || (n && last < a)) return false;
    for (; n; a = (a | 4095) + 1) {
        if (!touch((void *)a)) return false;
        if ((a | 4095) >= last) break;
    }
    return true;
}
inline bool can_read(const void *p, size_t n) { return touch_pages(p, n, [](void *a) { uint8_t b; return tt_peek_u8(a, &b); }); }
inline bool can_write(void *p, size_t n) { return touch_pages(p, n, [](void *a) { return tt_touch_write_byte(a); }); }

size_t pidl_size(const void *pidl, size_t max = SIZE_MAX);   /* with the terminator; 0 = no valid list */
Pidl pidl_copy(const void *pidl);
void *pidl_dup(const Pidl &p);                             /* CoTaskMemAlloc'ed, the caller's */
Pidl pidl_concat(const Pidl &a, const void *rel);
Pidl pidl_desktop();
Pidl pidl_for_path(const wstr &path, int dir = -1);        /* dir: 1/0, -1 = look; a path that need not exist */
bool pidl_for_csidl(int csidl, Pidl &out);                 /* the folders that are no file system path */
bool pidl_for_known(const GUID &id, Pidl &out);
bool item_equal(const uint8_t *a, const uint8_t *b);       /* two items of lists that were measured */
Loc walk(Loc from, const void *pidl);
wstr last_name(const Loc &at, const void *pidl, DWORD shgdn);   /* the display name of the last item */
HRESULT parse_absolute(const wstr &name, void *pbc, Pidl &out);
HRESULT display_name(const void *abs, DWORD sigdn, wstr &out);
DWORD attributes(const Loc &l, DWORD wanted);              /* SFGAO_* */
IShellFolder2_s32 *new_folder(const Pidl &abs);

/* where a folder or an item is. A program may move it while its other threads read: what they read stays until the
 * object goes. */
class Place {
    struct State { Pidl abs; Loc loc; State *old = nullptr; };
    State init_;
    std::atomic<State *> now_{ &init_ };
public:
    explicit Place(Pidl abs)
    {
        init_.loc = walk(Loc(), abs.data());
        init_.abs = std::move(abs);
    }
    Place(const Place &) = delete;
    ~Place()
    {
        for (State *s = now_.load(std::memory_order_relaxed); s && s != &init_;) {
            State *old = s->old;
            delete s;
            s = old;
        }
    }
    bool set(Pidl abs)
    {
        Loc l = walk(Loc(), abs.data());
        auto *n = new (std::nothrow) State{ std::move(abs), std::move(l), now_.load(std::memory_order_relaxed) };
        if (!n) return false;
        while (!now_.compare_exchange_weak(n->old, n, std::memory_order_release, std::memory_order_relaxed)) {}
        return true;
    }
    const Pidl &abs() const { return now_.load(std::memory_order_acquire)->abs; }
    const Loc &loc() const { return now_.load(std::memory_order_acquire)->loc; }
};

} // namespace tt_shell
