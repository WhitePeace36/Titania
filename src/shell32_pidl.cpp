/*
 * shell32: PIDL / ItemIDList manipulation, real IShellFolder/IShellFolder2 desktop and
 * filesystem namespace, SHBindTo*, IShellItem/IShellItem2/IShellItemArray, CIDA IDataObject,
 * temporary item properties, and A/W shell32 aliases.
 */
#include "com.h"
#include "titania.h"

#include <ctype.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wctype.h>
#include <string>
#include <unordered_map>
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

/* ------------------------------------------------------------------ internal helpers */

extern void *tt_pidl_from_path(const WCHAR *path);   /* comdlg.cpp */

namespace {

static const BYTE PIDL_MAGIC[4] = { 'T', 'T', 'P', '1' };
static constexpr size_t PIDL_MAX_BYTES = 65536;

void *sh_alloc_mem(size_t n)
{
    auto fn = TT_BUILTIN_FN("ole32", CoTaskMemAlloc, void *, SIZE_T);
    return fn ? fn(n) : nullptr;
}
void sh_free_mem(void *p)
{
    if (!p) return;
    if (auto fn = TT_BUILTIN_FN("ole32", CoTaskMemFree, void, void *)) fn(p);
}
WCHAR *co_dup_wstr(const wstr &s)
{
    size_t bytes = 0;
    if (!tt::checked_mul(s.size() + 1, sizeof(WCHAR), &bytes)) return nullptr;
    WCHAR *p = (WCHAR *)sh_alloc_mem(bytes);
    if (p) memcpy(p, s.c_str(), bytes);
    return p;
}

/* Safely measure a PIDL in bytes (including terminating 2-byte 0) within max_bytes; returns 0 if invalid/unreadable. */
size_t safe_pidl_size_bounded(const void *pidl, size_t max_bytes)
{
    if (!pidl || max_bytes < 2) return 0;
    size_t cap = max_bytes < PIDL_MAX_BYTES ? max_bytes : PIDL_MAX_BYTES;
    const uint8_t *p = (const uint8_t *)pidl;
    size_t off = 0;
    while (off + 2 <= cap) {
        if (!tt_mem_readable(p + off, 2)) return 0;
        uint16_t cb = 0;
        memcpy(&cb, p + off, 2);
        if (cb == 0) return off + 2;
        if (cb < 2 || off + cb > cap - 2) return 0;
        if (!tt_mem_readable(p + off, cb)) return 0;
        off += cb;
    }
    return 0;
}

size_t safe_pidl_size(const void *pidl)
{
    return safe_pidl_size_bounded(pidl, PIDL_MAX_BYTES);
}

void clear_propvar(PROPVARIANT *pv)
{
    if (!pv) return;
    if (auto fn = TT_BUILTIN_FN("ole32", PropVariantClear, HRESULT, PROPVARIANT *))
        fn(pv);
    else
        memset(pv, 0, sizeof(*pv));
}

bool is_desktop_pidl(const void *pidl)
{
    if (!pidl || !tt_mem_readable(pidl, 2)) return false;
    uint16_t cb = 0;
    memcpy(&cb, pidl, 2);
    return cb == 0;
}

bool is_simple_pidl(const void *pidl)
{
    if (!pidl || !tt_mem_readable(pidl, 2)) return true;
    uint16_t cb = 0;
    memcpy(&cb, pidl, 2);
    if (cb == 0) return true;
    if (cb < 2 || cb > PIDL_MAX_BYTES - 2) return false;
    const uint8_t *next = (const uint8_t *)pidl + cb;
    if (!tt_mem_readable(next, 2)) return false;
    uint16_t cb2 = 0;
    memcpy(&cb2, next, 2);
    return cb2 == 0;
}

void *make_desktop_pidl()
{
    BYTE *p = (BYTE *)sh_alloc_mem(2);
    if (p) { p[0] = 0; p[1] = 0; }
    return p;
}

void *make_ttp1_pidl(const wstr &path)
{
    if (path.empty() || path.size() > 32760) return nullptr;
    size_t cb = 2 + 4 + (path.size() + 1) * sizeof(WCHAR);
    BYTE *p = (BYTE *)sh_alloc_mem(cb + 2);
    if (!p) return nullptr;
    uint16_t cb16 = (uint16_t)cb;
    memcpy(p, &cb16, 2);
    memcpy(p + 2, PIDL_MAGIC, 4);
    memcpy(p + 6, path.c_str(), (path.size() + 1) * sizeof(WCHAR));
    p[cb] = 0;
    p[cb + 1] = 0;
    return p;
}

/* Decode one SHITEMID if it is a TTP1 segment */
bool decode_ttp1_item(const uint8_t *item, uint16_t cb, wstr &out)
{
    if (cb < 8 || memcmp(item + 2, PIDL_MAGIC, 4) != 0) return false;
    size_t max_chars = (cb - 6) / sizeof(WCHAR);
    if (!max_chars) return false;
    std::vector<WCHAR> buf(max_chars + 1, 0);
    memcpy(buf.data(), item + 6, max_chars * sizeof(WCHAR));
    out = buf.data();
    return !out.empty();
}

wstr join_win_path(const wstr &base, const wstr &rel)
{
    if (base.empty()) return rel;
    if (rel.empty()) return base;
    if ((rel.size() >= 2 && rel[1] == u':') || (rel.size() >= 2 && rel[0] == u'\\' && rel[1] == u'\\'))
        return rel;
    wstr out = base;
    if (out.back() != u'\\' && out.back() != u'/') out.push_back(u'\\');
    size_t start = 0;
    while (start < rel.size() && (rel[start] == u'\\' || rel[start] == u'/')) start++;
    out.append(rel.c_str() + start);
    return out;
}

wstr pidl_to_path_w(const void *pidl)
{
    if (!pidl) return {};
    size_t sz = safe_pidl_size(pidl);
    if (sz <= 2) return {};
    const uint8_t *p = (const uint8_t *)pidl;
    size_t off = 0;
    wstr acc;
    while (off + 2 < sz) {
        uint16_t cb = 0;
        memcpy(&cb, p + off, 2);
        if (cb == 0) break;
        wstr seg;
        if (!decode_ttp1_item(p + off, cb, seg)) return {};
        acc = acc.empty() ? seg : join_win_path(acc, seg);
        off += cb;
    }
    return acc;
}

wstr desktop_dir_w()
{
    auto fn = TT_BUILTIN_FN("shell32", SHGetFolderPathW, HRESULT, HWND, int, HANDLE, DWORD, WCHAR *);
    WCHAR buf[1024] = { 0 };
    if (fn && fn(nullptr, 0x10 /* CSIDL_DESKTOPDIRECTORY */, nullptr, 0, buf) == S_OK && buf[0])
        return buf;
    return {};
}

wstr full_path_w(const WCHAR *path)
{
    auto fn = TT_BUILTIN_FN("kernel32", GetFullPathNameW, DWORD, const WCHAR *, DWORD, WCHAR *, WCHAR **);
    if (!fn || !path) return path ? wstr(path) : wstr{};
    WCHAR stack_buf[1024];
    DWORD n = fn(path, 1024, stack_buf, nullptr);
    if (n > 0 && n < 1024) return wstr(stack_buf, n);
    if (n >= 1024 && n <= 32760) {
        std::vector<WCHAR> dyn(n + 1, 0);
        DWORD n2 = fn(path, n + 1, dyn.data(), nullptr);
        if (n2 > 0 && n2 <= n) return wstr(dyn.data(), n2);
    }
    return wstr(path);
}

DWORD get_file_attrs_w(const wstr &p)
{
    auto fn = TT_BUILTIN_FN("kernel32", GetFileAttributesW, DWORD, const WCHAR *);
    return (fn && !p.empty()) ? fn(p.c_str()) : 0xFFFFFFFFu;
}

wstr norm_path_cmp(const wstr &s)
{
    wstr out;
    out.reserve(s.size());
    for (WCHAR c : s) {
        if (c == u'/') c = u'\\';
        if (c >= u'A' && c <= u'Z') c = (WCHAR)(c + 32);
        else if (c > 0x7F) c = (WCHAR)towlower(c);
        out.push_back(c);
    }
    while (out.size() > 1 && out.back() == u'\\' && !(out.size() == 3 && out[1] == u':'))
        out.pop_back();
    return out;
}

#define W(s) ((const WCHAR *)(s))

wstr dir_of_path(const wstr &p)
{
    wstr s = p;
    while (s.size() > 1 && (s.back() == u'\\' || s.back() == u'/') && !(s.size() == 3 && s[1] == u':'))
        s.pop_back();
    size_t pos = s.find_last_of(W(u"\\/"));
    if (pos == wstr::npos) return {};
    if (pos == 2 && s[1] == u':') return s.substr(0, 3);
    if (pos == 0) return s.substr(0, 1);
    return s.substr(0, pos);
}

wstr base_of_path(const wstr &p)
{
    wstr s = p;
    while (s.size() > 1 && (s.back() == u'\\' || s.back() == u'/') && !(s.size() == 3 && s[1] == u':'))
        s.pop_back();
    size_t pos = s.find_last_of(W(u"\\/"));
    return pos == wstr::npos ? s : s.substr(pos + 1);
}

bool safe_read_wstr(const WCHAR *p, wstr &out, size_t max_chars = 32760)
{
    if (!p) return false;
    size_t len = 0;
    if (!tt_safe_wcsnlen(p, max_chars, &len)) return false;
    out.assign(p, len);
    return true;
}

int wcsicmp_s32(const wstr &a, const wstr &b)
{
    size_t n = a.size() < b.size() ? a.size() : b.size();
    for (size_t i = 0; i < n; i++) {
        WCHAR x = (WCHAR)towlower(a[i]), y = (WCHAR)towlower(b[i]);
        if (x != y) return x < y ? -1 : 1;
    }
    return a.size() < b.size() ? -1 : (a.size() > b.size() ? 1 : 0);
}

/* Compare two single SHITEMID elements */
bool item_id_equal(const uint8_t *a, uint16_t cba, const uint8_t *b, uint16_t cbb)
{
    wstr pa, pb;
    if (decode_ttp1_item(a, cba, pa) && decode_ttp1_item(b, cbb, pb))
        return norm_path_cmp(pa) == norm_path_cmp(pb);
    return cba == cbb && memcmp(a, b, cba) == 0;
}

/* Temporary property store table keyed by normalized item path (for SHSetTemporaryPropertyForItem / GetPropertyStore) */
pthread_mutex_t temp_props_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<std::string, IPropertyStore_s32 *> temp_props_by_path;

std::string temp_prop_key(const wstr &path)
{
    wstr n = norm_path_cmp(path.empty() ? desktop_dir_w() : path);
    tt::U8 u(n.c_str());
    return std::string(u.c_str());
}

IPropertyStore_s32 *get_or_create_temp_prop_store(const wstr &path, bool create)
{
    std::string key = temp_prop_key(path);
    {
        tt::ScopedLock l(temp_props_lock);
        auto it = temp_props_by_path.find(key);
        if (it != temp_props_by_path.end()) {
            it->second->AddRef();
            return it->second;
        }
    }
    if (!create) return nullptr;
    auto fn = TT_BUILTIN_FN("propsys", PSCreateMemoryPropertyStore, HRESULT, const GUID *, void **);
    if (!fn) return nullptr;
    IPropertyStore_s32 *ps = nullptr;
    if (fn(&IID_IPropertyStore_s32, (void **)&ps) != S_OK || !ps) return nullptr;
    IPropertyStore_s32 *winner = nullptr;
    {
        tt::ScopedLock l(temp_props_lock);
        auto it = temp_props_by_path.find(key);
        if (it != temp_props_by_path.end()) {
            winner = it->second;
            winner->AddRef();
        } else {
            ps->AddRef();   /* map owns one ref, caller gets the other */
            temp_props_by_path.emplace(std::move(key), ps);
            return ps;
        }
    }
    ps->Release();
    return winner;
}

/* Standard Windows Shell filesystem PROPERTYKEYs (exact propkey.h GUIDs + PIDs) */
struct WIN32_FILE_ATTRIBUTE_DATA_s32 {
    DWORD dwFileAttributes;
    FILETIME_s32 ftCreationTime;
    FILETIME_s32 ftLastAccessTime;
    FILETIME_s32 ftLastWriteTime;
    DWORD nFileSizeHigh;
    DWORD nFileSizeLow;
};
static_assert(sizeof(WIN32_FILE_ATTRIBUTE_DATA_s32) == 36);

constexpr GUID FMTID_Storage_s32 = { 0xb725f130, 0x47ef, 0x101a, { 0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac } };
constexpr GUID FMTID_FileName_s32 = { 0x41cf5ae0, 0xf75a, 0x4806, { 0xbd, 0x87, 0x59, 0xc7, 0xd9, 0x24, 0x8e, 0xb9 } };
constexpr GUID FMTID_ItemPath_s32 = { 0xe3e0584c, 0xb788, 0x4a5a, { 0xbb, 0x20, 0x7f, 0x5a, 0x44, 0xc9, 0xac, 0xdd } };
constexpr GUID FMTID_ShellDetails_s32 = { 0x28636aa6, 0x953d, 0x11d2, { 0xb5, 0xd6, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0xd0 } };
constexpr GUID FMTID_FileExt_s32 = { 0xe4f10a3c, 0x49e6, 0x405d, { 0x82, 0x88, 0xa2, 0x3b, 0xd4, 0xee, 0xaa, 0x6c } };

constexpr PROPERTYKEY PKEY_ItemNameDisplay_s32       = { FMTID_Storage_s32, 10 };
constexpr PROPERTYKEY PKEY_Size_s32                  = { FMTID_Storage_s32, 12 };
constexpr PROPERTYKEY PKEY_FileAttributes_s32        = { FMTID_Storage_s32, 13 };
constexpr PROPERTYKEY PKEY_DateModified_s32          = { FMTID_Storage_s32, 14 };
constexpr PROPERTYKEY PKEY_DateCreated_s32           = { FMTID_Storage_s32, 15 };
constexpr PROPERTYKEY PKEY_DateAccessed_s32          = { FMTID_Storage_s32, 16 };
constexpr PROPERTYKEY PKEY_FileName_s32              = { FMTID_FileName_s32, 100 };
constexpr PROPERTYKEY PKEY_ItemFolderPathDisplay_s32 = { FMTID_ItemPath_s32, 6 };
constexpr PROPERTYKEY PKEY_ItemPathDisplay_s32       = { FMTID_ItemPath_s32, 7 };
constexpr PROPERTYKEY PKEY_ItemType_s32              = { FMTID_ShellDetails_s32, 11 };
constexpr PROPERTYKEY PKEY_ParsingPath_s32           = { FMTID_ShellDetails_s32, 30 };
constexpr PROPERTYKEY PKEY_FileExtension_s32         = { FMTID_FileExt_s32, 100 };

bool pkey_eq_s32(const PROPERTYKEY &a, const PROPERTYKEY &b)
{
    return a.pid == b.pid && a.fmtid == b.fmtid;
}

bool get_file_attr_data_w(const wstr &p, WIN32_FILE_ATTRIBUTE_DATA_s32 &out)
{
    memset(&out, 0, sizeof(out));
    if (p.empty()) return false;
    auto fn = TT_BUILTIN_FN("kernel32", GetFileAttributesExW, BOOL, const WCHAR *, int, void *);
    return fn && fn(p.c_str(), 0 /* GetFileExInfoStandard */, &out);
}

wstr ext_of_name(const wstr &name)
{
    size_t dot = name.find_last_of((WCHAR)u'.');
    if (dot == wstr::npos || dot == 0 || dot + 1 >= name.size()) return {};
    return name.substr(dot);
}

bool set_pv_wstr(PROPVARIANT *pv, const wstr &s)
{
    WCHAR *dup = co_dup_wstr(s);
    if (!dup) return false;
    pv->vt = VT_LPWSTR;
    pv->pwszVal = dup;
    return true;
}

void set_pv_ft(PROPVARIANT *pv, const FILETIME_s32 &ft)
{
    pv->vt = 64 /* VT_FILETIME */;
    pv->uhVal = ((ULONGLONG)ft.dwHighDateTime << 32) | (ULONGLONG)ft.dwLowDateTime;
}

/* Synthesize standard filesystem properties for eff_path into *pv (returns true if populated). */
bool synth_fs_property(const wstr &eff, const PROPERTYKEY &key, PROPVARIANT *pv)
{
    if (eff.empty()) return false;
    wstr base = base_of_path(eff);
    if (base.empty()) base = eff;

    if (pkey_eq_s32(key, PKEY_ItemNameDisplay_s32) || pkey_eq_s32(key, PKEY_FileName_s32))
        return set_pv_wstr(pv, base);
    if (pkey_eq_s32(key, PKEY_ItemPathDisplay_s32) || pkey_eq_s32(key, PKEY_ParsingPath_s32))
        return set_pv_wstr(pv, eff);
    if (pkey_eq_s32(key, PKEY_ItemFolderPathDisplay_s32))
        return set_pv_wstr(pv, dir_of_path(eff));

    WIN32_FILE_ATTRIBUTE_DATA_s32 fad = {};
    if (!get_file_attr_data_w(eff, fad)) return false;
    bool is_dir = (fad.dwFileAttributes & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */) != 0;

    if (pkey_eq_s32(key, PKEY_FileAttributes_s32)) {
        pv->vt = VT_UI4;
        pv->ulVal = fad.dwFileAttributes;
        return true;
    }
    if (pkey_eq_s32(key, PKEY_DateModified_s32)) { set_pv_ft(pv, fad.ftLastWriteTime); return true; }
    if (pkey_eq_s32(key, PKEY_DateCreated_s32))  { set_pv_ft(pv, fad.ftCreationTime); return true; }
    if (pkey_eq_s32(key, PKEY_DateAccessed_s32)) { set_pv_ft(pv, fad.ftLastAccessTime); return true; }
    if (pkey_eq_s32(key, PKEY_Size_s32)) {
        if (is_dir) return false;
        pv->vt = VT_UI8;
        pv->uhVal = ((ULONGLONG)fad.nFileSizeHigh << 32) | (ULONGLONG)fad.nFileSizeLow;
        return true;
    }
    if (pkey_eq_s32(key, PKEY_FileExtension_s32)) {
        if (is_dir) return false;
        wstr ext = ext_of_name(base);
        return ext.empty() ? false : set_pv_wstr(pv, ext);
    }
    if (pkey_eq_s32(key, PKEY_ItemType_s32)) {
        if (is_dir) return set_pv_wstr(pv, wstr(W(u"Directory")));
        wstr ext = ext_of_name(base);
        return set_pv_wstr(pv, ext);
    }
    return false;
}

std::vector<PROPERTYKEY> collect_fs_keys(const wstr &eff, IPropertyStore_s32 *overlay)
{
    std::vector<PROPERTYKEY> keys;
    auto push_uniq = [&](const PROPERTYKEY &k) {
        for (const auto &e : keys) if (pkey_eq_s32(e, k)) return;
        keys.push_back(k);
    };
    if (!eff.empty()) {
        push_uniq(PKEY_ItemNameDisplay_s32);
        push_uniq(PKEY_FileName_s32);
        push_uniq(PKEY_ItemPathDisplay_s32);
        push_uniq(PKEY_ItemFolderPathDisplay_s32);
        push_uniq(PKEY_ParsingPath_s32);
        WIN32_FILE_ATTRIBUTE_DATA_s32 fad = {};
        if (get_file_attr_data_w(eff, fad)) {
            bool is_dir = (fad.dwFileAttributes & 0x10u) != 0;
            push_uniq(PKEY_FileAttributes_s32);
            push_uniq(PKEY_DateModified_s32);
            push_uniq(PKEY_DateCreated_s32);
            push_uniq(PKEY_DateAccessed_s32);
            push_uniq(PKEY_ItemType_s32);
            if (!is_dir) {
                push_uniq(PKEY_Size_s32);
                if (!ext_of_name(base_of_path(eff)).empty())
                    push_uniq(PKEY_FileExtension_s32);
            }
        }
    }
    if (overlay) {
        DWORD oc = 0;
        if (overlay->GetCount(&oc) == S_OK) {
            for (DWORD i = 0; i < oc; i++) {
                PROPERTYKEY pk = {};
                if (overlay->GetAt(i, &pk) == S_OK) push_uniq(pk);
            }
        }
    }
    return keys;
}

} /* anonymous namespace */

/* Read-through filesystem IPropertyStore (outside anon namespace per Check 10) */
namespace tt_shell32_pidl_com {

class FsPropertyStoreImpl final : public tt::Com<FsPropertyStoreImpl, IPropertyStore_s32> {
    wstr path_;
    IPropertyStore_s32 *overlay_ = nullptr;
public:
    FsPropertyStoreImpl(wstr eff_path, IPropertyStore_s32 *overlay)
        : path_(std::move(eff_path)), overlay_(overlay) {}
    ~FsPropertyStoreImpl()
    {
        if (overlay_) overlay_->Release();
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IPropertyStore_s32 });
    }
    HRESULT WINAPI GetCount(DWORD *cProps) override
    {
        if (!cProps || !tt_mem_writable(cProps, sizeof(*cProps))) return E_POINTER;
        auto keys = collect_fs_keys(path_, overlay_);
        *cProps = (DWORD)keys.size();
        return S_OK;
    }
    HRESULT WINAPI GetAt(DWORD iProp, PROPERTYKEY *pkey) override
    {
        if (!pkey || !tt_mem_writable(pkey, sizeof(*pkey))) return E_POINTER;
        auto keys = collect_fs_keys(path_, overlay_);
        if (iProp >= keys.size()) return E_INVALIDARG;
        *pkey = keys[iProp];
        return S_OK;
    }
    HRESULT WINAPI GetValue(const PROPERTYKEY *key, PROPVARIANT *pv) override
    {
        if (!pv || !tt_mem_writable(pv, sizeof(*pv))) return E_POINTER;
        memset(pv, 0, sizeof(*pv));
        if (!key || !tt_mem_readable(key, sizeof(*key))) return E_INVALIDARG;
        PROPERTYKEY k = {};
        memcpy(&k, key, sizeof(k));
        if (overlay_) {
            HRESULT hr = overlay_->GetValue(&k, pv);
            if (hr == S_OK && pv->vt != VT_EMPTY) return S_OK;
            clear_propvar(pv);
        }
        synth_fs_property(path_, k, pv);
        return S_OK;
    }
    HRESULT WINAPI SetValue(const PROPERTYKEY *key, const PROPVARIANT *pv) override
    {
        if (!key || !pv || !tt_mem_readable(key, sizeof(*key)) || !tt_mem_readable(pv, sizeof(*pv)))
            return E_INVALIDARG;
        if (!overlay_) return (HRESULT)0x80070005u /* E_ACCESSDENIED */;
        return overlay_->SetValue(key, pv);
    }
    HRESULT WINAPI Commit() override
    {
        return overlay_ ? overlay_->Commit() : S_OK;
    }
};

} /* namespace tt_shell32_pidl_com */

namespace {

/* ------------------------------------------------------------------ IEnumIDList */

class EnumIDListImpl final : public tt::Com<EnumIDListImpl, IEnumIDList_s32> {
    std::vector<wstr> names_;
    size_t idx_ = 0;
public:
    explicit EnumIDListImpl(std::vector<wstr> names) : names_(std::move(names)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IEnumIDList_s32 });
    }
    HRESULT WINAPI Next(ULONG celt, void **rgelt, ULONG *pceltFetched) override
    {
        if (pceltFetched) {
            if (!tt_mem_writable(pceltFetched, sizeof(ULONG))) return E_POINTER;
            *pceltFetched = 0;
        }
        if (celt > 1 && !pceltFetched) return E_INVALIDARG;
        if (celt > 0) {
            size_t bytes = 0;
            if (!rgelt || !tt::checked_mul((size_t)celt, sizeof(void *), &bytes) || !tt_mem_writable(rgelt, bytes))
                return E_POINTER;
        }
        ULONG got = 0;
        while (got < celt && idx_ < names_.size()) {
            void *p = make_ttp1_pidl(names_[idx_]);
            if (!p) {
                for (ULONG j = 0; j < got; j++) sh_free_mem(rgelt[j]);
                return E_OUTOFMEMORY;
            }
            rgelt[got++] = p;
            idx_++;
        }
        if (pceltFetched) *pceltFetched = got;
        return got == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        size_t rem = names_.size() - idx_;
        if (celt <= rem) { idx_ += celt; return S_OK; }
        idx_ = names_.size();
        return S_FALSE;
    }
    HRESULT WINAPI Reset() override { idx_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumIDList_s32 **ppenum) override
    {
        if (!ppenum || !tt_mem_writable(ppenum, sizeof(*ppenum))) return E_POINTER;
        auto *c = new EnumIDListImpl(names_);
        c->idx_ = idx_;
        *ppenum = c;
        return S_OK;
    }
};

/* ------------------------------------------------------------------ IShellFolder2 + IPersistFolder2 tear-off */

class ShellFolderImpl;

class ShellFolderPersist final : public tt::Com<ShellFolderPersist, IPersistFolder2_s32> {
    ShellFolderImpl *owner_;
public:
    explicit ShellFolderPersist(ShellFolderImpl *owner);
    ~ShellFolderPersist();
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI GetClassID(GUID *pClassID) override;
    HRESULT WINAPI Initialize(const void *pidl) override;
    HRESULT WINAPI GetCurFolder(void **ppidl) override;
};

class ShellFolderImpl final : public tt::Com<ShellFolderImpl, IShellFolder2_s32> {
public:
    wstr dir_;         /* "" = Desktop root */
    bool is_desktop_;
    explicit ShellFolderImpl(const wstr &dir, bool desktop) : dir_(dir), is_desktop_(desktop) {}

    wstr effective_dir() const { return is_desktop_ ? desktop_dir_w() : dir_; }

    wstr resolve_child(const void *pidl) const
    {
        if (!pidl || is_desktop_pidl(pidl)) return effective_dir();
        wstr p = pidl_to_path_w(pidl);
        if (p.empty()) return {};
        if (is_desktop_ || (p.size() >= 2 && p[1] == u':') || (p.size() >= 2 && p[0] == u'\\' && p[1] == u'\\'))
            return p;
        return join_win_path(dir_, p);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_IShellFolder_s32 || iid == IID_IShellFolder2_s32) {
            AddRef();
            *out = static_cast<IShellFolder2_s32 *>(this);
            return S_OK;
        }
        if (iid == IID_IPersist_s32 || iid == IID_IPersistFolder_s32 || iid == IID_IPersistFolder2_s32) {
            *out = static_cast<IPersistFolder2_s32 *>(new ShellFolderPersist(this));
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }

    HRESULT WINAPI ParseDisplayName(HWND, void *, WCHAR *pszDisplayName, ULONG *pchEaten, void **ppidl, ULONG *pdwAttributes) override
    {
        if (ppidl && tt_mem_writable(ppidl, sizeof(*ppidl))) *ppidl = nullptr;
        if (!pszDisplayName || !ppidl || !tt_mem_writable(ppidl, sizeof(*ppidl))) return E_INVALIDARG;
        wstr name;
        if (!safe_read_wstr(pszDisplayName, name)) return E_INVALIDARG;
        if (name.empty()) return E_INVALIDARG;
        wstr combined = is_desktop_ ? full_path_w(name.c_str()) : full_path_w(join_win_path(dir_, name).c_str());
        DWORD attrs = get_file_attrs_w(combined);
        if (attrs == 0xFFFFFFFFu) return (HRESULT)0x80070002; /* ERROR_FILE_NOT_FOUND */
        wstr out_seg = is_desktop_ ? combined : name;
        void *p = make_ttp1_pidl(out_seg);
        if (!p) return E_OUTOFMEMORY;
        *ppidl = p;
        if (pchEaten && tt_mem_writable(pchEaten, sizeof(*pchEaten))) *pchEaten = (ULONG)name.size();
        if (pdwAttributes && tt_mem_writable(pdwAttributes, sizeof(*pdwAttributes))) {
            DWORD a = 0x40000000 /* SFGAO_FILESYSTEM */ | ((attrs & 0x10 /* FILE_ATTRIBUTE_DIRECTORY */) ? 0x20000000 /* SFGAO_FOLDER */ : 0x00400000 /* SFGAO_STREAM */);
            *pdwAttributes &= a;
        }
        return S_OK;
    }

    HRESULT WINAPI EnumObjects(HWND, DWORD grfFlags, IEnumIDList_s32 **ppenumIDList) override
    {
        if (!ppenumIDList || !tt_mem_writable(ppenumIDList, sizeof(*ppenumIDList))) return E_POINTER;
        *ppenumIDList = nullptr;
        wstr d = effective_dir();
        if (d.empty()) {
            *ppenumIDList = new EnumIDListImpl({});
            return S_OK;
        }
        wstr pat = join_win_path(d, wstr(W(u"*")));
        auto fff = TT_BUILTIN_FN("kernel32", FindFirstFileW, HANDLE, const WCHAR *, WIN32_FIND_DATAW_s32 *);
        auto fnf = TT_BUILTIN_FN("kernel32", FindNextFileW, BOOL, HANDLE, WIN32_FIND_DATAW_s32 *);
        auto fc  = TT_BUILTIN_FN("kernel32", FindClose, BOOL, HANDLE);
        std::vector<wstr> items;
        if (fff && fnf && fc) {
            WIN32_FIND_DATAW_s32 fd = {};
            HANDLE h = fff(pat.c_str(), &fd);
            if (h != (HANDLE)(intptr_t)-1) {
                do {
                    wstr fn(fd.cFileName);
                    if (fn == W(u".") || fn == W(u"..")) continue;
                    bool is_d = (fd.dwFileAttributes & 0x10) != 0;
                    bool is_h = (fd.dwFileAttributes & 0x02) != 0;
                    if (is_h && !(grfFlags & 0x80 /* SHCONTF_INCLUDEHIDDEN */)) continue;
                    if (is_d && !(grfFlags & 0x20 /* SHCONTF_FOLDERS */)) continue;
                    if (!is_d && !(grfFlags & 0x40 /* SHCONTF_NONFOLDERS */)) continue;
                    items.push_back(is_desktop_ ? join_win_path(d, fn) : fn);
                } while (fnf(h, &fd));
                fc(h);
            }
        }
        *ppenumIDList = new EnumIDListImpl(std::move(items));
        return S_OK;
    }

    HRESULT WINAPI BindToObject(const void *pidl, void *, const GUID &riid, void **ppv) override
    {
        if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
        *ppv = nullptr;
        if (!pidl) return E_INVALIDARG;
        if (is_desktop_pidl(pidl)) return QueryInterface(riid, ppv);
        wstr target = resolve_child(pidl);
        if (target.empty()) return E_INVALIDARG;
        auto *child = new ShellFolderImpl(target, false);
        HRESULT hr = child->QueryInterface(riid, ppv);
        child->Release();
        return hr;
    }

    HRESULT WINAPI BindToStorage(const void *pidl, void *pbc, const GUID &riid, void **ppv) override
    {
        return BindToObject(pidl, pbc, riid, ppv);
    }

    HRESULT WINAPI CompareIDs(LPARAM, const void *pidl1, const void *pidl2) override
    {
        if (!pidl1 || !pidl2) return E_INVALIDARG;
        wstr a = resolve_child(pidl1), b = resolve_child(pidl2);
        int cmp = wcsicmp_s32(a, b);
        return (HRESULT)(USHORT)(cmp < 0 ? -1 : (cmp > 0 ? 1 : 0));
    }

    HRESULT WINAPI CreateViewObject(HWND, const GUID &, void **ppv) override
    {
        if (ppv && tt_mem_writable(ppv, sizeof(*ppv))) *ppv = nullptr;
        return E_NOINTERFACE;
    }

    HRESULT WINAPI GetAttributesOf(UINT cidl, const void **apidl, ULONG *rgfInOut) override
    {
        if (!rgfInOut || !tt_mem_writable(rgfInOut, sizeof(*rgfInOut))) return E_POINTER;
        if (cidl > 0) {
            size_t bytes = 0;
            if (!apidl || !tt::checked_mul((size_t)cidl, sizeof(void *), &bytes) || !tt_mem_readable(apidl, bytes))
                return E_INVALIDARG;
        }
        ULONG mask = *rgfInOut;
        if (cidl == 0) {
            *rgfInOut = mask & (0x40000000 | 0x20000000 | 0x10000000);
            return S_OK;
        }
        ULONG common = mask;
        for (UINT i = 0; i < cidl; i++) {
            wstr p = resolve_child(apidl[i]);
            DWORD fa = get_file_attrs_w(p);
            ULONG a = 0x40000000 /* SFGAO_FILESYSTEM */ | 0x10000000 /* SFGAO_FILESYSANCESTOR */;
            if (fa != 0xFFFFFFFFu && (fa & 0x10)) a |= 0x20000000 /* SFGAO_FOLDER */;
            else a |= 0x00400000 /* SFGAO_STREAM */;
            common &= a;
        }
        *rgfInOut = common;
        return S_OK;
    }

    HRESULT WINAPI GetUIObjectOf(HWND, UINT, const void **, const GUID &, UINT *, void **ppv) override
    {
        if (ppv && tt_mem_writable(ppv, sizeof(*ppv))) *ppv = nullptr;
        return E_NOINTERFACE;
    }

    HRESULT WINAPI GetDisplayNameOf(const void *pidl, DWORD uFlags, STRRET_s32 *pName) override
    {
        if (!pName || !tt_mem_writable(pName, sizeof(*pName))) return E_INVALIDARG;
        wstr full = resolve_child(pidl);
        if (full.empty()) return E_INVALIDARG;
        wstr text;
        if (uFlags & 0x8000 /* SHGDN_FORPARSING */) {
            text = (!is_desktop_ && (uFlags & 0x0001 /* SHGDN_INFOLDER */)) ? base_of_path(full) : full;
        } else {
            text = base_of_path(full);
            if (text.empty()) text = full;
        }
        WCHAR *dup = co_dup_wstr(text);
        if (!dup) return E_OUTOFMEMORY;
        pName->uType = 0 /* STRRET_WSTR */;
        pName->pOleStr = dup;
        return S_OK;
    }

    HRESULT WINAPI SetNameOf(HWND, const void *, const WCHAR *, DWORD, void **ppidlOut) override
    {
        if (ppidlOut && tt_mem_writable(ppidlOut, sizeof(*ppidlOut))) *ppidlOut = nullptr;
        return E_NOTIMPL;
    }

    /* IShellFolder2 */
    HRESULT WINAPI GetDefaultSearchGUID(GUID *) override { return E_NOTIMPL; }
    HRESULT WINAPI EnumSearches(void **ppenum) override { if (ppenum && tt_mem_writable(ppenum, sizeof(*ppenum))) *ppenum = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetDefaultColumn(DWORD, ULONG *pSort, ULONG *pDisplay) override
    {
        if (pSort && tt_mem_writable(pSort, sizeof(*pSort))) *pSort = 0;
        if (pDisplay && tt_mem_writable(pDisplay, sizeof(*pDisplay))) *pDisplay = 0;
        return S_OK;
    }
    HRESULT WINAPI GetDefaultColumnState(UINT, DWORD *pcsFlags) override
    {
        if (!pcsFlags || !tt_mem_writable(pcsFlags, sizeof(*pcsFlags))) return E_POINTER;
        *pcsFlags = 1 /* SHCOLSTATE_TYPE_STR */ | 0x10 /* SHCOLSTATE_ONBYDEFAULT */;
        return S_OK;
    }
    HRESULT WINAPI GetDetailsEx(const void *, const PROPERTYKEY *, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetDetailsOf(const void *, UINT, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI MapColumnToSCID(UINT, PROPERTYKEY *) override { return E_NOTIMPL; }
};

ShellFolderPersist::ShellFolderPersist(ShellFolderImpl *owner) : owner_(owner) { owner_->AddRef(); }
ShellFolderPersist::~ShellFolderPersist() { owner_->Release(); }
HRESULT WINAPI ShellFolderPersist::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
HRESULT WINAPI ShellFolderPersist::GetClassID(GUID *pClassID)
{
    if (!pClassID || !tt_mem_writable(pClassID, sizeof(*pClassID))) return E_POINTER;
    *pClassID = owner_->is_desktop_ ? CLSID_ShellDesktop_s32 : CLSID_ShellFSFolder_s32;
    return S_OK;
}
HRESULT WINAPI ShellFolderPersist::Initialize(const void *pidl)
{
    if (!pidl) return E_INVALIDARG;
    if (is_desktop_pidl(pidl)) { owner_->is_desktop_ = true; owner_->dir_.clear(); return S_OK; }
    wstr p = pidl_to_path_w(pidl);
    if (p.empty()) return E_INVALIDARG;
    owner_->is_desktop_ = false;
    owner_->dir_ = std::move(p);
    return S_OK;
}
HRESULT WINAPI ShellFolderPersist::GetCurFolder(void **ppidl)
{
    if (!ppidl || !tt_mem_writable(ppidl, sizeof(*ppidl))) return E_POINTER;
    *ppidl = owner_->is_desktop_ ? make_desktop_pidl() : make_ttp1_pidl(owner_->dir_);
    return *ppidl ? S_OK : E_OUTOFMEMORY;
}

/* ------------------------------------------------------------------ IShellItem2 + IPersistIDList tear-off */

class ShellItem2Impl;

class ShellItemPersistIDList final : public tt::Com<ShellItemPersistIDList, IPersistIDList_s32> {
    ShellItem2Impl *owner_;
public:
    explicit ShellItemPersistIDList(ShellItem2Impl *owner);
    ~ShellItemPersistIDList();
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    HRESULT WINAPI GetClassID(GUID *pClassID) override;
    HRESULT WINAPI SetIDList(const void *pidl) override;
    HRESULT WINAPI GetIDList(void **ppidl) override;
};

class ShellItem2Impl final : public tt::Com<ShellItem2Impl, IShellItem2_s32> {
public:
    wstr path_;   /* "" = Desktop */
    explicit ShellItem2Impl(const wstr &p) : path_(p) {}

    wstr eff_path() const { return path_.empty() ? desktop_dir_w() : path_; }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_IShellItem_s32 || iid == IID_IShellItem2_s32) {
            AddRef();
            *out = static_cast<IShellItem2_s32 *>(this);
            return S_OK;
        }
        if (iid == IID_IPersist_s32 || iid == IID_IPersistIDList_s32) {
            *out = static_cast<IPersistIDList_s32 *>(new ShellItemPersistIDList(this));
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }

    HRESULT WINAPI BindToHandler(void *, const GUID &bhid, const GUID &riid, void **ppv) override
    {
        if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
        *ppv = nullptr;
        if (bhid == BHID_SFObject_s32) {
            auto *sf = new ShellFolderImpl(path_, path_.empty());
            HRESULT hr = sf->QueryInterface(riid, ppv);
            sf->Release();
            return hr;
        }
        if (bhid == BHID_PropertyStore_s32) {
            return GetPropertyStore(0, riid, ppv);
        }
        return E_NOTIMPL;
    }

    HRESULT WINAPI GetParent(IShellItem_s32 **ppsi) override
    {
        if (!ppsi || !tt_mem_writable(ppsi, sizeof(*ppsi))) return E_POINTER;
        *ppsi = nullptr;
        if (path_.empty()) return (HRESULT)0x800401E5 /* MK_E_NOOBJECT */;
        wstr d = dir_of_path(path_);
        *ppsi = new ShellItem2Impl(d == path_ ? wstr{} : d);
        return S_OK;
    }

    HRESULT WINAPI GetDisplayName(DWORD sigdn, WCHAR **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        wstr p = eff_path();
        switch (sigdn) {
        case 0x80058000: /* SIGDN_FILESYSPATH */
        case 0x80028000: /* SIGDN_DESKTOPABSOLUTEPARSING */
        case 0x8004c000: /* SIGDN_DESKTOPABSOLUTEEDITING */
            *out = co_dup_wstr(p);
            return *out ? S_OK : E_OUTOFMEMORY;
        case 0x80068000: { /* SIGDN_URL */
            wstr u(W(u"file:///"));
            for (WCHAR c : p) u.push_back(c == u'\\' ? u'/' : c);
            *out = co_dup_wstr(u);
            return *out ? S_OK : E_OUTOFMEMORY;
        }
        case 0:          /* SIGDN_NORMALDISPLAY */
        case 0x80018001: /* SIGDN_PARENTRELATIVEPARSING */
        case 0x80031001: /* SIGDN_PARENTRELATIVEEDITING */
        case 0x8007c001: /* SIGDN_PARENTRELATIVEFORADDRESSBAR */
        case 0x80080001: /* SIGDN_PARENTRELATIVE */
        case 0x80094001: { /* SIGDN_PARENTRELATIVEFORUI */
            wstr nm = path_.empty() ? wstr((const WCHAR *)u"Desktop") : base_of_path(path_);
            if (nm.empty()) nm = path_;
            *out = co_dup_wstr(nm);
            return *out ? S_OK : E_OUTOFMEMORY;
        }
        }
        return E_INVALIDARG;
    }

    HRESULT WINAPI GetAttributes(DWORD mask, DWORD *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        DWORD fa = get_file_attrs_w(eff_path());
        DWORD a = 0x40000000 /* SFGAO_FILESYSTEM */ | 0x10000000 /* SFGAO_FILESYSANCESTOR */;
        if (fa != 0xFFFFFFFFu && (fa & 0x10)) a |= 0x20000000 /* SFGAO_FOLDER */;
        else a |= 0x00400000 /* SFGAO_STREAM */;
        *out = a & mask;
        return (*out == mask) ? S_OK : S_FALSE;
    }

    HRESULT WINAPI Compare(IShellItem_s32 *other, DWORD, int *order) override
    {
        if (!other || !order || !tt_mem_writable(order, sizeof(*order))) return E_INVALIDARG;
        WCHAR *bp = nullptr;
        wstr b;
        if (other->GetDisplayName(0x80058000, &bp) == S_OK && bp) {
            b = bp;
            sh_free_mem(bp);
        }
        int r = wcsicmp_s32(eff_path(), b);
        *order = r;
        return r ? S_FALSE : S_OK;
    }

    /* IShellItem2 */
    HRESULT WINAPI GetPropertyStore(DWORD, const GUID &riid, void **ppv) override
    {
        if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
        *ppv = nullptr;
        IPropertyStore_s32 *overlay = get_or_create_temp_prop_store(path_, true);
        auto *fs_ps = new tt_shell32_pidl_com::FsPropertyStoreImpl(eff_path(), overlay);
        HRESULT hr = fs_ps->QueryInterface(riid, ppv);
        fs_ps->Release();
        return hr;
    }
    HRESULT WINAPI GetPropertyStoreWithCreateObject(DWORD flags, tt::IUnknown *, const GUID &riid, void **ppv) override
    {
        return GetPropertyStore(flags, riid, ppv);
    }
    HRESULT WINAPI GetPropertyStoreForKeys(const PROPERTYKEY *, UINT, DWORD flags, const GUID &riid, void **ppv) override
    {
        return GetPropertyStore(flags, riid, ppv);
    }
    HRESULT WINAPI GetPropertyDescriptionList(const PROPERTYKEY &, const GUID &, void **ppv) override
    {
        if (ppv && tt_mem_writable(ppv, sizeof(*ppv))) *ppv = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI Update(void *) override { return S_OK; }
    HRESULT WINAPI GetProperty(const PROPERTYKEY *key, PROPVARIANT *ppropvar) override
    {
        if (!ppropvar || !tt_mem_writable(ppropvar, sizeof(*ppropvar))) return E_POINTER;
        memset(ppropvar, 0, sizeof(*ppropvar));
        if (!key || !tt_mem_readable(key, sizeof(*key))) return E_INVALIDARG;
        PROPERTYKEY k = {};
        memcpy(&k, key, sizeof(k));
        IPropertyStore_s32 *ps = get_or_create_temp_prop_store(path_, false);
        if (ps) {
            HRESULT hr = ps->GetValue(&k, ppropvar);
            ps->Release();
            if (hr == S_OK && ppropvar->vt != VT_EMPTY) return S_OK;
            clear_propvar(ppropvar);
        }
        synth_fs_property(eff_path(), k, ppropvar);
        return S_OK;
    }
    HRESULT WINAPI GetCLSID(const PROPERTYKEY *key, GUID *pclsid) override
    {
        if (!pclsid || !tt_mem_writable(pclsid, sizeof(*pclsid))) return E_POINTER;
        PROPVARIANT pv = {};
        HRESULT hr = GetProperty(key, &pv);
        if (hr != S_OK) { clear_propvar(&pv); return hr; }
        HRESULT ret = E_FAIL;
        if (pv.vt == VT_CLSID && pv.puuid) { *pclsid = *pv.puuid; ret = S_OK; }
        clear_propvar(&pv);
        return ret;
    }
    HRESULT WINAPI GetFileTime(const PROPERTYKEY *key, FILETIME_s32 *pft) override
    {
        if (!pft || !tt_mem_writable(pft, sizeof(*pft))) return E_POINTER;
        PROPVARIANT pv = {};
        HRESULT hr = GetProperty(key, &pv);
        if (hr != S_OK) { clear_propvar(&pv); return hr; }
        HRESULT ret = E_FAIL;
        if (pv.vt == 64 /* VT_FILETIME */) {
            pft->dwLowDateTime = (DWORD)(pv.uhVal & 0xFFFFFFFFu);
            pft->dwHighDateTime = (DWORD)(pv.uhVal >> 32);
            ret = S_OK;
        }
        clear_propvar(&pv);
        return ret;
    }
    HRESULT WINAPI GetInt32(const PROPERTYKEY *key, int *pi) override
    {
        if (!pi || !tt_mem_writable(pi, sizeof(*pi))) return E_POINTER;
        PROPVARIANT pv = {};
        HRESULT hr = GetProperty(key, &pv);
        if (hr != S_OK) { clear_propvar(&pv); return hr; }
        HRESULT ret = E_FAIL;
        if (pv.vt == VT_I4 || pv.vt == VT_INT) { *pi = (int)pv.lVal; ret = S_OK; }
        clear_propvar(&pv);
        return ret;
    }
    HRESULT WINAPI GetString(const PROPERTYKEY *key, WCHAR **ppsz) override
    {
        if (!ppsz || !tt_mem_writable(ppsz, sizeof(*ppsz))) return E_POINTER;
        *ppsz = nullptr;
        PROPVARIANT pv = {};
        HRESULT hr = GetProperty(key, &pv);
        if (hr != S_OK) { clear_propvar(&pv); return hr; }
        if (pv.vt == VT_LPWSTR && pv.pwszVal) { *ppsz = pv.pwszVal; return S_OK; }
        clear_propvar(&pv);
        return E_FAIL;
    }
    HRESULT WINAPI GetUInt32(const PROPERTYKEY *key, ULONG *pui) override
    {
        if (!pui || !tt_mem_writable(pui, sizeof(*pui))) return E_POINTER;
        PROPVARIANT pv = {};
        HRESULT hr = GetProperty(key, &pv);
        if (hr != S_OK) { clear_propvar(&pv); return hr; }
        HRESULT ret = E_FAIL;
        if (pv.vt == VT_UI4 || pv.vt == VT_UINT) { *pui = pv.ulVal; ret = S_OK; }
        clear_propvar(&pv);
        return ret;
    }
    HRESULT WINAPI GetUInt64(const PROPERTYKEY *key, ULONGLONG *pull) override
    {
        if (!pull || !tt_mem_writable(pull, sizeof(*pull))) return E_POINTER;
        PROPVARIANT pv = {};
        HRESULT hr = GetProperty(key, &pv);
        if (hr != S_OK) { clear_propvar(&pv); return hr; }
        HRESULT ret = E_FAIL;
        if (pv.vt == VT_UI8) { *pull = pv.uhVal; ret = S_OK; }
        clear_propvar(&pv);
        return ret;
    }
    HRESULT WINAPI GetBool(const PROPERTYKEY *key, BOOL *pf) override
    {
        if (!pf || !tt_mem_writable(pf, sizeof(*pf))) return E_POINTER;
        PROPVARIANT pv = {};
        HRESULT hr = GetProperty(key, &pv);
        if (hr != S_OK) { clear_propvar(&pv); return hr; }
        HRESULT ret = E_FAIL;
        if (pv.vt == VT_BOOL) { *pf = pv.boolVal != 0 ? TRUE : FALSE; ret = S_OK; }
        clear_propvar(&pv);
        return ret;
    }
};

ShellItemPersistIDList::ShellItemPersistIDList(ShellItem2Impl *owner) : owner_(owner) { owner_->AddRef(); }
ShellItemPersistIDList::~ShellItemPersistIDList() { owner_->Release(); }
HRESULT WINAPI ShellItemPersistIDList::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
HRESULT WINAPI ShellItemPersistIDList::GetClassID(GUID *pClassID)
{
    if (!pClassID || !tt_mem_writable(pClassID, sizeof(*pClassID))) return E_POINTER;
    *pClassID = CLSID_ShellFSFolder_s32;
    return S_OK;
}
HRESULT WINAPI ShellItemPersistIDList::SetIDList(const void *pidl)
{
    if (!pidl) return E_INVALIDARG;
    if (is_desktop_pidl(pidl)) { owner_->path_.clear(); return S_OK; }
    wstr p = pidl_to_path_w(pidl);
    if (p.empty()) return E_INVALIDARG;
    owner_->path_ = std::move(p);
    return S_OK;
}
HRESULT WINAPI ShellItemPersistIDList::GetIDList(void **ppidl)
{
    if (!ppidl || !tt_mem_writable(ppidl, sizeof(*ppidl))) return E_POINTER;
    *ppidl = owner_->path_.empty() ? make_desktop_pidl() : make_ttp1_pidl(owner_->path_);
    return *ppidl ? S_OK : E_OUTOFMEMORY;
}

/* ------------------------------------------------------------------ IShellItemArray + IEnumShellItems */

class EnumShellItemsImpl final : public tt::Com<EnumShellItemsImpl, IEnumShellItems_s32> {
    std::vector<IShellItem_s32 *> items_;
    size_t idx_ = 0;
public:
    explicit EnumShellItemsImpl(const std::vector<IShellItem_s32 *> &items) : items_(items)
    {
        for (auto *it : items_) if (it) it->AddRef();
    }
    ~EnumShellItemsImpl() { for (auto *it : items_) if (it) it->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumShellItems_s32 }); }
    HRESULT WINAPI Next(ULONG celt, IShellItem_s32 **rgelt, ULONG *pceltFetched) override
    {
        if (pceltFetched) {
            if (!tt_mem_writable(pceltFetched, sizeof(ULONG))) return E_POINTER;
            *pceltFetched = 0;
        }
        if (celt > 1 && !pceltFetched) return E_INVALIDARG;
        if (celt > 0) {
            size_t bytes = 0;
            if (!rgelt || !tt::checked_mul((size_t)celt, sizeof(void *), &bytes) || !tt_mem_writable(rgelt, bytes))
                return E_POINTER;
        }
        ULONG got = 0;
        while (got < celt && idx_ < items_.size()) {
            rgelt[got] = items_[idx_];
            if (rgelt[got]) rgelt[got]->AddRef();
            got++;
            idx_++;
        }
        if (pceltFetched) *pceltFetched = got;
        return got == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        size_t rem = items_.size() - idx_;
        if (celt <= rem) { idx_ += celt; return S_OK; }
        idx_ = items_.size();
        return S_FALSE;
    }
    HRESULT WINAPI Reset() override { idx_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumShellItems_s32 **ppenum) override
    {
        if (!ppenum || !tt_mem_writable(ppenum, sizeof(*ppenum))) return E_POINTER;
        auto *c = new EnumShellItemsImpl(items_);
        c->idx_ = idx_;
        *ppenum = c;
        return S_OK;
    }
};

class ShellItemArrayImpl final : public tt::Com<ShellItemArrayImpl, IShellItemArray_s32> {
    std::vector<IShellItem_s32 *> items_;
public:
    explicit ShellItemArrayImpl(std::vector<IShellItem_s32 *> items) : items_(std::move(items))
    {
        for (auto *it : items_) if (it) it->AddRef();
    }
    ~ShellItemArrayImpl() { for (auto *it : items_) if (it) it->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IShellItemArray_s32 }); }
    HRESULT WINAPI BindToHandler(void *, const GUID &, const GUID &, void **ppv) override
    {
        if (ppv && tt_mem_writable(ppv, sizeof(*ppv))) *ppv = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetPropertyStore(int, const GUID &, void **ppv) override
    {
        if (ppv && tt_mem_writable(ppv, sizeof(*ppv))) *ppv = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetPropertyDescriptionList(const PROPERTYKEY &, const GUID &, void **ppv) override
    {
        if (ppv && tt_mem_writable(ppv, sizeof(*ppv))) *ppv = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetAttributes(int flags, DWORD mask, DWORD *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        DWORD all = 0xFFFFFFFFu, any = 0;
        for (auto *it : items_) {
            DWORD a = 0;
            if (it) it->GetAttributes(mask, &a);
            all &= a;
            any |= a;
        }
        *out = (flags & 2 /* SIATTRIBFLAGS_OR */) ? any : (items_.empty() ? 0 : all);
        return (*out == mask) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI GetCount(DWORD *pdwNumItems) override
    {
        if (!pdwNumItems || !tt_mem_writable(pdwNumItems, sizeof(*pdwNumItems))) return E_POINTER;
        *pdwNumItems = (DWORD)items_.size();
        return S_OK;
    }
    HRESULT WINAPI GetItemAt(DWORD idx, IShellItem_s32 **ppsi) override
    {
        if (!ppsi || !tt_mem_writable(ppsi, sizeof(*ppsi))) return E_POINTER;
        *ppsi = nullptr;
        if (idx >= items_.size()) return E_INVALIDARG;
        *ppsi = items_[idx];
        if (*ppsi) (*ppsi)->AddRef();
        return S_OK;
    }
    HRESULT WINAPI EnumItems(IEnumShellItems_s32 **ppenum) override
    {
        if (!ppenum || !tt_mem_writable(ppenum, sizeof(*ppenum))) return E_POINTER;
        *ppenum = new EnumShellItemsImpl(items_);
        return S_OK;
    }
};

/* ------------------------------------------------------------------ IEnumFORMATETC + CIDA IDataObject */

class StdEnumFormatEtc final : public tt::Com<StdEnumFormatEtc, IEnumFORMATETC_s32> {
    std::vector<FORMATETC_s32> fmts_;
    size_t idx_ = 0;
public:
    explicit StdEnumFormatEtc(std::vector<FORMATETC_s32> fmts) : fmts_(std::move(fmts)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IEnumFORMATETC_s32 }); }
    HRESULT WINAPI Next(ULONG celt, FORMATETC_s32 *rgelt, ULONG *pceltFetched) override
    {
        if (pceltFetched) {
            if (!tt_mem_writable(pceltFetched, sizeof(ULONG))) return E_POINTER;
            *pceltFetched = 0;
        }
        if (celt > 1 && !pceltFetched) return E_INVALIDARG;
        if (celt > 0) {
            size_t bytes = 0;
            if (!rgelt || !tt::checked_mul((size_t)celt, sizeof(FORMATETC_s32), &bytes) || !tt_mem_writable(rgelt, bytes))
                return E_POINTER;
        }
        ULONG got = 0;
        while (got < celt && idx_ < fmts_.size()) rgelt[got++] = fmts_[idx_++];
        if (pceltFetched) *pceltFetched = got;
        return got == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        size_t rem = fmts_.size() - idx_;
        if (celt <= rem) { idx_ += celt; return S_OK; }
        idx_ = fmts_.size();
        return S_FALSE;
    }
    HRESULT WINAPI Reset() override { idx_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumFORMATETC_s32 **ppenum) override
    {
        if (!ppenum || !tt_mem_writable(ppenum, sizeof(*ppenum))) return E_POINTER;
        auto *c = new StdEnumFormatEtc(fmts_);
        c->idx_ = idx_;
        *ppenum = c;
        return S_OK;
    }
};

WORD cf_shell_idlist()
{
    auto fn = TT_BUILTIN_FN("user32", RegisterClipboardFormatW, UINT, const WCHAR *);
    return fn ? (WORD)fn((const WCHAR *)u"Shell IDList Array") : 0;
}

class CIDLDataObject final : public tt::Com<CIDLDataObject, IDataObject_s32> {
    std::vector<uint8_t> folder_pidl_;
    std::vector<std::vector<uint8_t>> item_pidls_;
    WORD cf_ida_;
public:
    CIDLDataObject(std::vector<uint8_t> folder, std::vector<std::vector<uint8_t>> items)
        : folder_pidl_(std::move(folder)), item_pidls_(std::move(items)), cf_ida_(cf_shell_idlist()) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDataObject_s32 }); }

    HRESULT WINAPI GetData(FORMATETC_s32 *fmt, STGMEDIUM_s32 *med) override
    {
        if (!fmt || !med || !tt_mem_readable(fmt, sizeof(*fmt)) || !tt_mem_writable(med, sizeof(*med)))
            return E_INVALIDARG;
        memset(med, 0, sizeof(*med));
        if (fmt->cfFormat != cf_ida_ || !(fmt->tymed & 1 /* TYMED_HGLOBAL */))
            return (HRESULT)0x80040064 /* DV_E_FORMATETC */;
        size_t hdr_bytes = 0, total = 0;
        if (!tt::checked_mul(item_pidls_.size() + 1, sizeof(UINT), &hdr_bytes) ||
            !tt::checked_add(sizeof(UINT), hdr_bytes, &total))
            return E_OUTOFMEMORY;
        size_t off_cur = total;
        std::vector<UINT> offsets;
        offsets.reserve(item_pidls_.size() + 1);
        if (off_cur > UINT32_MAX) return E_OUTOFMEMORY;
        offsets.push_back((UINT)off_cur);
        if (!tt::checked_add(off_cur, folder_pidl_.size(), &off_cur) || off_cur > UINT32_MAX) return E_OUTOFMEMORY;
        for (const auto &it : item_pidls_) {
            offsets.push_back((UINT)off_cur);
            if (!tt::checked_add(off_cur, it.size(), &off_cur) || off_cur > UINT32_MAX) return E_OUTOFMEMORY;
        }
        auto galloc  = TT_BUILTIN_FN("kernel32", GlobalAlloc, HANDLE, UINT, SIZE_T);
        auto glock   = TT_BUILTIN_FN("kernel32", GlobalLock, void *, HANDLE);
        auto gunlock = TT_BUILTIN_FN("kernel32", GlobalUnlock, BOOL, HANDLE);
        auto gfree   = TT_BUILTIN_FN("kernel32", GlobalFree, HANDLE, HANDLE);
        if (!galloc || !glock || !gunlock) return E_FAIL;
        HANDLE hg = galloc(0x0042 /* GHND */, off_cur);
        if (!hg) return E_OUTOFMEMORY;
        uint8_t *dst = (uint8_t *)glock(hg);
        if (!dst) {
            if (gfree) gfree(hg);
            return E_OUTOFMEMORY;
        }
        UINT cidl = (UINT)item_pidls_.size();
        memcpy(dst, &cidl, sizeof(UINT));
        memcpy(dst + sizeof(UINT), offsets.data(), offsets.size() * sizeof(UINT));
        memcpy(dst + offsets[0], folder_pidl_.data(), folder_pidl_.size());
        for (size_t i = 0; i < item_pidls_.size(); i++)
            memcpy(dst + offsets[i + 1], item_pidls_[i].data(), item_pidls_[i].size());
        gunlock(hg);
        med->tymed = 1 /* TYMED_HGLOBAL */;
        med->hGlobal = hg;
        med->pUnkForRelease = nullptr;
        return S_OK;
    }

    HRESULT WINAPI GetDataHere(FORMATETC_s32 *, STGMEDIUM_s32 *) override { return E_NOTIMPL; }
    HRESULT WINAPI QueryGetData(FORMATETC_s32 *fmt) override
    {
        if (!fmt || !tt_mem_readable(fmt, sizeof(*fmt))) return E_INVALIDARG;
        if (fmt->cfFormat == cf_ida_ && (fmt->tymed & 1)) return S_OK;
        return (HRESULT)0x80040064 /* DV_E_FORMATETC */;
    }
    HRESULT WINAPI GetCanonicalFormatEtc(FORMATETC_s32 *, FORMATETC_s32 *out) override
    {
        if (out && tt_mem_writable(out, sizeof(*out))) out->ptd = nullptr;
        return (HRESULT)0x00040130 /* DATA_S_SAMEFORMATETC */;
    }
    HRESULT WINAPI SetData(FORMATETC_s32 *, STGMEDIUM_s32 *, BOOL) override { return E_NOTIMPL; }
    HRESULT WINAPI EnumFormatEtc(DWORD dwDirection, IEnumFORMATETC_s32 **ppenum) override
    {
        if (!ppenum || !tt_mem_writable(ppenum, sizeof(*ppenum))) return E_POINTER;
        *ppenum = nullptr;
        if (dwDirection != 1 /* DATADIR_GET */) return E_NOTIMPL;
        FORMATETC_s32 f = { cf_ida_, nullptr, 1 /* DVASPECT_CONTENT */, -1, 1 /* TYMED_HGLOBAL */ };
        *ppenum = new StdEnumFormatEtc({ f });
        return S_OK;
    }
    HRESULT WINAPI DAdvise(FORMATETC_s32 *, DWORD, void *, DWORD *) override { return (HRESULT)0x80040003 /* OLE_E_ADVISENOTSUPPORTED */; }
    HRESULT WINAPI DUnadvise(DWORD) override { return (HRESULT)0x80040003; }
    HRESULT WINAPI EnumDAdvise(void **pp) override { if (pp && tt_mem_writable(pp, sizeof(*pp))) *pp = nullptr; return (HRESULT)0x80040003; }
};

}   /* namespace */

/* ------------------------------------------------------------------ exported internal hook for shell_ext.cpp */

HRESULT tt_shell32_get_desktop_folder(void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    *out = nullptr;
    auto *sf = new ShellFolderImpl(wstr{}, true);
    HRESULT hr = sf->QueryInterface(IID_IShellFolder_s32, out);
    sf->Release();
    return hr;
}

static HRESULT create_shell_desktop(const GUID &iid, void **out)
{
    tt::IUnknown *sf = nullptr;
    HRESULT hr = tt_shell32_get_desktop_folder((void **)&sf);
    if (hr < 0) return hr;
    hr = sf->QueryInterface(iid, out);
    sf->Release();
    return hr;
}
TT_COM_CLASS(ShellDesktop, CLSID_ShellDesktop_s32, create_shell_desktop)

HRESULT tt_shell32_create_item_for_path(const WCHAR *path, const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
    wstr w = (path && *path) ? wstr(path) : wstr{};
    auto *item = new ShellItem2Impl(w);
    HRESULT hr = item->QueryInterface(iid, out);
    item->Release();
    return hr;
}

/* ------------------------------------------------------------------ SHAlloc / SHFree */

static WINAPI void *tt_SHAlloc(SIZE_T cb) { return sh_alloc_mem(cb); }
static WINAPI void tt_SHFree(void *pv) { sh_free_mem(pv); }

/* ------------------------------------------------------------------ PIDL helpers */

static WINAPI void *tt_ILGetNext(const void *pidl)
{
    if (!pidl || !tt_mem_readable(pidl, 2)) return nullptr;
    uint16_t cb = 0;
    memcpy(&cb, pidl, 2);
    if (cb == 0) return nullptr;
    return (void *)((const uint8_t *)pidl + cb);
}

static WINAPI BOOL tt_ILRemoveLastID(void *pidl)
{
    if (!pidl || is_desktop_pidl(pidl)) return FALSE;
    size_t sz = safe_pidl_size(pidl);
    if (sz <= 2) return FALSE;
    uint8_t *p = (uint8_t *)pidl;
    uint8_t *last = p;
    size_t off = 0;
    while (off + 2 < sz) {
        uint16_t cb = 0;
        memcpy(&cb, p + off, 2);
        if (cb == 0) break;
        last = p + off;
        off += cb;
    }
    if (!tt_mem_writable(last, 2)) return FALSE;
    last[0] = 0;
    last[1] = 0;
    return TRUE;
}

static WINAPI void *tt_ILCloneFirst(const void *pidl)
{
    if (!pidl || !tt_mem_readable(pidl, 2)) return nullptr;
    uint16_t cb = 0;
    memcpy(&cb, pidl, 2);
    if (cb == 0) return make_desktop_pidl();
    if (cb < 2 || !tt_mem_readable(pidl, cb)) return nullptr;
    BYTE *out = (BYTE *)sh_alloc_mem((size_t)cb + 2);
    if (!out) return nullptr;
    memcpy(out, pidl, cb);
    out[cb] = 0;
    out[cb + 1] = 0;
    return out;
}

static WINAPI void *tt_ILCombine(const void *pidl1, const void *pidl2)
{
    if (!pidl1 && !pidl2) return nullptr;
    if (!pidl1) {
        size_t sz = safe_pidl_size(pidl2);
        if (!sz) return nullptr;
        void *r = sh_alloc_mem(sz);
        if (r) memcpy(r, pidl2, sz);
        return r;
    }
    if (!pidl2) {
        size_t sz = safe_pidl_size(pidl1);
        if (!sz) return nullptr;
        void *r = sh_alloc_mem(sz);
        if (r) memcpy(r, pidl1, sz);
        return r;
    }
    size_t sz1 = safe_pidl_size(pidl1), sz2 = safe_pidl_size(pidl2);
    if (sz1 < 2 || sz2 < 2) return nullptr;
    size_t total = 0;
    if (!tt::checked_add(sz1 - 2, sz2, &total)) return nullptr;
    BYTE *out = (BYTE *)sh_alloc_mem(total);
    if (!out) return nullptr;
    if (sz1 > 2) memcpy(out, pidl1, sz1 - 2);
    memcpy(out + (sz1 - 2), pidl2, sz2);
    return out;
}

static WINAPI void *tt_ILAppendID(void *pidl, const void *pmkid, BOOL fAppend)
{
    if (!pmkid) return pidl ? pidl : make_desktop_pidl();
    if (!tt_mem_readable(pmkid, 2)) return nullptr;
    uint16_t item_cb = 0;
    memcpy(&item_cb, pmkid, 2);
    if (item_cb == 0) return pidl ? pidl : make_desktop_pidl();
    if (item_cb < 2 || !tt_mem_readable(pmkid, item_cb)) return nullptr;

    size_t old_data = 0;
    if (pidl) {
        size_t sz = safe_pidl_size(pidl);
        if (sz < 2) return nullptr;
        old_data = sz - 2;
    }
    size_t total = 0;
    if (!tt::checked_add(old_data, (size_t)item_cb, &total) || !tt::checked_add(total, (size_t)2, &total))
        return nullptr;
    BYTE *out = (BYTE *)sh_alloc_mem(total);
    if (!out) return nullptr;
    if (fAppend) {
        if (old_data) memcpy(out, pidl, old_data);
        memcpy(out + old_data, pmkid, item_cb);
    } else {
        memcpy(out, pmkid, item_cb);
        if (old_data) memcpy(out + item_cb, pidl, old_data);
    }
    out[old_data + item_cb] = 0;
    out[old_data + item_cb + 1] = 0;
    sh_free_mem(pidl);
    return out;
}

static WINAPI BOOL tt_ILIsParent(const void *pidl1, const void *pidl2, BOOL fImmediate)
{
    if (!pidl1 || !pidl2) return FALSE;
    size_t sz1 = safe_pidl_size(pidl1), sz2 = safe_pidl_size(pidl2);
    if (sz1 < 2 || sz2 < 2) return FALSE;

    /* Special handling when both are single-item TTP1 path PIDLs */
    if (!is_desktop_pidl(pidl1) && !is_desktop_pidl(pidl2) && is_simple_pidl(pidl1) && is_simple_pidl(pidl2)) {
        wstr p1 = pidl_to_path_w(pidl1), p2 = pidl_to_path_w(pidl2);
        if (!p1.empty() && !p2.empty()) {
            wstr n1 = norm_path_cmp(p1), n2 = norm_path_cmp(p2);
            if (n1 == n2) return FALSE;
            size_t tail = 0;
            if (n1.back() == u'\\') {
                if (n2.size() <= n1.size() || n2.compare(0, n1.size(), n1) != 0) return FALSE;
                tail = n1.size();
            } else {
                if (n2.size() <= n1.size() + 1 || n2.compare(0, n1.size(), n1) != 0 || n2[n1.size()] != u'\\')
                    return FALSE;
                tail = n1.size() + 1;
            }
            if (!fImmediate) return TRUE;
            return n2.find(u'\\', tail) == wstr::npos ? TRUE : FALSE;
        }
    }

    const uint8_t *p1 = (const uint8_t *)pidl1, *p2 = (const uint8_t *)pidl2;
    size_t o1 = 0, o2 = 0;
    while (o1 + 2 < sz1 && o2 + 2 < sz2) {
        uint16_t cb1 = 0, cb2 = 0;
        memcpy(&cb1, p1 + o1, 2);
        memcpy(&cb2, p2 + o2, 2);
        if (cb1 == 0 || cb2 == 0) break;
        if (!item_id_equal(p1 + o1, cb1, p2 + o2, cb2)) return FALSE;
        o1 += cb1;
        o2 += cb2;
    }
    uint16_t rem1 = 0, rem2 = 0;
    memcpy(&rem1, p1 + o1, 2);
    memcpy(&rem2, p2 + o2, 2);
    if (rem1 != 0) return FALSE;
    if (rem2 == 0) return FALSE; /* equal is not parent */
    if (!fImmediate) return TRUE;
    /* immediate: exactly one SHITEMID remaining in pidl2 */
    if (o2 + rem2 + 2 > sz2) return FALSE;
    uint16_t next2 = 0;
    memcpy(&next2, p2 + o2 + rem2, 2);
    return next2 == 0 ? TRUE : FALSE;
}

static WINAPI void *tt_ILFindChild(const void *pidlParent, const void *pidlChild)
{
    if (!pidlParent || !pidlChild) return nullptr;
    size_t sz1 = safe_pidl_size(pidlParent), sz2 = safe_pidl_size(pidlChild);
    if (sz1 < 2 || sz2 < 2) return nullptr;
    if (is_desktop_pidl(pidlParent)) return (void *)pidlChild;

    const uint8_t *p1 = (const uint8_t *)pidlParent, *p2 = (const uint8_t *)pidlChild;
    size_t o1 = 0, o2 = 0;
    while (o1 + 2 < sz1 && o2 + 2 < sz2) {
        uint16_t cb1 = 0, cb2 = 0;
        memcpy(&cb1, p1 + o1, 2);
        memcpy(&cb2, p2 + o2, 2);
        if (cb1 == 0 || cb2 == 0) break;
        if (!item_id_equal(p1 + o1, cb1, p2 + o2, cb2)) return nullptr;
        o1 += cb1;
        o2 += cb2;
    }
    uint16_t rem1 = 0;
    memcpy(&rem1, p1 + o1, 2);
    if (rem1 != 0) return nullptr;
    return (void *)(p2 + o2);
}

static WINAPI HRESULT tt_ILSaveToStream(IStream_s32 *pstm, const void *pidl)
{
    if (!pstm || !tt_mem_readable(pstm, sizeof(void *))) return E_INVALIDARG;
    size_t sz = pidl ? safe_pidl_size(pidl) : 0;
    if (pidl && !sz) return E_INVALIDARG;
    if (sz > 0xFFFF) return E_FAIL;
    USHORT wlen = (USHORT)sz;
    pstm->AddRef();
    ULONG written = 0;
    HRESULT hr = pstm->Write(&wlen, sizeof(wlen), &written);
    if (hr >= 0 && written != sizeof(wlen)) hr = (HRESULT)0x8003001D /* STG_E_WRITEFAULT */;
    if (hr >= 0 && wlen > 0) {
        written = 0;
        hr = pstm->Write(pidl, wlen, &written);
        if (hr >= 0 && written != wlen) hr = (HRESULT)0x8003001D /* STG_E_WRITEFAULT */;
    }
    pstm->Release();
    return hr >= 0 ? S_OK : hr;
}

static WINAPI HRESULT tt_ILLoadFromStreamEx(IStream_s32 *pstm, void **ppidl)
{
    if (!ppidl || !tt_mem_writable(ppidl, sizeof(*ppidl))) return E_POINTER;
    *ppidl = nullptr;
    if (!pstm || !tt_mem_readable(pstm, sizeof(void *))) return E_INVALIDARG;
    pstm->AddRef();
    USHORT wlen = 0;
    ULONG got = 0;
    HRESULT hr = pstm->Read(&wlen, sizeof(wlen), &got);
    if (hr < 0 || got != sizeof(wlen)) {
        pstm->Release();
        return hr < 0 ? hr : E_FAIL;
    }
    if (wlen == 0) {
        pstm->Release();
        return S_OK;
    }
    if (wlen < 2) {
        pstm->Release();
        return E_FAIL;
    }
    void *buf = sh_alloc_mem(wlen);
    if (!buf) {
        pstm->Release();
        return E_OUTOFMEMORY;
    }
    got = 0;
    hr = pstm->Read(buf, wlen, &got);
    pstm->Release();
    if (hr < 0 || got != wlen || safe_pidl_size_bounded(buf, wlen) != wlen) {
        sh_free_mem(buf);
        return hr < 0 ? hr : E_FAIL;
    }
    *ppidl = buf;
    return S_OK;
}

static WINAPI HRESULT tt_ILLoadFromStream(IStream_s32 *pstm, void **ppidl)
{
    return tt_ILLoadFromStreamEx(pstm, ppidl);
}

/* On Windows NT, undecorated ILCreateFromPath / SHILCreateFromPath / SHSimpleIDListFromPath are Unicode (*AW). */
static WINAPI void *tt_ILCreateFromPath(const WCHAR *pszPath)
{
    auto fn = TT_BUILTIN_FN("shell32", ILCreateFromPathW, void *, const WCHAR *);
    return fn ? fn(pszPath) : nullptr;
}

static WINAPI HRESULT tt_SHILCreateFromPath(const WCHAR *pszPath, void **ppidl, DWORD *rgfInOut)
{
    if (!ppidl || !tt_mem_writable(ppidl, sizeof(*ppidl))) return E_INVALIDARG;
    *ppidl = nullptr;
    if (!pszPath) return E_INVALIDARG;
    wstr path;
    if (!safe_read_wstr(pszPath, path) || path.empty()) return E_INVALIDARG;
    wstr full = full_path_w(path.c_str());
    DWORD fa = get_file_attrs_w(full);
    if (fa == 0xFFFFFFFFu) return (HRESULT)0x80070002;
    void *p = make_ttp1_pidl(full);
    if (!p) return E_OUTOFMEMORY;
    *ppidl = p;
    if (rgfInOut && tt_mem_writable(rgfInOut, sizeof(*rgfInOut))) {
        DWORD a = 0x40000000 /* SFGAO_FILESYSTEM */ | ((fa & 0x10) ? 0x20000000 /* SFGAO_FOLDER */ : 0x00400000 /* SFGAO_STREAM */);
        *rgfInOut &= a;
    }
    return S_OK;
}

static WINAPI void *tt_SHSimpleIDListFromPath(const WCHAR *pszPath)
{
    if (!pszPath) return nullptr;
    wstr path;
    if (!safe_read_wstr(pszPath, path) || path.empty()) return nullptr;
    return make_ttp1_pidl(full_path_w(path.c_str()));
}

static WINAPI HRESULT tt_SHGetFolderLocation(HWND hwndOwner, int nFolder, HANDLE hToken, DWORD dwReserved, void **ppidl)
{
    if (!ppidl || !tt_mem_writable(ppidl, sizeof(*ppidl))) return E_INVALIDARG;
    *ppidl = nullptr;
    if (dwReserved != 0) return E_INVALIDARG;
    int id = nFolder & 0x00FF;
    if (id == 0 /* CSIDL_DESKTOP */) {
        *ppidl = make_desktop_pidl();
        return *ppidl ? S_OK : E_OUTOFMEMORY;
    }
    auto sgfp = TT_BUILTIN_FN("shell32", SHGetFolderPathW, HRESULT, HWND, int, HANDLE, DWORD, WCHAR *);
    if (!sgfp) return E_FAIL;
    WCHAR buf[1024] = { 0 };
    HRESULT hr = sgfp(hwndOwner, nFolder, hToken, 0, buf);
    if (hr < 0 || !buf[0]) return hr < 0 ? hr : E_INVALIDARG;
    *ppidl = make_ttp1_pidl(buf);
    return *ppidl ? S_OK : E_OUTOFMEMORY;
}

static WINAPI void *tt_SHCloneSpecialIDList(HWND hwndOwner, int csidl, BOOL fCreate)
{
    void *pidl = nullptr;
    if (fCreate) csidl |= 0x8000 /* CSIDL_FLAG_CREATE */;
    if (tt_SHGetFolderLocation(hwndOwner, csidl, nullptr, 0, &pidl) < 0) return nullptr;
    return pidl;
}

static WINAPI HRESULT tt_SHGetFolderPathEx(const GUID *rfid, DWORD dwFlags, HANDLE hToken, WCHAR *pszPath, DWORD cchPath)
{
    size_t out_bytes = 0;
    if (!rfid || !pszPath || !cchPath || !tt_mem_readable(rfid, sizeof(GUID)) ||
        !tt::checked_mul((size_t)cchPath, sizeof(WCHAR), &out_bytes) ||
        !tt_mem_writable(pszPath, out_bytes))
        return E_INVALIDARG;
    auto fn = TT_BUILTIN_FN("shell32", SHGetKnownFolderPath, HRESULT, const GUID *, DWORD, HANDLE, WCHAR **);
    if (!fn) return E_FAIL;
    WCHAR *buf = nullptr;
    HRESULT hr = fn(rfid, dwFlags, hToken, &buf);
    if (hr < 0 || !buf) return hr < 0 ? hr : E_FAIL;
    size_t len = tt_wcslen(buf);
    if (len + 1 > cchPath) {
        sh_free_mem(buf);
        return (HRESULT)0x8007007A /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */;
    }
    memcpy(pszPath, buf, (len + 1) * sizeof(WCHAR));
    sh_free_mem(buf);
    return S_OK;
}

static WINAPI HRESULT tt_SHGetKnownFolderIDList(const GUID *rfid, DWORD dwFlags, HANDLE hToken, void **ppidl)
{
    if (!ppidl || !tt_mem_writable(ppidl, sizeof(*ppidl))) return E_INVALIDARG;
    *ppidl = nullptr;
    if (!rfid || !tt_mem_readable(rfid, sizeof(GUID))) return E_INVALIDARG;
    if (*rfid == FOLDERID_Desktop_s32 && !(dwFlags & 0x00001000 /* KF_FLAG_NO_ALIAS */)) {
        *ppidl = make_desktop_pidl();
        return *ppidl ? S_OK : E_OUTOFMEMORY;
    }
    auto fn = TT_BUILTIN_FN("shell32", SHGetKnownFolderPath, HRESULT, const GUID *, DWORD, HANDLE, WCHAR **);
    if (!fn) return E_FAIL;
    WCHAR *path = nullptr;
    HRESULT hr = fn(rfid, dwFlags, hToken, &path);
    if (hr < 0 || !path) return hr < 0 ? hr : E_FAIL;
    *ppidl = make_ttp1_pidl(path);
    sh_free_mem(path);
    return *ppidl ? S_OK : E_OUTOFMEMORY;
}

/* ------------------------------------------------------------------ SHBindTo* / SHGetNameFromIDList / SHGetRealIDL */

static WINAPI HRESULT tt_SHBindToObject(IShellFolder_s32 *psf, const void *pidl, void *pbc, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_INVALIDARG;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    IShellFolder_s32 *desktop = nullptr;
    if (!psf) {
        HRESULT hr = tt_shell32_get_desktop_folder((void **)&desktop);
        if (hr < 0) return hr;
        psf = desktop;
    } else if (!tt_mem_readable(psf, sizeof(void *))) {
        return E_INVALIDARG;
    }
    HRESULT hr;
    if (!pidl || is_desktop_pidl(pidl))
        hr = psf->QueryInterface(*riid, ppv);
    else
        hr = psf->BindToObject(pidl, pbc, *riid, ppv);
    if (desktop) desktop->Release();
    return hr;
}

static WINAPI HRESULT tt_SHBindToFolderIDListParent(IShellFolder_s32 *psf, const void *pidl, const GUID *riid, void **ppv, const void **ppidlLast)
{
    if (ppidlLast && tt_mem_writable(ppidlLast, sizeof(*ppidlLast))) *ppidlLast = nullptr;
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_INVALIDARG;
    *ppv = nullptr;
    if (!pidl || !riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    if (!safe_pidl_size(pidl)) return E_INVALIDARG;

    IShellFolder_s32 *desktop = nullptr;
    if (!psf) {
        HRESULT hr = tt_shell32_get_desktop_folder((void **)&desktop);
        if (hr < 0) return hr;
        psf = desktop;
    } else if (!tt_mem_readable(psf, sizeof(void *))) {
        return E_INVALIDARG;
    }

    HRESULT hr;
    if (is_simple_pidl(pidl)) {
        hr = psf->QueryInterface(*riid, ppv);
    } else {
        size_t sz = safe_pidl_size(pidl);
        void *parent = sh_alloc_mem(sz);
        if (!parent) { if (desktop) desktop->Release(); return E_OUTOFMEMORY; }
        memcpy(parent, pidl, sz);
        tt_ILRemoveLastID(parent);
        hr = psf->BindToObject(parent, nullptr, *riid, ppv);
        sh_free_mem(parent);
    }
    if (desktop) desktop->Release();
    if (hr >= 0 && ppidlLast && tt_mem_writable(ppidlLast, sizeof(*ppidlLast))) {
        auto fl = TT_BUILTIN_FN("shell32", ILFindLastID, void *, const void *);
        *ppidlLast = fl ? fl(pidl) : pidl;
    }
    return hr;
}

static WINAPI HRESULT tt_SHBindToParent(const void *pidl, const GUID *riid, void **ppv, const void **ppidlLast)
{
    return tt_SHBindToFolderIDListParent(nullptr, pidl, riid, ppv, ppidlLast);
}

static WINAPI HRESULT tt_SHGetNameFromIDList(const void *pidl, DWORD sigdnName, WCHAR **ppszName)
{
    if (!ppszName || !tt_mem_writable(ppszName, sizeof(*ppszName))) return E_POINTER;
    *ppszName = nullptr;
    if (!pidl || !safe_pidl_size(pidl)) return E_INVALIDARG;

    wstr p = is_desktop_pidl(pidl) ? desktop_dir_w() : pidl_to_path_w(pidl);
    if (!p.empty()) {
        ShellItem2Impl item(is_desktop_pidl(pidl) ? wstr{} : p);
        return item.GetDisplayName(sigdnName, ppszName);
    }

    IShellFolder_s32 *parent = nullptr;
    const void *child = nullptr;
    HRESULT hr = tt_SHBindToParent(pidl, &IID_IShellFolder_s32, (void **)&parent, &child);
    if (hr < 0 || !parent) return hr < 0 ? hr : E_FAIL;
    STRRET_s32 sr = {};
    hr = parent->GetDisplayNameOf(child, sigdnName & 0xFFFFu, &sr);
    parent->Release();
    if (hr < 0) return hr;
    auto s2s = TT_BUILTIN_FN("shlwapi", StrRetToStrW, HRESULT, STRRET_s32 *, const void *, WCHAR **);
    if (s2s) return s2s(&sr, child, ppszName);
    if (sr.uType == 0 && sr.pOleStr) { *ppszName = sr.pOleStr; return S_OK; }
    return E_FAIL;
}

static WINAPI HRESULT tt_SHGetRealIDL(IShellFolder_s32 *psf, const void *pidlSimple, void **ppidlReal)
{
    if (!ppidlReal || !tt_mem_writable(ppidlReal, sizeof(*ppidlReal))) return E_POINTER;
    *ppidlReal = nullptr;
    if (!psf || !pidlSimple || !tt_mem_readable(psf, sizeof(void *))) return E_INVALIDARG;
    STRRET_s32 sr = {};
    HRESULT hr = psf->GetDisplayNameOf(pidlSimple, 0x8001 /* SHGDN_INFOLDER | SHGDN_FORPARSING */, &sr);
    if (hr < 0) return hr;
    WCHAR *name = nullptr;
    auto s2s = TT_BUILTIN_FN("shlwapi", StrRetToStrW, HRESULT, STRRET_s32 *, const void *, WCHAR **);
    if (s2s) hr = s2s(&sr, pidlSimple, &name);
    else if (sr.uType == 0 && sr.pOleStr) { name = sr.pOleStr; hr = S_OK; }
    else hr = E_FAIL;
    if (hr < 0 || !name) return hr < 0 ? hr : E_FAIL;
    hr = psf->ParseDisplayName(nullptr, nullptr, name, nullptr, ppidlReal, nullptr);
    sh_free_mem(name);
    return hr;
}

static WINAPI HRESULT tt_SHGetDataFromIDListW(IShellFolder_s32 *psf, const void *pidl, int nFormat, void *pv, int cb)
{
    if (!psf || !pidl || !pv || cb <= 0 || !tt_mem_readable(psf, sizeof(void *)) || !tt_mem_writable(pv, (size_t)cb)) return E_INVALIDARG;
    if (!safe_pidl_size(pidl)) return E_INVALIDARG;

    /* Resolve full parsing path through psf first (pidl is relative to psf), fallback to TTP1 */
    wstr full;
    STRRET_s32 sr = {};
    if (psf->GetDisplayNameOf(pidl, 0x8000 /* SHGDN_FORPARSING */, &sr) == S_OK) {
        WCHAR *str = nullptr;
        auto s2s = TT_BUILTIN_FN("shlwapi", StrRetToStrW, HRESULT, STRRET_s32 *, const void *, WCHAR **);
        if (s2s && s2s(&sr, pidl, &str) == S_OK && str) {
            full = str;
            sh_free_mem(str);
        } else if (sr.uType == 0 && sr.pOleStr) {
            full = sr.pOleStr;
            sh_free_mem(sr.pOleStr);
        }
    }
    if (full.empty()) full = pidl_to_path_w(pidl);

    if (nFormat == 1 /* SHGDFIL_FINDDATA */) {
        if ((size_t)cb < sizeof(WIN32_FIND_DATAW_s32)) return E_INVALIDARG;
        if (full.empty()) return E_INVALIDARG;
        /* Drive roots are not valid for SHGDFIL_FINDDATA */
        if (full.size() <= 3 && full.size() >= 2 && full[1] == u':') return E_INVALIDARG;
        auto *fd = (WIN32_FIND_DATAW_s32 *)pv;
        memset(fd, 0, sizeof(*fd));
        auto fff = TT_BUILTIN_FN("kernel32", FindFirstFileW, HANDLE, const WCHAR *, WIN32_FIND_DATAW_s32 *);
        auto fc  = TT_BUILTIN_FN("kernel32", FindClose, BOOL, HANDLE);
        if (fff && fc) {
            HANDLE h = fff(full.c_str(), fd);
            if (h != (HANDLE)(intptr_t)-1) {
                fc(h);
                return S_OK;
            }
        }
        wstr base = base_of_path(full);
        size_t n = base.size() < 259 ? base.size() : 259;
        memcpy(fd->cFileName, base.c_str(), n * sizeof(WCHAR));
        fd->cFileName[n] = 0;
        return S_OK;
    }
    if (nFormat == 3 /* SHGDFIL_DESCRIPTIONID */) {
        if ((size_t)cb < sizeof(SHDESCRIPTIONID_s32)) return E_INVALIDARG;
        auto *did = (SHDESCRIPTIONID_s32 *)pv;
        memset(did, 0, sizeof(*did));
        DWORD fa = get_file_attrs_w(full);
        if (is_desktop_pidl(pidl)) {
            did->dwDescriptionId = 1 /* SHDID_ROOT_REGITEM */;
            did->clsid = CLSID_ShellDesktop_s32;
        } else if (fa != 0xFFFFFFFFu && (fa & 0x10)) {
            did->dwDescriptionId = 3 /* SHDID_FS_DIRECTORY */;
        } else {
            did->dwDescriptionId = 2 /* SHDID_FS_FILE */;
        }
        return S_OK;
    }
    return E_INVALIDARG;
}

static WINAPI HRESULT tt_SHGetDataFromIDListA(IShellFolder_s32 *psf, const void *pidl, int nFormat, void *pv, int cb)
{
    if (!psf || !pidl || !pv || cb <= 0 || !tt_mem_readable(psf, sizeof(void *)) || !tt_mem_writable(pv, (size_t)cb)) return E_INVALIDARG;
    if (nFormat == 1 /* SHGDFIL_FINDDATA */) {
        if ((size_t)cb < sizeof(WIN32_FIND_DATAA_s32)) return E_INVALIDARG;
        WIN32_FIND_DATAW_s32 fdw = {};
        HRESULT hr = tt_SHGetDataFromIDListW(psf, pidl, nFormat, &fdw, (int)sizeof(fdw));
        if (hr < 0) return hr;
        auto *fda = (WIN32_FIND_DATAA_s32 *)pv;
        memset(fda, 0, sizeof(*fda));
        fda->dwFileAttributes = fdw.dwFileAttributes;
        fda->ftCreationTime = fdw.ftCreationTime;
        fda->ftLastAccessTime = fdw.ftLastAccessTime;
        fda->ftLastWriteTime = fdw.ftLastWriteTime;
        fda->nFileSizeHigh = fdw.nFileSizeHigh;
        fda->nFileSizeLow = fdw.nFileSizeLow;
        fda->dwReserved0 = fdw.dwReserved0;
        fda->dwReserved1 = fdw.dwReserved1;
        auto wc2mb = TT_BUILTIN_FN("kernel32", WideCharToMultiByte, int, UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
        if (wc2mb) {
            wc2mb(0, 0, fdw.cFileName, -1, fda->cFileName, sizeof(fda->cFileName), nullptr, nullptr);
            wc2mb(0, 0, fdw.cAlternateFileName, -1, fda->cAlternateFileName, sizeof(fda->cAlternateFileName), nullptr, nullptr);
        }
        return S_OK;
    }
    return tt_SHGetDataFromIDListW(psf, pidl, nFormat, pv, cb);
}

/* ------------------------------------------------------------------ ShellItem / ShellItemArray / DataObject / PropStore */

static HRESULT create_item_from_abs_pidl(const void *pidl, const GUID &riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!pidl || !safe_pidl_size(pidl)) return E_INVALIDARG;
    wstr path = is_desktop_pidl(pidl) ? wstr{} : pidl_to_path_w(pidl);
    if (!is_desktop_pidl(pidl) && path.empty()) return E_INVALIDARG;
    auto *item = new ShellItem2Impl(path);
    HRESULT hr = item->QueryInterface(riid, ppv);
    item->Release();
    return hr;
}

static WINAPI HRESULT tt_SHCreateItemWithParent(const void *pidlParent, IShellFolder_s32 *psfParent, const void *pidl, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!pidl || !riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    if (!safe_pidl_size(pidl)) return E_INVALIDARG;

    void *temp_parent = nullptr;
    const void *parent_use = pidlParent;
    if (!parent_use && psfParent) {
        if (!tt_mem_readable(psfParent, sizeof(void *))) return E_INVALIDARG;
        IPersistFolder2_s32 *pf2 = nullptr;
        if (psfParent->QueryInterface(IID_IPersistFolder2_s32, (void **)&pf2) < 0 || !pf2)
            return E_NOINTERFACE;
        HRESULT hr = pf2->GetCurFolder(&temp_parent);
        pf2->Release();
        if (hr < 0 || !temp_parent) return hr < 0 ? hr : E_FAIL;
        parent_use = temp_parent;
    }

    void *combined = nullptr;
    if (parent_use) {
        combined = tt_ILCombine(parent_use, pidl);
        if (temp_parent) sh_free_mem(temp_parent);
        if (!combined) return E_OUTOFMEMORY;
        HRESULT hr = create_item_from_abs_pidl(combined, *riid, ppv);
        sh_free_mem(combined);
        return hr;
    }
    return create_item_from_abs_pidl(pidl, *riid, ppv);
}

static WINAPI HRESULT tt_SHCreateShellItem(const void *pidlParent, IShellFolder_s32 *psfParent, const void *pidl, IShellItem_s32 **ppsi)
{
    return tt_SHCreateItemWithParent(pidlParent, psfParent, pidl, &IID_IShellItem_s32, (void **)ppsi);
}

static WINAPI HRESULT tt_SHCreateItemFromRelativeName(IShellItem_s32 *psiParent, const WCHAR *pszName, void *pbc, const GUID *riid, void **ppv)
{
    (void)pbc;
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_INVALIDARG;
    *ppv = nullptr;
    if (!psiParent || !pszName || !riid || !tt_mem_readable(psiParent, sizeof(void *)) || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    wstr rel;
    if (!safe_read_wstr(pszName, rel) || rel.empty()) return E_INVALIDARG;

    WCHAR *base_p = nullptr;
    HRESULT hr = psiParent->GetDisplayName(0x80058000 /* SIGDN_FILESYSPATH */, &base_p);
    if (hr < 0 || !base_p) return hr < 0 ? hr : E_FAIL;
    wstr full = full_path_w(join_win_path(base_p, rel).c_str());
    sh_free_mem(base_p);
    if (get_file_attrs_w(full) == 0xFFFFFFFFu) return (HRESULT)0x80070002;
    auto *item = new ShellItem2Impl(full);
    hr = item->QueryInterface(*riid, ppv);
    item->Release();
    return hr;
}

static WINAPI HRESULT tt_SHCreateItemInKnownFolder(const GUID *kfid, DWORD dwKFFlags, const WCHAR *pszItem, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_INVALIDARG;
    *ppv = nullptr;
    if (!kfid || !riid || !tt_mem_readable(kfid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    void *pidl = nullptr;
    HRESULT hr = tt_SHGetKnownFolderIDList(kfid, dwKFFlags, nullptr, &pidl);
    if (hr < 0 || !pidl) return hr < 0 ? hr : E_FAIL;
    IShellItem_s32 *parent = nullptr;
    hr = create_item_from_abs_pidl(pidl, IID_IShellItem_s32, (void **)&parent);
    sh_free_mem(pidl);
    if (hr < 0 || !parent) return hr < 0 ? hr : E_FAIL;
    if (pszItem)
        hr = tt_SHCreateItemFromRelativeName(parent, pszItem, nullptr, riid, ppv);
    else
        hr = parent->QueryInterface(*riid, ppv);
    parent->Release();
    return hr;
}

static WINAPI HRESULT tt_SHGetKnownFolderItem(const GUID *rfid, DWORD flags, HANDLE hToken, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_INVALIDARG;
    *ppv = nullptr;
    if (!rfid || !riid || !tt_mem_readable(rfid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;
    void *pidl = nullptr;
    HRESULT hr = tt_SHGetKnownFolderIDList(rfid, flags, hToken, &pidl);
    if (hr < 0 || !pidl) return hr < 0 ? hr : E_FAIL;
    hr = create_item_from_abs_pidl(pidl, *riid, ppv);
    sh_free_mem(pidl);
    return hr;
}

static WINAPI HRESULT tt_SHGetItemFromObject(tt::IUnknown *punk, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!punk || !riid || !tt_mem_readable(punk, sizeof(void *)) || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    /* Try direct QI first (works if punk already is an IShellItem/IShellItem2) */
    if (punk->QueryInterface(*riid, ppv) == S_OK && *ppv) return S_OK;
    /* Otherwise extract PIDL via IPersistIDList or IPersistFolder2 or SHGetIDListFromObject */
    void *pidl = nullptr;
    HRESULT hr = E_NOINTERFACE;
    IPersistIDList_s32 *pil = nullptr;
    if (punk->QueryInterface(IID_IPersistIDList_s32, (void **)&pil) == S_OK && pil) {
        hr = pil->GetIDList(&pidl);
        pil->Release();
    } else {
        IPersistFolder2_s32 *pf2 = nullptr;
        if (punk->QueryInterface(IID_IPersistFolder2_s32, (void **)&pf2) == S_OK && pf2) {
            hr = pf2->GetCurFolder(&pidl);
            pf2->Release();
        } else {
            auto get_idl = TT_BUILTIN_FN("shell32", SHGetIDListFromObject, HRESULT, tt::IUnknown *, void **);
            if (get_idl) hr = get_idl(punk, &pidl);
        }
    }
    if (hr < 0 || !pidl) return hr < 0 ? hr : E_FAIL;
    hr = create_item_from_abs_pidl(pidl, *riid, ppv);
    sh_free_mem(pidl);
    return hr;
}

static WINAPI HRESULT tt_SHCreateShellItemArray(const void *pidlParent, IShellFolder_s32 *psf, UINT cidl, const void **ppidl, IShellItemArray_s32 **ppsiItemArray)
{
    if (!ppsiItemArray || !tt_mem_writable(ppsiItemArray, sizeof(*ppsiItemArray))) return E_POINTER;
    *ppsiItemArray = nullptr;
    if (!pidlParent && !psf) return E_POINTER;
    size_t arr_bytes = 0;
    if (!ppidl || !cidl || !tt::checked_mul((size_t)cidl, sizeof(void *), &arr_bytes) || !tt_mem_readable(ppidl, arr_bytes)) return E_INVALIDARG;

    std::vector<IShellItem_s32 *> items;
    items.reserve(cidl);
    HRESULT hr = S_OK;
    for (UINT i = 0; i < cidl; i++) {
        IShellItem_s32 *it = nullptr;
        hr = tt_SHCreateShellItem(pidlParent, psf, ppidl[i], &it);
        if (hr < 0 || !it) break;
        items.push_back(it);
    }
    if (hr >= 0) {
        *ppsiItemArray = new ShellItemArrayImpl(items);
    }
    for (auto *it : items) it->Release();
    return hr;
}

static WINAPI HRESULT tt_SHCreateShellItemArrayFromShellItem(IShellItem_s32 *psi, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!psi || !riid || !tt_mem_readable(psi, sizeof(void *)) || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    auto *arr = new ShellItemArrayImpl({ psi });
    HRESULT hr = arr->QueryInterface(*riid, ppv);
    arr->Release();
    return hr;
}

static WINAPI HRESULT tt_SHCreateShellItemArrayFromIDLists(UINT cidl, const void **rgpidl, IShellItemArray_s32 **ppsiItemArray)
{
    if (!ppsiItemArray || !tt_mem_writable(ppsiItemArray, sizeof(*ppsiItemArray))) return E_POINTER;
    *ppsiItemArray = nullptr;
    size_t arr_bytes = 0;
    if (!cidl || !rgpidl || !tt::checked_mul((size_t)cidl, sizeof(void *), &arr_bytes) || !tt_mem_readable(rgpidl, arr_bytes)) return E_INVALIDARG;
    std::vector<IShellItem_s32 *> items;
    items.reserve(cidl);
    HRESULT hr = S_OK;
    for (UINT i = 0; i < cidl; i++) {
        IShellItem_s32 *it = nullptr;
        hr = create_item_from_abs_pidl(rgpidl[i], IID_IShellItem_s32, (void **)&it);
        if (hr < 0 || !it) break;
        items.push_back(it);
    }
    if (hr >= 0) *ppsiItemArray = new ShellItemArrayImpl(items);
    for (auto *it : items) it->Release();
    return hr;
}

static HRESULT items_from_data_object(IDataObject_s32 *pdo, std::vector<IShellItem_s32 *> &items)
{
    FORMATETC_s32 fmt = { cf_shell_idlist(), nullptr, 1 /* DVASPECT_CONTENT */, -1, 1 /* TYMED_HGLOBAL */ };
    STGMEDIUM_s32 med = {};
    HRESULT hr = pdo->GetData(&fmt, &med);
    if (hr < 0) return hr;
    auto rel_med = TT_BUILTIN_FN("ole32", ReleaseStgMedium, void, STGMEDIUM_s32 *);
    auto glock   = TT_BUILTIN_FN("kernel32", GlobalLock, void *, HANDLE);
    auto gunlock = TT_BUILTIN_FN("kernel32", GlobalUnlock, BOOL, HANDLE);
    auto gsize   = TT_BUILTIN_FN("kernel32", GlobalSize, SIZE_T, HANDLE);
    if (!glock || !gunlock || !gsize || med.tymed != 1 || !med.hGlobal) {
        if (rel_med) rel_med(&med);
        return E_FAIL;
    }
    SIZE_T gbytes = gsize(med.hGlobal);
    const uint8_t *base = (const uint8_t *)glock(med.hGlobal);
    if (!base || gbytes < sizeof(CIDA_s32)) {
        if (base) gunlock(med.hGlobal);
        if (rel_med) rel_med(&med);
        return E_FAIL;
    }
    UINT cidl = 0;
    memcpy(&cidl, base, sizeof(UINT));
    size_t need_hdr = 0;
    if (cidl == 0 || !tt::checked_mul((size_t)cidl + 1, sizeof(UINT), &need_hdr) ||
        !tt::checked_add(sizeof(UINT), need_hdr, &need_hdr) || need_hdr > gbytes) {
        gunlock(med.hGlobal);
        if (rel_med) rel_med(&med);
        return E_FAIL;
    }
    UINT parent_off = 0;
    memcpy(&parent_off, base + sizeof(UINT), sizeof(UINT));
    if (parent_off >= gbytes || !safe_pidl_size_bounded(base + parent_off, (size_t)(gbytes - parent_off))) {
        gunlock(med.hGlobal);
        if (rel_med) rel_med(&med);
        return E_FAIL;
    }
    const void *parent_pidl = base + parent_off;
    hr = S_OK;
    for (UINT i = 0; i < cidl; i++) {
        UINT off = 0;
        memcpy(&off, base + sizeof(UINT) * (2 + i), sizeof(UINT));
        if (off >= gbytes || !safe_pidl_size_bounded(base + off, (size_t)(gbytes - off))) { hr = E_FAIL; break; }
        IShellItem_s32 *it = nullptr;
        hr = tt_SHCreateShellItem(parent_pidl, nullptr, base + off, &it);
        if (hr < 0 || !it) break;
        items.push_back(it);
    }
    gunlock(med.hGlobal);
    if (rel_med) rel_med(&med);
    if (hr < 0) {
        for (auto *it : items) it->Release();
        items.clear();
    }
    return hr;
}

static WINAPI HRESULT tt_SHCreateShellItemArrayFromDataObject(IDataObject_s32 *pdo, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!pdo || !riid || !tt_mem_readable(pdo, sizeof(void *)) || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    std::vector<IShellItem_s32 *> items;
    HRESULT hr = items_from_data_object(pdo, items);
    if (hr < 0) return hr;
    auto *arr = new ShellItemArrayImpl(items);
    for (auto *it : items) it->Release();
    hr = arr->QueryInterface(*riid, ppv);
    arr->Release();
    return hr;
}

static WINAPI HRESULT tt_SHGetItemFromDataObject(IDataObject_s32 *pdtobj, DWORD dwFlags, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!pdtobj || !riid || !tt_mem_readable(pdtobj, sizeof(void *)) || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    std::vector<IShellItem_s32 *> items;
    HRESULT hr = items_from_data_object(pdtobj, items);
    if (hr < 0 || items.empty()) return hr < 0 ? hr : E_FAIL;
    if ((dwFlags & 0x0008 /* DOGIF_ONLY_IF_ONE */) && items.size() != 1) {
        for (auto *it : items) it->Release();
        return E_FAIL;
    }
    hr = items[0]->QueryInterface(*riid, ppv);
    for (auto *it : items) it->Release();
    return hr;
}

static WINAPI HRESULT tt_SHGetPropertyStoreFromParsingName(const WCHAR *pszPath, void *pbc, DWORD flags, const GUID *riid, void **ppv)
{
    (void)pbc;
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!pszPath || !riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    wstr path;
    if (!safe_read_wstr(pszPath, path) || path.empty()) return E_INVALIDARG;
    wstr full = full_path_w(path.c_str());
    if (get_file_attrs_w(full) == 0xFFFFFFFFu) return (HRESULT)0x80070002;
    ShellItem2Impl item(full);
    return item.GetPropertyStore(flags, *riid, ppv);
}

static WINAPI HRESULT tt_SHSetTemporaryPropertyForItem(IShellItem_s32 *psi, const PROPERTYKEY *propkey, const PROPVARIANT *propvar)
{
    if (!psi || !propkey || !propvar || !tt_mem_readable(psi, sizeof(void *))) return E_INVALIDARG;
    if (!tt_mem_readable(propkey, sizeof(PROPERTYKEY)) || !tt_mem_readable(propvar, sizeof(PROPVARIANT)))
        return E_INVALIDARG;
    WCHAR *p = nullptr;
    HRESULT hr = psi->GetDisplayName(0x80058000 /* SIGDN_FILESYSPATH */, &p);
    if (hr < 0 || !p) return hr < 0 ? hr : E_FAIL;
    wstr path(p);
    sh_free_mem(p);
    IPropertyStore_s32 *ps = get_or_create_temp_prop_store(path, true);
    if (!ps) return E_OUTOFMEMORY;
    hr = ps->SetValue(propkey, propvar);
    ps->Release();
    return hr;
}

static WINAPI HRESULT tt_SHCreateStdEnumFmtEtc(DWORD cfmt, const FORMATETC_s32 *afmt, IEnumFORMATETC_s32 **ppenumFormatEtc)
{
    if (!ppenumFormatEtc || !tt_mem_writable(ppenumFormatEtc, sizeof(*ppenumFormatEtc))) return E_POINTER;
    *ppenumFormatEtc = nullptr;
    if (cfmt > 0) {
        size_t bytes = 0;
        if (!afmt || !tt::checked_mul((size_t)cfmt, sizeof(FORMATETC_s32), &bytes) || !tt_mem_readable(afmt, bytes))
            return E_INVALIDARG;
    }
    std::vector<FORMATETC_s32> fmts;
    fmts.reserve(cfmt);
    for (DWORD i = 0; i < cfmt; i++) fmts.push_back(afmt[i]);
    *ppenumFormatEtc = new StdEnumFormatEtc(std::move(fmts));
    return S_OK;
}

static WINAPI HRESULT tt_CIDLData_CreateFromIDArray(const void *pidlFolder, UINT cidl, const void **apidl, IDataObject_s32 **ppdtobj)
{
    if (!ppdtobj || !tt_mem_writable(ppdtobj, sizeof(*ppdtobj))) return E_POINTER;
    *ppdtobj = nullptr;
    if (cidl > 0) {
        size_t bytes = 0;
        if (!apidl || !tt::checked_mul((size_t)cidl, sizeof(void *), &bytes) || !tt_mem_readable(apidl, bytes))
            return E_INVALIDARG;
    }

    std::vector<uint8_t> folder;
    if (pidlFolder) {
        size_t sz = safe_pidl_size(pidlFolder);
        if (!sz) return E_INVALIDARG;
        folder.assign((const uint8_t *)pidlFolder, (const uint8_t *)pidlFolder + sz);
    } else {
        folder = { 0, 0 };
    }
    std::vector<std::vector<uint8_t>> items;
    items.reserve(cidl);
    for (UINT i = 0; i < cidl; i++) {
        size_t sz = safe_pidl_size(apidl[i]);
        if (!sz) return E_INVALIDARG;
        items.emplace_back((const uint8_t *)apidl[i], (const uint8_t *)apidl[i] + sz);
    }
    *ppdtobj = new CIDLDataObject(std::move(folder), std::move(items));
    return S_OK;
}

static WINAPI HRESULT tt_SHCreateDataObject(const void *pidlFolder, UINT cidl, const void **apidl, IDataObject_s32 *pdtInner, const GUID *riid, void **ppv)
{
    (void)pdtInner;
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
    IDataObject_s32 *obj = nullptr;
    HRESULT hr = tt_CIDLData_CreateFromIDArray(pidlFolder, cidl, apidl, &obj);
    if (hr < 0 || !obj) return hr < 0 ? hr : E_FAIL;
    hr = obj->QueryInterface(*riid, ppv);
    obj->Release();
    return hr;
}

/* ------------------------------------------------------------------ Undecorated ANSI aliases to existing shell32 exports */

static WINAPI void *tt_SHBrowseForFolder(void *bi)
{
    auto fn = TT_BUILTIN_FN("shell32", SHBrowseForFolderA, void *, void *);
    return fn ? fn(bi) : nullptr;
}
static WINAPI BOOL tt_SHGetPathFromIDList(const void *pidl, char *pszPath)
{
    auto fn = TT_BUILTIN_FN("shell32", SHGetPathFromIDListA, BOOL, const void *, char *);
    return fn ? fn(pidl, pszPath) : FALSE;
}
static WINAPI DWORD_PTR tt_SHGetFileInfo(const char *pszPath, DWORD dwFileAttributes, void *psfi, UINT cbFileInfo, UINT uFlags)
{
    auto fn = TT_BUILTIN_FN("shell32", SHGetFileInfoA, DWORD_PTR, const char *, DWORD, void *, UINT, UINT);
    return fn ? fn(pszPath, dwFileAttributes, psfi, cbFileInfo, uFlags) : 0;
}
static WINAPI UINT tt_ExtractIconEx(const char *lpszFile, int nIconIndex, HANDLE *phiconLarge, HANDLE *phiconSmall, UINT nIcons)
{
    auto fn = TT_BUILTIN_FN("shell32", ExtractIconExA, UINT, const char *, int, HANDLE *, HANDLE *, UINT);
    return fn ? fn(lpszFile, nIconIndex, phiconLarge, phiconSmall, nIcons) : 0;
}
static WINAPI BOOL tt_ShellExecuteEx(void *pExecInfo)
{
    auto fn = TT_BUILTIN_FN("shell32", ShellExecuteExA, BOOL, void *);
    return fn ? fn(pExecInfo) : FALSE;
}

TT_EXPORTS("shell32", shell32_pidl,
    TT_X(SHAlloc), TT_X(SHFree),
    TT_X(ILAppendID), TT_X(ILCloneFirst), TT_X(ILCombine), TT_X(ILCreateFromPath),
    TT_X(ILFindChild), TT_X(ILGetNext), TT_X(ILIsParent), TT_X(ILRemoveLastID), TT_X(ILSaveToStream), TT_X(ILLoadFromStream), TT_X(ILLoadFromStreamEx),
    TT_X(SHILCreateFromPath), TT_X(SHSimpleIDListFromPath), TT_X(SHCloneSpecialIDList),
    TT_X(SHGetFolderLocation), TT_X(SHGetFolderPathEx), TT_X(SHGetKnownFolderIDList), TT_X(SHGetKnownFolderItem),
    TT_X(SHGetNameFromIDList), TT_X(SHGetRealIDL),
    TT_X(SHBindToFolderIDListParent), TT_X(SHBindToObject), TT_X(SHBindToParent),
    TT_X(SHGetDataFromIDListA), TT_X(SHGetDataFromIDListW),
    TT_X(SHCreateShellItem), TT_X(SHCreateItemFromRelativeName), TT_X(SHCreateItemInKnownFolder),
    TT_X(SHCreateItemWithParent), TT_X(SHGetItemFromDataObject), TT_X(SHGetItemFromObject),
    TT_X(SHCreateShellItemArray), TT_X(SHCreateShellItemArrayFromDataObject),
    TT_X(SHCreateShellItemArrayFromIDLists), TT_X(SHCreateShellItemArrayFromShellItem),
    TT_X(SHGetPropertyStoreFromParsingName), TT_X(SHSetTemporaryPropertyForItem),
    TT_X(CIDLData_CreateFromIDArray), TT_X(SHCreateDataObject), TT_X(SHCreateStdEnumFmtEtc),
    TT_X(SHBrowseForFolder), TT_X(SHGetPathFromIDList), TT_X(SHGetFileInfo),
    TT_X(ExtractIconEx), TT_X(ShellExecuteEx))
