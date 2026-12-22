/*
 * Monikers, bind contexts and the running object table as Titania calls them on program objects
 * (src/com_runtime.cpp: CreateBindCtx, the ROT; src/ole32_moniker.cpp: the file, item, composite and
 * anti monikers). A named namespace: see CLAUDE.md (calls on objects of other modules).
 */
#pragma once
#include "com.h"

struct FILETIME { DWORD dwLowDateTime, dwHighDateTime; };

/* interfaces Titania calls on objects from programs: named namespace (see CLAUDE.md) */
namespace ttcom {
struct IClassFactory : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};
struct IMoniker;
struct IBindCtx;
struct IEnumMoniker : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG n, IMoniker **out, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG n) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumMoniker **out) = 0;
};
struct IMoniker : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *) = 0;                                     /* IPersist */
    virtual HRESULT WINAPI IsDirty() = 0;                                              /* IPersistStream */
    virtual HRESULT WINAPI Load(void *) = 0;
    virtual HRESULT WINAPI Save(void *, BOOL) = 0;
    virtual HRESULT WINAPI GetSizeMax(ULONGLONG *) = 0;
    virtual HRESULT WINAPI BindToObject(IBindCtx *, IMoniker *, const GUID &, void **) = 0;
    virtual HRESULT WINAPI BindToStorage(IBindCtx *, IMoniker *, const GUID &, void **) = 0;
    virtual HRESULT WINAPI Reduce(IBindCtx *, DWORD, IMoniker **, IMoniker **) = 0;
    virtual HRESULT WINAPI ComposeWith(IMoniker *, BOOL, IMoniker **) = 0;
    virtual HRESULT WINAPI Enum(BOOL, IEnumMoniker **) = 0;
    virtual HRESULT WINAPI IsEqual(IMoniker *other) = 0;
    virtual HRESULT WINAPI Hash(DWORD *) = 0;
    virtual HRESULT WINAPI IsRunning(IBindCtx *, IMoniker *, IMoniker *) = 0;
    virtual HRESULT WINAPI GetTimeOfLastChange(IBindCtx *, IMoniker *, void *) = 0;
    virtual HRESULT WINAPI Inverse(IMoniker **) = 0;
    virtual HRESULT WINAPI CommonPrefixWith(IMoniker *, IMoniker **) = 0;
    virtual HRESULT WINAPI RelativePathTo(IMoniker *, IMoniker **) = 0;
    virtual HRESULT WINAPI GetDisplayName(IBindCtx *, IMoniker *, WCHAR **) = 0;
    virtual HRESULT WINAPI ParseDisplayName(IBindCtx *, IMoniker *, WCHAR *, ULONG *, IMoniker **) = 0;
    virtual HRESULT WINAPI IsSystemMoniker(DWORD *) = 0;
};
struct BIND_OPTS3 {
    DWORD cbStruct, grfFlags, grfMode, dwTickCountDeadline;                             /* BIND_OPTS */
    DWORD dwTrackFlags, dwClassContext; DWORD locale; void *pServerInfo;               /* BIND_OPTS2 */
    HWND hwnd;                                                                         /* BIND_OPTS3 */
};
struct IRunningObjectTable : tt::IUnknown {
    virtual HRESULT WINAPI Register(DWORD flags, tt::IUnknown *obj, IMoniker *name, DWORD *cookie) = 0;
    virtual HRESULT WINAPI Revoke(DWORD cookie) = 0;
    virtual HRESULT WINAPI IsRunning(IMoniker *name) = 0;
    virtual HRESULT WINAPI GetObject(IMoniker *name, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI NoteChangeTime(DWORD cookie, FILETIME *t) = 0;
    virtual HRESULT WINAPI GetTimeOfLastChange(IMoniker *name, FILETIME *t) = 0;
    virtual HRESULT WINAPI EnumRunning(IEnumMoniker **out) = 0;
};
struct IEnumString : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG n, WCHAR **out, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG n) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumString **out) = 0;
};
struct IBindCtx : tt::IUnknown {
    virtual HRESULT WINAPI RegisterObjectBound(tt::IUnknown *obj) = 0;
    virtual HRESULT WINAPI RevokeObjectBound(tt::IUnknown *obj) = 0;
    virtual HRESULT WINAPI ReleaseBoundObjects() = 0;
    virtual HRESULT WINAPI SetBindOptions(BIND_OPTS3 *opts) = 0;
    virtual HRESULT WINAPI GetBindOptions(BIND_OPTS3 *opts) = 0;
    virtual HRESULT WINAPI GetRunningObjectTable(IRunningObjectTable **out) = 0;
    virtual HRESULT WINAPI RegisterObjectParam(WCHAR *key, tt::IUnknown *obj) = 0;
    virtual HRESULT WINAPI GetObjectParam(WCHAR *key, tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI EnumObjectParam(IEnumString **out) = 0;
    virtual HRESULT WINAPI RevokeObjectParam(WCHAR *key) = 0;
};
TT_GUID(IID_IParseDisplayName, 0x0000011a, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
struct IParseDisplayName : tt::IUnknown {
    virtual HRESULT WINAPI ParseDisplayName(IBindCtx *bc, WCHAR *name, ULONG *eaten, IMoniker **out) = 0;
};
TT_GUID(IID_IROTData, 0xf29f6bc0, 0x5021, 0x11ce, 0xaa, 0x15, 0x00, 0x00, 0x69, 0x01, 0x29, 0x3f);
struct IROTData : tt::IUnknown {
    virtual HRESULT WINAPI GetComparisonData(BYTE *data, ULONG max, ULONG *got) = 0;
};
}
