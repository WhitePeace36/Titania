/*
 * ole32 structured storage: the COM interfaces of src/ole32_storage.cpp, src/ole32_propset.cpp and
 * src/ole32_moniker.cpp (declared in a named namespace: Titania calls them on program objects too).
 */
#pragma once
#include "com.h"
#include "cfb.h"

namespace tt_stg {

enum : DWORD {
    STGM_READ = 0, STGM_WRITE = 1, STGM_READWRITE = 2, STGM_SHARE_DENY_NONE = 0x40, STGM_SHARE_DENY_READ = 0x30,
    STGM_SHARE_DENY_WRITE = 0x20, STGM_SHARE_EXCLUSIVE = 0x10, STGM_PRIORITY = 0x40000, STGM_CREATE = 0x1000,
    STGM_CONVERT = 0x20000, STGM_FAILIFTHERE = 0, STGM_DIRECT = 0, STGM_TRANSACTED = 0x10000, STGM_NOSCRATCH = 0x100000,
    STGM_NOSNAPSHOT = 0x200000, STGM_SIMPLE = 0x8000000, STGM_DIRECT_SWMR = 0x400000, STGM_DELETEONRELEASE = 0x4000000,
};
enum : DWORD { STGC_OVERWRITE = 1, STGC_ONLYIFCURRENT = 2 };
enum : DWORD { STGTY_STORAGE = 1, STGTY_STREAM = 2, STGTY_LOCKBYTES = 3, STGTY_PROPERTY = 4 };
enum : DWORD { STATFLAG_DEFAULT = 0, STATFLAG_NONAME = 1, STATFLAG_NOOPEN = 2 };

TT_GUID(IID_IStorage, 0x0000000b, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IStream, 0x0000000c, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ISequentialStream, 0x0c733a30, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
TT_GUID(IID_IEnumSTATSTG, 0x0000000d, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ILockBytes, 0x0000000a, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPropertySetStorage, 0x0000013A, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPropertyStorage, 0x00000138, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumSTATPROPSTG, 0x00000139, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumSTATPROPSETSTG, 0x0000013B, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

struct FILETIME_ { DWORD lo, hi; };
struct STATSTG { WCHAR *pwcsName; DWORD type; uint64_t cbSize; FILETIME_ mtime, ctime, atime; DWORD grfMode, grfLocksSupported; GUID clsid; DWORD grfStateBits, reserved; };
static_assert(sizeof(STATSTG) == (TT_64 ? 80 : 72));

struct ISequentialStream : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *buf, ULONG n, ULONG *got) = 0;
    virtual HRESULT WINAPI Write(const void *buf, ULONG n, ULONG *put) = 0;
};
struct IStream : ISequentialStream {
    virtual HRESULT WINAPI Seek(int64_t move, DWORD origin, uint64_t *pos) = 0;
    virtual HRESULT WINAPI SetSize(uint64_t n) = 0;
    virtual HRESULT WINAPI CopyTo(IStream *dst, uint64_t n, uint64_t *read, uint64_t *written) = 0;
    virtual HRESULT WINAPI Commit(DWORD flags) = 0;
    virtual HRESULT WINAPI Revert() = 0;
    virtual HRESULT WINAPI LockRegion(uint64_t off, uint64_t n, DWORD type) = 0;
    virtual HRESULT WINAPI UnlockRegion(uint64_t off, uint64_t n, DWORD type) = 0;
    virtual HRESULT WINAPI Stat(STATSTG *st, DWORD flags) = 0;
    virtual HRESULT WINAPI Clone(IStream **out) = 0;
};
struct IEnumSTATSTG : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG n, STATSTG *out, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG n) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumSTATSTG **out) = 0;
};
typedef WCHAR **SNB;
struct IStorage : tt::IUnknown {
    virtual HRESULT WINAPI CreateStream(const WCHAR *name, DWORD mode, DWORD r1, DWORD r2, IStream **out) = 0;
    virtual HRESULT WINAPI OpenStream(const WCHAR *name, void *r1, DWORD mode, DWORD r2, IStream **out) = 0;
    virtual HRESULT WINAPI CreateStorage(const WCHAR *name, DWORD mode, DWORD r1, DWORD r2, IStorage **out) = 0;
    virtual HRESULT WINAPI OpenStorage(const WCHAR *name, IStorage *priority, DWORD mode, SNB exclude, DWORD r, IStorage **out) = 0;
    virtual HRESULT WINAPI CopyTo(DWORD niid, const GUID *iids, SNB exclude, IStorage *dst) = 0;
    virtual HRESULT WINAPI MoveElementTo(const WCHAR *name, IStorage *dst, const WCHAR *newname, DWORD flags) = 0;
    virtual HRESULT WINAPI Commit(DWORD flags) = 0;
    virtual HRESULT WINAPI Revert() = 0;
    virtual HRESULT WINAPI EnumElements(DWORD r1, void *r2, DWORD r3, IEnumSTATSTG **out) = 0;
    virtual HRESULT WINAPI DestroyElement(const WCHAR *name) = 0;
    virtual HRESULT WINAPI RenameElement(const WCHAR *from, const WCHAR *to) = 0;
    virtual HRESULT WINAPI SetElementTimes(const WCHAR *name, const FILETIME_ *c, const FILETIME_ *a, const FILETIME_ *m) = 0;
    virtual HRESULT WINAPI SetClass(const GUID &clsid) = 0;
    virtual HRESULT WINAPI SetStateBits(DWORD bits, DWORD mask) = 0;
    virtual HRESULT WINAPI Stat(STATSTG *st, DWORD flags) = 0;
};
struct ILockBytes : tt::IUnknown {
    virtual HRESULT WINAPI ReadAt(uint64_t off, void *buf, ULONG n, ULONG *got) = 0;
    virtual HRESULT WINAPI WriteAt(uint64_t off, const void *buf, ULONG n, ULONG *put) = 0;
    virtual HRESULT WINAPI Flush() = 0;
    virtual HRESULT WINAPI SetSize(uint64_t n) = 0;
    virtual HRESULT WINAPI LockRegion(uint64_t off, uint64_t n, DWORD type) = 0;
    virtual HRESULT WINAPI UnlockRegion(uint64_t off, uint64_t n, DWORD type) = 0;
    virtual HRESULT WINAPI Stat(STATSTG *st, DWORD flags) = 0;
};

/* src/ole32_propset.cpp: the IPropertySetStorage tear-off of a storage (shares its refcount) */
HRESULT propset_create(IStorage *stg, void **out);
void propset_destroy(void *ps);

} // namespace tt_stg
