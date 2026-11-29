/*
 * IStream as Titania's builtins see it (objidl.h order). External linkage on purpose: builtins call
 * these methods on application streams, and an interface with internal linkage and one implementation
 * in its file lets GCC devirtualise those calls to that implementation (CLAUDE.md, known gotchas).
 */
#pragma once
#include "titania.h"
#include "com.h"

struct STATSTG_ { WCHAR *pwcsName; DWORD type; uint64_t cbSize; int64_t mtime, ctime, atime; DWORD grfMode, grfLocksSupported; GUID clsid; DWORD grfStateBits, reserved; };
struct IStream_ : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *, ULONG, ULONG *) = 0;
    virtual HRESULT WINAPI Write(const void *, ULONG, ULONG *) = 0;
    virtual HRESULT WINAPI Seek(int64_t, DWORD, uint64_t *) = 0;
    virtual HRESULT WINAPI SetSize(uint64_t) = 0;
    virtual HRESULT WINAPI CopyTo(IStream_ *, uint64_t, uint64_t *, uint64_t *) = 0;
    virtual HRESULT WINAPI Commit(DWORD) = 0;
    virtual HRESULT WINAPI Revert() = 0;
    virtual HRESULT WINAPI LockRegion(uint64_t, uint64_t, DWORD) = 0;
    virtual HRESULT WINAPI UnlockRegion(uint64_t, uint64_t, DWORD) = 0;
    virtual HRESULT WINAPI Stat(STATSTG_ *, DWORD) = 0;
    virtual HRESULT WINAPI Clone(IStream_ **) = 0;
};
TT_GUID(IID_IStream_, 0x0000000c, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

/* a memory stream (src/shlwapi.cpp), positioned at 0 */
IStream_ *tt_create_memory_stream(void);
