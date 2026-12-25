/* ole32 structured storage: compound files (StgCreateDocfile, StgOpenStorage(Ex), IStorage, IStream,
 * transactions, share modes, ILockBytes), damaged and hostile files, property sets, OLE persistence
 * helpers and monikers. Expected values follow Windows (and Wine's ole32 tests where they pin it). */
#define COBJMACROS
#define CONST_VTABLE
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <objbase.h>
#include <objidl.h>
#include <ole2.h>
#define STRICT_STREAM_LOCKBYTES
#include "strict_stream.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_HR(e, want) do { HRESULT h_ = (e); if (h_ != (HRESULT)(want)) { printf("FAIL line %d: %s = %08lx, want %08lx\n", __LINE__, #e, (unsigned long)h_, (unsigned long)(want)); fails++; } } while (0)

#define RW_EX (STGM_READWRITE | STGM_SHARE_EXCLUSIVE)
static WCHAR tmpdir[MAX_PATH];
static WCHAR *path(const WCHAR *name)
{
    static WCHAR buf[4][MAX_PATH]; static int k;
    WCHAR *b = buf[k++ & 3];
    lstrcpyW(b, tmpdir); lstrcatW(b, name);
    return b;
}
static DWORD file_size(const WCHAR *p)
{
    WIN32_FILE_ATTRIBUTE_DATA a;
    return GetFileAttributesExW(p, GetFileExInfoStandard, &a) ? a.nFileSizeLow : 0xFFFFFFFF;
}
static int read_file(const WCHAR *p, BYTE *buf, DWORD cap)
{
    HANDLE h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    DWORD got = 0;
    if (h == INVALID_HANDLE_VALUE) return -1;
    ReadFile(h, buf, cap, &got, NULL);
    CloseHandle(h);
    return (int)got;
}
static void write_file(const WCHAR *p, const void *d, DWORD n)
{
    HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w = 0;
    WriteFile(h, d, n, &w, NULL);
    CloseHandle(h);
}
static void fill(BYTE *b, size_t n, unsigned seed) { for (size_t i = 0; i < n; i++) b[i] = (BYTE)(seed * 31 + i * 7 + (i >> 9)); }

static HRESULT put_stream(IStorage *stg, const WCHAR *name, const void *d, ULONG n)
{
    IStream *s = NULL; ULONG w = 0;
    HRESULT hr = IStorage_CreateStream(stg, name, RW_EX | STGM_CREATE, 0, 0, &s);
    if (hr != S_OK) return hr;
    hr = IStream_Write(s, d, n, &w);
    IStream_Release(s);
    return hr == S_OK && w == n ? S_OK : E_FAIL;
}
/* the whole stream equals d[0..n) */
static int stream_is(IStorage *stg, const WCHAR *name, const BYTE *d, ULONG n)
{
    IStream *s = NULL; ULONG got = 0; STATSTG st;
    static BYTE buf[1 << 24];
    if (IStorage_OpenStream(stg, name, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s) != S_OK) return 0;
    int ok = IStream_Stat(s, &st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart == n;
    ok = ok && IStream_Read(s, buf, sizeof buf, &got) == S_OK && got == n && !memcmp(buf, d, n);
    IStream_Release(s);
    return ok;
}

/* ------------------------------------------------------------------ StgCreateDocfile / StgOpenStorage modes */

static void test_create_modes(void)
{
    IStorage *stg = (IStorage *)0xdead;
    WCHAR *f = path(L"modes.stg");
    DeleteFileW(f);
    CHECK_HR(StgCreateDocfile(NULL, 0, 0, &stg), STG_E_INVALIDFLAG);
    CHECK(stg == NULL);
    CHECK_HR(StgCreateDocfile(f, 0, 0, &stg), STG_E_INVALIDFLAG);
    CHECK_HR(StgCreateDocfile(f, STGM_CREATE, 0, &stg), STG_E_INVALIDFLAG);
    CHECK_HR(StgCreateDocfile(f, STGM_CREATE | STGM_READWRITE, 0, &stg), STG_E_INVALIDFLAG);   /* direct needs exclusive */
    CHECK_HR(StgCreateDocfile(f, STGM_CREATE | STGM_SHARE_EXCLUSIVE, 0, &stg), STG_E_INVALIDFLAG);   /* read only */
    CHECK_HR(StgCreateDocfile(f, STGM_CREATE | RW_EX, 0, NULL), STG_E_INVALIDPOINTER);
    CHECK_HR(StgCreateDocfile(f, STGM_CREATE | RW_EX, 1, &stg), STG_E_INVALIDPARAMETER);
    CHECK_HR(StgCreateDocfile(f, STGM_CREATE | STGM_SHARE_DENY_WRITE | STGM_READWRITE, 0, &stg), STG_E_INVALIDFLAG);
    CHECK_HR(StgCreateDocfile(f, STGM_PRIORITY, 0, &stg), STG_E_INVALIDFLAG);
    CHECK_HR(StgCreateDocfile(f, RW_EX | STGM_TRANSACTED | STGM_WRITE, 0, &stg), STG_E_INVALIDFLAG);   /* access 3 */
    CHECK_HR(StgCreateDocfile(f, RW_EX | STGM_TRANSACTED | 0x80, 0, &stg), STG_E_INVALIDFLAG);
    CHECK_HR(StgCreateDocfile(f, RW_EX | STGM_TRANSACTED | 0x800000, 0, &stg), STG_E_INVALIDFLAG);
    CHECK_HR(StgCreateDocfile(f, RW_EX | STGM_CREATE | STGM_CONVERT, 0, &stg), STG_E_INVALIDFLAG);
    CHECK_HR(StgCreateDocfile(f, RW_EX | STGM_SIMPLE | STGM_TRANSACTED, 0, &stg), STG_E_INVALIDFLAG);
    CHECK(GetFileAttributesW(f) == INVALID_FILE_ATTRIBUTES);   /* no failed call made the file */

    CHECK_HR(StgCreateDocfile(f, RW_EX, 0, &stg), S_OK);
    CHECK(IStorage_Release(stg) == 0);
    CHECK_HR(StgCreateDocfile(f, RW_EX | STGM_TRANSACTED, 0, &stg), STG_E_FILEALREADYEXISTS);   /* FAILIFTHERE */
    CHECK_HR(StgCreateDocfile(f, STGM_SHARE_EXCLUSIVE | STGM_WRITE, 0, &stg), STG_E_FILEALREADYEXISTS);
    /* the ways Excel, Windows Media and PowerPoint create files */
    CHECK_HR(StgCreateDocfile(f, STGM_TRANSACTED | STGM_CREATE | STGM_SHARE_DENY_WRITE | STGM_READWRITE, 0, &stg), S_OK);
    CHECK(IStorage_Release(stg) == 0);
    CHECK_HR(StgCreateDocfile(f, STGM_CREATE | STGM_SHARE_DENY_NONE | STGM_READWRITE | STGM_TRANSACTED, 0, &stg), S_OK);
    CHECK(IStorage_Release(stg) == 0);
    CHECK_HR(StgCreateDocfile(f, STGM_CREATE | RW_EX, 0, &stg), S_OK);
    CHECK(IStorage_Release(stg) == 0);
    CHECK(file_size(f) == 512 * 3);   /* header, FAT, directory */

    /* a temporary docfile: a unique name in the temp directory, gone after the last Release */
    CHECK_HR(StgCreateDocfile(NULL, STGM_CREATE | RW_EX | STGM_DELETEONRELEASE, 0, &stg), S_OK);
    STATSTG st;
    CHECK_HR(IStorage_Stat(stg, &st, STATFLAG_DEFAULT), S_OK);
    WCHAR tmpname[MAX_PATH] = L"";
    if (st.pwcsName) { lstrcpynW(tmpname, st.pwcsName, MAX_PATH); CoTaskMemFree(st.pwcsName); }
    CHECK(tmpname[0] && GetFileAttributesW(tmpname) != INVALID_FILE_ATTRIBUTES);
    IStorage_Release(stg);
    CHECK(tmpname[0] && GetFileAttributesW(tmpname) == INVALID_FILE_ATTRIBUTES);

    /* STGM_DELETEONRELEASE on a named file */
    CHECK_HR(StgCreateDocfile(f, STGM_CREATE | RW_EX | STGM_DELETEONRELEASE, 0, &stg), S_OK);
    CHECK(GetFileAttributesW(f) != INVALID_FILE_ATTRIBUTES);
    IStorage_Release(stg);
    CHECK(GetFileAttributesW(f) == INVALID_FILE_ATTRIBUTES);
}

static void test_open_modes(void)
{
    IStorage *stg = NULL, *stg2 = NULL;
    IStream *stm = NULL;
    WCHAR *f = path(L"open.stg"), *junk = path(L"junk.stg");
    DeleteFileW(f);
    CHECK_HR(StgOpenStorage(f, NULL, STGM_SHARE_EXCLUSIVE | STGM_READ, NULL, 0, &stg), STG_E_FILENOTFOUND);
    CHECK(GetFileAttributesW(f) == INVALID_FILE_ATTRIBUTES);   /* opening never creates */
    write_file(junk, "", 0);
    CHECK_HR(StgOpenStorage(junk, NULL, STGM_SHARE_EXCLUSIVE | STGM_READ, NULL, 0, &stg), STG_E_FILEALREADYEXISTS);
    CHECK(file_size(junk) == 0);
    write_file(junk, "this is not a compound file, just some text that is long enough to hold a header .....", 90);
    CHECK_HR(StgOpenStorage(junk, NULL, STGM_SHARE_EXCLUSIVE | STGM_READ, NULL, 0, &stg), STG_E_FILEALREADYEXISTS);
    CHECK_HR(StgIsStorageFile(junk), S_FALSE);
    CHECK_HR(StgIsStorageFile(f), STG_E_FILENOTFOUND);
    CHECK_HR(StgIsStorageFile(NULL), STG_E_INVALIDNAME);

    CHECK_HR(StgCreateDocfile(f, STGM_CREATE | RW_EX | STGM_TRANSACTED, 0, &stg), S_OK);
    IStorage_Release(stg);
    CHECK_HR(StgIsStorageFile(f), S_OK);
    CHECK_HR(StgOpenStorage(f, NULL, 0, NULL, 0, &stg), STG_E_INVALIDFLAG);
    CHECK_HR(StgOpenStorage(NULL, NULL, STGM_SHARE_EXCLUSIVE, NULL, 0, &stg), STG_E_INVALIDNAME);
    CHECK_HR(StgOpenStorage(f, NULL, STGM_SHARE_EXCLUSIVE | STGM_READ, NULL, 0, NULL), STG_E_INVALIDPOINTER);
    CHECK_HR(StgOpenStorage(f, NULL, STGM_SHARE_EXCLUSIVE | STGM_READ, NULL, 1, &stg), STG_E_INVALIDPARAMETER);
    CHECK_HR(StgOpenStorage(f, NULL, STGM_CREATE | STGM_SHARE_EXCLUSIVE | STGM_READ, NULL, 0, &stg), STG_E_INVALIDFLAG);
    CHECK_HR(StgOpenStorage(f, NULL, STGM_SHARE_DENY_NONE | STGM_READ, NULL, 0, &stg), STG_E_INVALIDFLAG);
    CHECK_HR(StgOpenStorage(f, NULL, STGM_SHARE_DENY_READ | STGM_READ, NULL, 0, &stg), STG_E_INVALIDFLAG);
    CHECK_HR(StgOpenStorage(f, NULL, STGM_SHARE_DENY_WRITE | STGM_READWRITE, NULL, 0, &stg), STG_E_INVALIDFLAG);
    CHECK_HR(StgOpenStorage(f, NULL, STGM_DELETEONRELEASE | STGM_PRIORITY, NULL, 0, &stg), STG_E_INVALIDFUNCTION);
    CHECK_HR(StgOpenStorage(f, NULL, STGM_PRIORITY | STGM_READWRITE, NULL, 0, &stg), STG_E_INVALIDFLAG);
    CHECK_HR(StgOpenStorage(f, NULL, STGM_TRANSACTED | STGM_PRIORITY, NULL, 0, &stg), STG_E_INVALIDFLAG);
    CHECK_HR(StgOpenStorage(f, NULL, STGM_NOSCRATCH | STGM_PRIORITY, NULL, 0, &stg), STG_E_INVALIDFLAG);

    /* XLViewer: transacted, deny none */
    CHECK_HR(StgOpenStorage(f, NULL, STGM_SHARE_DENY_NONE | STGM_READ | STGM_TRANSACTED, NULL, 0, &stg), S_OK);
    CHECK(IStorage_Release(stg) == 0);
    CHECK_HR(StgOpenStorage(f, NULL, STGM_SHARE_DENY_WRITE | STGM_READ, NULL, 0, &stg), S_OK);
    /* readers that deny writing share the file */
    CHECK_HR(StgOpenStorage(f, NULL, STGM_SHARE_DENY_WRITE | STGM_READ, NULL, 0, &stg2), S_OK);
    if (stg2) IStorage_Release(stg2);
    /* an exclusive reader wants the file for itself, however the others share it (Windows 11, storage:170) */
    CHECK_HR(StgOpenStorage(f, NULL, STGM_SHARE_EXCLUSIVE | STGM_READ, NULL, 0, &stg2), STG_E_SHAREVIOLATION);
    CHECK(stg2 == NULL);
    CHECK_HR(StgOpenStorage(f, NULL, RW_EX, NULL, 0, &stg2), STG_E_SHAREVIOLATION);
    CHECK(IStorage_Release(stg) == 0);

    CHECK_HR(StgOpenStorage(f, NULL, STGM_SHARE_EXCLUSIVE | STGM_READ, NULL, 0, &stg), S_OK);
    stg2 = (IStorage *)0xdead;
    CHECK_HR(StgOpenStorage(f, NULL, STGM_SHARE_EXCLUSIVE | STGM_READ, NULL, 0, &stg2), STG_E_SHAREVIOLATION);
    CHECK(stg2 == NULL);
    /* Windows STGM_SHARE_EXCLUSIVE opens with FILE_SHARE_READ + OLE byte-range locks, so StgIsStorageFile succeeds */
    CHECK_HR(StgIsStorageFile(f), S_OK);
    /* verify OLE byte-range locks (0x7FFFFF93 read, 0x7FFFFFBB deny-read, 0x7FFFFFCF deny-write) */
    {
        HANDLE hf = CreateFileW(f, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE);
        if (hf != INVALID_HANDLE_VALUE) {
            OVERLAPPED ol = { 0 };
            ol.Offset = 0x7FFFFF93u;
            CHECK(!LockFileEx(hf, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ol));
            ol.Offset = 0x7FFFFFBBu;
            CHECK(!LockFileEx(hf, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ol));
            ol.Offset = 0x7FFFFFCFu;
            CHECK(!LockFileEx(hf, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ol));
            CloseHandle(hf);
        }
    }
    /* a read-only storage */
    CHECK_HR(IStorage_CreateStream(stg, L"s", STGM_WRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm), STG_E_ACCESSDENIED);
    CHECK_HR(IStorage_CreateStorage(stg, L"s", STGM_WRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stg2), STG_E_ACCESSDENIED);
    CHECK_HR(IStorage_SetClass(stg, &IID_IStorage), STG_E_ACCESSDENIED);
    CHECK_HR(IStorage_DestroyElement(stg, L"s"), STG_E_ACCESSDENIED);
    CHECK(IStorage_Release(stg) == 0);

    /* StgOpenStorage(STGM_SHARE_EXCLUSIVE | STGM_READWRITE) succeeds alongside a CreateFile(GENERIC_READ, FILE_SHARE_READ|WRITE) handle */
    {
        HANDLE hf = CreateFileW(f, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE);
        if (hf != INVALID_HANDLE_VALUE) {
            CHECK_HR(StgOpenStorage(f, NULL, STGM_READWRITE | STGM_TRANSACTED | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg), S_OK);
            if (stg) IStorage_Release(stg);
            CloseHandle(hf);
        }
    }

    /* ReadClassStm zeroes *clsid on STG_E_READFAULT */
    {
        IStream *empty_stm = NULL;
        if (CreateStreamOnHGlobal(NULL, TRUE, &empty_stm) == S_OK && empty_stm) {
            CLSID c;
            memset(&c, 0xCC, sizeof c);
            CHECK_HR(ReadClassStm(empty_stm, &c), STG_E_READFAULT);
            CHECK(IsEqualCLSID(&c, &CLSID_NULL));
            IStream_Release(empty_stm);
        }
    }

    /* priority mode: read only, any share mode, opens alongside; blocks RW_EX with STG_E_LOCKVIOLATION */
    CHECK_HR(StgOpenStorage(f, NULL, STGM_PRIORITY | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg), S_OK);
    CHECK_HR(StgOpenStorage(f, NULL, STGM_PRIORITY, NULL, 0, &stg2), S_OK);
    IStorage_Release(stg2);
    CHECK_HR(StgOpenStorage(f, NULL, RW_EX, NULL, 0, &stg2), STG_E_LOCKVIOLATION);
    /* H2: StgCreateDocfile(..., STGM_CREATE) blocked by STGM_PRIORITY must NOT truncate the existing file */
    stg2 = (IStorage *)0xdead;
    CHECK_HR(StgCreateDocfile(f, STGM_CREATE | RW_EX, 0, &stg2), STG_E_LOCKVIOLATION);
    CHECK(stg2 == NULL);
    IStorage_Release(stg);
    CHECK_HR(StgIsStorageFile(f), S_OK);
    CHECK_HR(StgOpenStorage(f, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg), S_OK);
    if (stg) IStorage_Release(stg);
}

/* ------------------------------------------------------------------ streams */

static void test_streams(void)
{
    IStorage *stg = NULL;
    IStream *stm = NULL, *stm2 = NULL;
    ULONG n = 0;
    LARGE_INTEGER pos;
    ULARGE_INTEGER p, sz;
    BYTE buf[64];
    WCHAR *f = path(L"streams.stg");
    static const WCHAR longname[] = L"0123456789012345678901234567890123";   /* 34 > 31 */

    CHECK_HR(StgCreateDocfile(f, STGM_CREATE | RW_EX | STGM_TRANSACTED, 0, &stg), S_OK);
    CHECK_HR(IStorage_CreateStream(stg, L"s", RW_EX, 1, 0, &stm), STG_E_INVALIDPARAMETER);
    CHECK_HR(IStorage_CreateStream(stg, L"s", RW_EX, 0, 1, &stm), STG_E_INVALIDPARAMETER);
    CHECK_HR(IStorage_CreateStream(stg, L"s", RW_EX, 0, 0, NULL), STG_E_INVALIDPOINTER);
    CHECK_HR(IStorage_CreateStream(stg, NULL, RW_EX, 0, 0, &stm), STG_E_INVALIDNAME);
    CHECK_HR(IStorage_CreateStream(stg, longname, RW_EX, 0, 0, &stm), STG_E_INVALIDNAME);
    CHECK_HR(IStorage_CreateStream(stg, L"a/b", RW_EX, 0, 0, &stm), STG_E_INVALIDNAME);
    CHECK_HR(IStorage_CreateStream(stg, L"a!b", RW_EX, 0, 0, &stm), STG_E_INVALIDNAME);
    CHECK_HR(IStorage_CreateStream(stg, L"", RW_EX, 0, 0, &stm), S_OK);                 /* Windows 11, storage:262 */
    CHECK(stm != NULL);
    if (stm) { IStream_Release(stm); stm = NULL; }
    CHECK_HR(IStorage_CreateStream(stg, L"s", STGM_READWRITE, 0, 0, &stm), STG_E_INVALIDFLAG);
    CHECK_HR(IStorage_CreateStream(stg, L"s", STGM_SHARE_DENY_NONE | STGM_READWRITE, 0, 0, &stm), STG_E_INVALIDFLAG);
    CHECK_HR(IStorage_CreateStream(stg, L"s", RW_EX | STGM_TRANSACTED, 0, 0, &stm), STG_E_INVALIDFUNCTION);
    CHECK_HR(IStorage_CreateStream(stg, L"s", RW_EX, 0, 0, &stm), S_OK);
    IUnknown *unk = NULL;
    CHECK_HR(IStream_QueryInterface(stm, &IID_IPersistStream, (void **)&unk), E_NOINTERFACE);
    CHECK_HR(IStream_QueryInterface(stm, &IID_ISequentialStream, (void **)&unk), S_OK);
    if (unk) IUnknown_Release(unk);
    CHECK(IStream_Release(stm) == 0);
    CHECK_HR(IStorage_CreateStream(stg, L"s", RW_EX, 0, 0, &stm), STG_E_FILEALREADYEXISTS);
    CHECK_HR(IStorage_CreateStream(stg, L"S", RW_EX, 0, 0, &stm), STG_E_FILEALREADYEXISTS);   /* names are case-insensitive */
    CHECK_HR(IStorage_DestroyElement(stg, L"s"), S_OK);
    CHECK_HR(IStorage_DestroyElement(stg, L"s"), STG_E_FILENOTFOUND);
    CHECK_HR(IStorage_CreateStream(stg, L"s", RW_EX, 0, 0, &stm), S_OK);
    CHECK_HR(IStream_Clone(stm, &stm2), S_OK);
    CHECK_HR(IStream_Write(stm, NULL, 0, NULL), STG_E_INVALIDPOINTER);
    CHECK_HR(IStream_Write(stm, "Hello\n", 0, &n), S_OK);
    CHECK(n == 0);
    CHECK_HR(IStream_Write(stm, "Hello\n", 6, &n), S_OK);
    CHECK(n == 6);
    CHECK_HR(IStream_Commit(stm, STGC_DEFAULT), S_OK);
    pos.QuadPart = 3;
    CHECK_HR(IStream_Seek(stm, pos, STREAM_SEEK_SET, &p), S_OK);
    CHECK(p.QuadPart == 3);
    CHECK_HR(IStream_Read(stm, buf, sizeof buf, &n), S_OK);
    CHECK(n == 3 && !memcmp(buf, "lo\n", 3));
    CHECK_HR(IStream_Read(stm, NULL, 1, &n), STG_E_INVALIDPOINTER);
    pos.QuadPart = 10000;
    CHECK_HR(IStream_Seek(stm, pos, STREAM_SEEK_SET, &p), S_OK);
    CHECK_HR(IStream_Read(stm, buf, sizeof buf, &n), S_OK);
    CHECK(n == 0);
    CHECK_HR(IStream_Seek(stm, pos, 3, &p), STG_E_INVALIDFUNCTION);
    pos.QuadPart = -1;
    CHECK_HR(IStream_Seek(stm, pos, STREAM_SEEK_SET, &p), STG_E_INVALIDFUNCTION);
    CHECK(p.QuadPart == 0);   /* Win11 26100: a failed seek zeroes *plibNewPosition */
    pos.QuadPart = -3;
    CHECK_HR(IStream_Seek(stm, pos, STREAM_SEEK_END, &p), S_OK);
    CHECK(p.QuadPart == 3);
    /* the clone has its own position on the same data */
    pos.QuadPart = 0;
    CHECK_HR(IStream_Seek(stm2, pos, STREAM_SEEK_SET, NULL), S_OK);
    CHECK_HR(IStream_Read(stm2, buf, 5, &n), S_OK);
    CHECK(n == 5 && !memcmp(buf, "Hello", 5));
    /* growing with SetSize reads zeros, shrinking cuts */
    sz.QuadPart = 5000;
    CHECK_HR(IStream_SetSize(stm, sz), S_OK);
    pos.QuadPart = 4997;
    CHECK_HR(IStream_Seek(stm, pos, STREAM_SEEK_SET, &p), S_OK);
    memset(buf, 0xAA, sizeof buf);
    CHECK_HR(IStream_Read(stm, buf, sizeof buf, &n), S_OK);
    CHECK(n == 3 && !buf[0] && !buf[1] && !buf[2]);
    sz.QuadPart = 0;
    CHECK_HR(IStream_SetSize(stm, sz), S_OK);
    pos.QuadPart = 0;
    CHECK_HR(IStream_Seek(stm, pos, STREAM_SEEK_END, &p), S_OK);
    CHECK(p.QuadPart == 0);
    STATSTG st;
    CHECK_HR(IStream_Stat(stm, NULL, STATFLAG_DEFAULT), STG_E_INVALIDPOINTER);
    CHECK_HR(IStream_Stat(stm, &st, STATFLAG_DEFAULT), S_OK);
    CHECK(st.type == STGTY_STREAM && st.cbSize.QuadPart == 0 && st.grfMode == RW_EX && st.pwcsName && !lstrcmpW(st.pwcsName, L"s"));
    CoTaskMemFree(st.pwcsName);
    CHECK_HR(IStream_LockRegion(stm, p, sz, LOCK_WRITE), STG_E_INVALIDFUNCTION);
    IStream_Release(stm2);
    /* CreateStream(STGM_CREATE) over an open stream: the old object is reverted */
    CHECK_HR(IStorage_CreateStream(stg, L"s", STGM_CREATE | RW_EX, 0, 0, &stm2), S_OK);
    CHECK_HR(IStream_Seek(stm, pos, STREAM_SEEK_SET, &p), STG_E_REVERTED);
    CHECK_HR(IStream_Write(stm, "x", 1, &n), STG_E_REVERTED);
    IStream_Release(stm);
    /* an open element cannot be opened again */
    CHECK_HR(IStorage_OpenStream(stg, L"s", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm), STG_E_ACCESSDENIED);
    IStream_Release(stm2);
    CHECK_HR(IStorage_OpenStream(stg, L"s", NULL, STGM_READ | STGM_SHARE_DENY_WRITE, 0, &stm), STG_E_INVALIDFLAG);
    CHECK_HR(IStorage_OpenStream(stg, L"s", (void *)1, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm), STG_E_INVALIDPARAMETER);
    CHECK_HR(IStorage_OpenStream(stg, L"nope", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm), STG_E_FILENOTFOUND);
    /* a read-only stream */
    CHECK_HR(IStorage_OpenStream(stg, L"s", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm), S_OK);
    CHECK_HR(IStream_Write(stm, "x", 1, &n), STG_E_ACCESSDENIED);
    CHECK_HR(IStream_SetSize(stm, sz), STG_E_ACCESSDENIED);
    IStream_Release(stm);
    CHECK(IStorage_Release(stg) == 0);
}

/* what CreateStream, RenameElement and CreateStorage take must be there again after a reopen (data loss: a file with a
 * stream named L"" was refused as corrupt, and a transacted root kept changes that its Commit then refused) */
static void test_written_is_readable(void)
{
    static const BYTE d1[] = "the unnamed stream", d2[] = "the other stream";
    for (int tx = 0; tx < 2; tx++) {
        IStorage *stg = NULL;
        WCHAR *f = path(tx ? L"unnamed_t.stg" : L"unnamed.stg");
        CHECK_HR(StgCreateDocfile(f, STGM_CREATE | RW_EX | (tx ? STGM_TRANSACTED : 0), 0, &stg), S_OK);
        if (!stg) return;
        CHECK_HR(put_stream(stg, L"s", d2, sizeof d2), S_OK);
        /* L"" is a name like another one (Windows 11, sweep166 storage.*.empty; there in direct mode only) */
        CHECK_HR(IStorage_RenameElement(stg, L"s", L""), S_OK);
        CHECK_HR(IStorage_RenameElement(stg, L"", L"s"), S_OK);
        CHECK_HR(put_stream(stg, L"", d1, sizeof d1), S_OK);
        CHECK_HR(IStorage_RenameElement(stg, L"", L"old"), S_OK);
        CHECK_HR(IStorage_RenameElement(stg, L"old", L""), S_OK);
        IStorage *to = NULL;
        CHECK_HR(IStorage_CreateStorage(stg, L"to", RW_EX, 0, 0, &to), S_OK);
        if (to) {
            CHECK_HR(IStorage_MoveElementTo(stg, L"s", to, L"", STGMOVE_COPY), S_OK);
            CHECK(stream_is(to, L"", d2, sizeof d2));
            IStorage_Release(to);
        }
        CHECK_HR(IStorage_Commit(stg, STGC_DEFAULT), S_OK);
        CHECK(IStorage_Release(stg) == 0);
        stg = NULL;
        CHECK_HR(StgOpenStorage(f, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg), S_OK);
        if (!stg) continue;
        CHECK(stream_is(stg, L"", d1, sizeof d1));
        CHECK(stream_is(stg, L"s", d2, sizeof d2));
        CHECK_HR(IStorage_OpenStorage(stg, L"to", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &to), S_OK);
        if (to) { CHECK(stream_is(to, L"", d2, sizeof d2)); IStorage_Release(to); }
        IStorage_Release(stg);
    }
    /* storages nested 250 deep, committed by a transacted root */
    enum { N = 250 };
    static IStorage *at[N + 1];
    WCHAR *f = path(L"nested_t.stg");
    int n = 0;
    CHECK_HR(StgCreateDocfile(f, STGM_CREATE | RW_EX | STGM_TRANSACTED, 0, &at[0]), S_OK);
    if (!at[0]) return;
    while (n < N && IStorage_CreateStorage(at[n], L"n", RW_EX, 0, 0, &at[n + 1]) == S_OK) n++;
    CHECK(n == N);
    CHECK_HR(put_stream(at[n], L"s", d2, sizeof d2), S_OK);
    CHECK_HR(IStorage_Commit(at[0], STGC_DEFAULT), S_OK);
    for (; n >= 0; n--) { IStorage_Release(at[n]); at[n] = NULL; }
    CHECK_HR(StgOpenStorage(f, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &at[0]), S_OK);
    if (!at[0]) return;
    for (n = 0; n < N && IStorage_OpenStorage(at[n], L"n", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &at[n + 1]) == S_OK;) n++;
    CHECK(n == N);
    CHECK(stream_is(at[n], L"s", d2, sizeof d2));
    for (; n >= 0; n--) { IStorage_Release(at[n]); at[n] = NULL; }
}

/* CopyTo has no limit at 200 levels (Windows 11, sweep169 com.IStorage_CopyTo.4000_levels.direct / transacted) */
static void test_copy_deep(void)
{
    static const BYTE d[] = "at the end";
    enum { N = 4000 };
    static IStorage *at[N + 1];
    int n = 0;
    CHECK_HR(StgCreateDocfile(NULL, STGM_CREATE | RW_EX, 0, &at[0]), S_OK);
    if (!at[0]) return;
    while (n < N && IStorage_CreateStorage(at[n], L"n", RW_EX, 0, 0, &at[n + 1]) == S_OK) n++;
    CHECK(n == N);
    CHECK_HR(put_stream(at[n], L"s", d, sizeof d), S_OK);
    for (; n > 0; n--) IStorage_Release(at[n]);
    for (int tx = 0; tx < 2; tx++) {
        IStorage *x = NULL, *y;
        CHECK_HR(StgCreateDocfile(NULL, STGM_CREATE | RW_EX | (tx ? STGM_TRANSACTED : 0), 0, &x), S_OK);
        if (!x) continue;
        CHECK_HR(IStorage_CopyTo(at[0], 0, NULL, NULL, x), S_OK);
        CHECK_HR(IStorage_Commit(x, STGC_DEFAULT), S_OK);
        for (n = 0; IStorage_OpenStorage(x, L"n", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &y) == S_OK; n++) at[n + 1] = x, x = y;
        CHECK(n == N);
        CHECK(stream_is(x, L"s", d, sizeof d));
        IStorage_Release(x);
        for (; n > 0; n--) IStorage_Release(at[n]);
    }
    IStorage_Release(at[0]);
}

/* data across the mini stream cutoff, in both directions, and big streams in v3 and v4 */
static void round_trip(int v4)
{
    static BYTE big[9 << 20], small[4096 + 8];
    IStorage *stg = NULL, *sub = NULL;
    IStream *stm = NULL;
    WCHAR *f = path(v4 ? L"rt4.stg" : L"rt3.stg");
    HRESULT hr;
    fill(big, sizeof big, v4 + 1);
    fill(small, sizeof small, v4 + 7);
    if (v4) {
        STGOPTIONS o = { 1, 0, 4096 };
        hr = StgCreateStorageEx(f, STGM_CREATE | RW_EX, STGFMT_DOCFILE, 0, &o, NULL, &IID_IStorage, (void **)&stg);
    } else hr = StgCreateDocfile(f, STGM_CREATE | RW_EX, 0, &stg);
    CHECK_HR(hr, S_OK);
    if (hr != S_OK) return;
    CHECK_HR(put_stream(stg, L"empty", "", 0), S_OK);
    CHECK_HR(put_stream(stg, L"tiny", small, 1), S_OK);
    CHECK_HR(put_stream(stg, L"under", small, 4095), S_OK);
    CHECK_HR(put_stream(stg, L"cutoff", small, 4096), S_OK);
    /* 9 MB in v3 needs more than the header's 109 FAT sectors: the DIFAT */
    CHECK_HR(put_stream(stg, L"big", big, sizeof big), S_OK);
    /* grow a mini stream past the cutoff by writes, then shrink a big one below it */
    CHECK_HR(IStorage_CreateStream(stg, L"grow", RW_EX, 0, 0, &stm), S_OK);
    for (int i = 0; i < 10; i++) { ULONG w; IStream_Write(stm, small + i * 400, 400, &w); }
    IStream_Release(stm);
    CHECK_HR(put_stream(stg, L"shrink", big, 10000), S_OK);
    CHECK_HR(IStorage_OpenStream(stg, L"shrink", NULL, RW_EX, 0, &stm), S_OK);
    ULARGE_INTEGER sz; sz.QuadPart = 100;
    CHECK_HR(IStream_SetSize(stm, sz), S_OK);
    IStream_Release(stm);
    CHECK_HR(IStorage_CreateStorage(stg, L"sub", RW_EX, 0, 0, &sub), S_OK);
    CHECK_HR(put_stream(sub, L"inner", small, 77), S_OK);
    CHECK_HR(IStorage_SetClass(sub, &IID_IStream), S_OK);
    CHECK_HR(IStorage_SetStateBits(sub, 0xF0F0, 0xFF00), S_OK);
    IStorage_Release(sub);
    /* many streams: the directory grows past one sector */
    for (int i = 0; i < 40; i++) { WCHAR nm[16]; wsprintfW(nm, L"n%02d", i); CHECK_HR(put_stream(stg, nm, small + i, i * 100), S_OK); }
    CHECK_HR(IStorage_SetClass(stg, &IID_IStorage), S_OK);
    CHECK(IStorage_Release(stg) == 0);

    /* the header says what it is */
    BYTE h[512];
    CHECK(read_file(f, h, 512) == 512);
    CHECK(h[0x1A] == (v4 ? 4 : 3) && h[0x1E] == (v4 ? 12 : 9) && *(DWORD *)(h + 0x38) == 4096);
    CHECK(v4 || *(DWORD *)(h + 0x48) >= 1);   /* v3: DIFAT sectors */
    CHECK((file_size(f) & ((v4 ? 4096 : 512) - 1)) == 0);

    CHECK_HR(StgOpenStorage(f, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg), S_OK);
    if (!stg) return;
    CHECK(stream_is(stg, L"empty", small, 0));
    CHECK(stream_is(stg, L"tiny", small, 1));
    CHECK(stream_is(stg, L"under", small, 4095));
    CHECK(stream_is(stg, L"cutoff", small, 4096));
    CHECK(stream_is(stg, L"big", big, sizeof big));
    CHECK(stream_is(stg, L"grow", small, 4000));
    CHECK(stream_is(stg, L"shrink", big, 100));
    for (int i = 0; i < 40; i++) { WCHAR nm[16]; wsprintfW(nm, L"N%02d", i); CHECK(stream_is(stg, nm, small + i, i * 100)); }
    STATSTG st;
    CHECK_HR(IStorage_Stat(stg, &st, STATFLAG_NONAME), S_OK);
    CHECK(IsEqualGUID(&st.clsid, &IID_IStorage) && st.pwcsName == NULL && st.type == STGTY_STORAGE);
    CHECK_HR(IStorage_OpenStorage(stg, L"sub", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &sub), S_OK);
    if (sub) {
        CHECK(stream_is(sub, L"inner", small, 77));
        CHECK_HR(IStorage_Stat(sub, &st, STATFLAG_DEFAULT), S_OK);
        CHECK(IsEqualGUID(&st.clsid, &IID_IStream) && st.grfStateBits == 0xF000 && !lstrcmpW(st.pwcsName, L"sub"));
        CHECK(st.ctime.dwHighDateTime && st.mtime.dwHighDateTime);   /* storages carry times */
        CoTaskMemFree(st.pwcsName);
        IStorage_Release(sub);
    }
    CHECK_HR(IStorage_OpenStorage(stg, L"big", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &sub), STG_E_FILENOTFOUND);
    CHECK_HR(IStorage_OpenStream(stg, L"sub", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm), STG_E_FILENOTFOUND);
    IStorage_Release(stg);

    /* rewrite in place: free sectors are reused, the file does not grow without end */
    DWORD before = file_size(f);
    for (int round = 0; round < 3; round++) {
        CHECK_HR(StgOpenStorage(f, NULL, RW_EX, NULL, 0, &stg), S_OK);
        if (!stg) break;
        CHECK_HR(IStorage_DestroyElement(stg, L"big"), S_OK);
        CHECK_HR(put_stream(stg, L"big", big, sizeof big), S_OK);
        IStorage_Release(stg);
    }
    CHECK(file_size(f) <= before + (v4 ? 8192 : 1024));
    CHECK_HR(StgOpenStorage(f, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg), S_OK);
    if (stg) { CHECK(stream_is(stg, L"big", big, sizeof big)); IStorage_Release(stg); }
}

/* EnumElements returns the directory order: shorter names first, then upper-cased */
static void test_enum(void)
{
    IStorage *stg = NULL, *sub = NULL;
    IEnumSTATSTG *e = NULL, *e2 = NULL;
    STATSTG st[8];
    ULONG n = 0;
    static const WCHAR *names[] = { L"bb", L"A", L"aaa", L"_", L"Ab", L"c" };
    CHECK_HR(StgCreateDocfile(path(L"enum.stg"), STGM_CREATE | RW_EX, 0, &stg), S_OK);
    if (!stg) return;
    for (int i = 0; i < 5; i++) put_stream(stg, names[i], "x", i);
    CHECK_HR(IStorage_CreateStorage(stg, names[5], RW_EX, 0, 0, &sub), S_OK);
    if (sub) IStorage_Release(sub);
    CHECK_HR(IStorage_EnumElements(stg, 1, NULL, 0, &e), STG_E_INVALIDPARAMETER);
    CHECK_HR(IStorage_EnumElements(stg, 0, NULL, 0, NULL), STG_E_INVALIDPOINTER);
    CHECK_HR(IStorage_EnumElements(stg, 0, NULL, 0, &e), S_OK);
    if (!e) { IStorage_Release(stg); return; }
    CHECK_HR(IEnumSTATSTG_Next(e, 8, st, &n), S_FALSE);
    CHECK(n == 6);
    /* "A" < "_" (0x5F) < "C" ... by length: A, _, c (1); Ab, bb (2); aaa (3) */
    static const WCHAR *want[] = { L"A", L"c", L"_", L"Ab", L"bb", L"aaa" };
    for (ULONG i = 0; i < n && i < 6; i++) {
        if (lstrcmpW(st[i].pwcsName, want[i])) { printf("FAIL enum %lu: %ls\n", i, st[i].pwcsName); fails++; }
        CHECK(st[i].type == (lstrcmpW(st[i].pwcsName, L"c") ? STGTY_STREAM : STGTY_STORAGE));
        CoTaskMemFree(st[i].pwcsName);
    }
    CHECK_HR(IEnumSTATSTG_Reset(e), S_OK);
    CHECK_HR(IEnumSTATSTG_Skip(e, 5), S_OK);
    CHECK_HR(IEnumSTATSTG_Clone(e, &e2), S_OK);
    CHECK_HR(IEnumSTATSTG_Next(e2, 1, st, NULL), S_OK);
    CHECK(!lstrcmpW(st[0].pwcsName, L"aaa") && st[0].cbSize.QuadPart == 2);
    CoTaskMemFree(st[0].pwcsName);
    CHECK_HR(IEnumSTATSTG_Next(e2, 1, st, NULL), S_FALSE);
    CHECK_HR(IEnumSTATSTG_Skip(e, 5), S_FALSE);
    IEnumSTATSTG_Release(e2);
    IEnumSTATSTG_Release(e);
    /* RenameElement */
    CHECK_HR(IStorage_RenameElement(stg, L"A", L"bb"), STG_E_ACCESSDENIED);   /* Windows 11, storage:470 */
    CHECK_HR(IStorage_RenameElement(stg, L"zz", L"q"), STG_E_FILENOTFOUND);
    CHECK_HR(IStorage_RenameElement(stg, L"A", L"a:b"), STG_E_INVALIDNAME);
    CHECK_HR(IStorage_RenameElement(stg, L"A", L"zzzz"), S_OK);
    CHECK(stream_is(stg, L"zzzz", (const BYTE *)"x", 1));
    CHECK_HR(IStorage_RenameElement(stg, L"c", L"d"), S_OK);
    CHECK_HR(IStorage_OpenStorage(stg, L"d", NULL, RW_EX, NULL, 0, &sub), S_OK);
    CHECK_HR(IStorage_RenameElement(stg, L"d", L"e"), STG_E_ACCESSDENIED);   /* open */
    if (sub) IStorage_Release(sub);
    /* SetElementTimes */
    FILETIME t = { 0x12345678, 0x01D00000 };
    CHECK_HR(IStorage_SetElementTimes(stg, L"d", NULL, NULL, &t), S_OK);
    CHECK_HR(IStorage_SetElementTimes(stg, L"nope", NULL, NULL, &t), STG_E_FILENOTFOUND);
    CHECK_HR(IStorage_OpenStorage(stg, L"d", NULL, RW_EX, NULL, 0, &sub), S_OK);
    if (sub) {
        STATSTG s;
        CHECK_HR(IStorage_Stat(sub, &s, STATFLAG_NONAME), S_OK);
        CHECK(s.mtime.dwLowDateTime == t.dwLowDateTime && s.mtime.dwHighDateTime == t.dwHighDateTime);
        IStorage_Release(sub);
    }
    IStorage_Release(stg);
}

/* ------------------------------------------------------------------ transactions */

static void test_transacted(void)
{
    IStorage *stg = NULL, *sub = NULL, *sub2 = NULL;
    IStream *stm = NULL;
    WCHAR *f = path(L"tx.stg");
    BYTE d[6000];
    fill(d, sizeof d, 3);
    CHECK_HR(StgCreateDocfile(f, STGM_CREATE | RW_EX | STGM_TRANSACTED, 0, &stg), S_OK);
    if (!stg) return;
    CHECK_HR(put_stream(stg, L"kept", d, 100), S_OK);
    CHECK_HR(IStorage_CreateStorage(stg, L"sub", RW_EX, 0, 0, &sub), S_OK);
    CHECK_HR(put_stream(sub, L"inner", d, 5000), S_OK);
    IStorage_Release(sub);
    CHECK_HR(IStorage_Commit(stg, 0x10), STG_E_INVALIDFLAG);
    CHECK_HR(IStorage_Commit(stg, STGC_DEFAULT), S_OK);
    CHECK_HR(put_stream(stg, L"dropped", d, 10), S_OK);
    CHECK_HR(IStorage_DestroyElement(stg, L"kept"), S_OK);
    CHECK_HR(IStorage_OpenStream(stg, L"dropped", NULL, RW_EX, 0, &stm), S_OK);
    CHECK_HR(IStorage_Revert(stg), S_OK);
    /* Revert reverts what was opened below */
    ULONG n;
    CHECK_HR(IStream_Write(stm, "x", 1, &n), STG_E_REVERTED);
    IStream_Release(stm);
    CHECK(stream_is(stg, L"kept", d, 100));
    CHECK_HR(IStorage_OpenStream(stg, L"dropped", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm), STG_E_FILENOTFOUND);
    /* uncommitted changes vanish with the last Release */
    CHECK_HR(put_stream(stg, L"lost", d, 10), S_OK);
    IStorage_Release(stg);
    CHECK_HR(StgOpenStorage(f, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg), S_OK);
    if (!stg) return;
    CHECK(stream_is(stg, L"kept", d, 100));
    CHECK_HR(IStorage_OpenStream(stg, L"lost", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm), STG_E_FILENOTFOUND);
    CHECK_HR(IStorage_OpenStorage(stg, L"sub", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &sub), S_OK);
    if (sub) { CHECK(stream_is(sub, L"inner", d, 5000)); IStorage_Release(sub); }
    IStorage_Release(stg);

    /* a transacted substorage in a direct root: its Commit goes to the file, Revert drops */
    CHECK_HR(StgOpenStorage(f, NULL, RW_EX, NULL, 0, &stg), S_OK);
    if (!stg) return;
    CHECK_HR(IStorage_OpenStorage(stg, L"sub", NULL, RW_EX | STGM_TRANSACTED, NULL, 0, &sub), S_OK);
    if (sub) {
        CHECK_HR(put_stream(sub, L"inner", d + 1, 4096), S_OK);   /* mini -> FAT on commit */
        CHECK_HR(IStorage_CreateStorage(sub, L"deeper", RW_EX, 0, 0, &sub2), S_OK);
        CHECK_HR(put_stream(sub2, L"x", d, 3), S_OK);
        IStorage_Release(sub2);
        CHECK_HR(IStorage_RenameElement(sub, L"inner", L"renamed"), S_OK);
        CHECK_HR(put_stream(sub, L"inner", d + 2, 7), S_OK);   /* a new element under the old name */
        CHECK(stream_is(sub, L"renamed", d + 1, 4096));
        CHECK_HR(IStorage_Commit(sub, STGC_DEFAULT), S_OK);
        CHECK_HR(put_stream(sub, L"after", d, 1), S_OK);
        IStorage_Release(sub);
    }
    IStorage_Release(stg);
    CHECK_HR(StgOpenStorage(f, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg), S_OK);
    if (!stg) return;
    CHECK_HR(IStorage_OpenStorage(stg, L"sub", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &sub), S_OK);
    if (sub) {
        CHECK(stream_is(sub, L"renamed", d + 1, 4096));
        CHECK(stream_is(sub, L"inner", d + 2, 7));
        CHECK_HR(IStorage_OpenStream(sub, L"after", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm), STG_E_FILENOTFOUND);
        CHECK_HR(IStorage_OpenStorage(sub, L"deeper", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &sub2), S_OK);
        if (sub2) { CHECK(stream_is(sub2, L"x", d, 3)); IStorage_Release(sub2); }
        IStorage_Release(sub);
    }
    IStorage_Release(stg);

    /* nested: a transacted child of a transacted root commits into the root's view only */
    CHECK_HR(StgOpenStorage(f, NULL, RW_EX | STGM_TRANSACTED, NULL, 0, &stg), S_OK);
    if (!stg) return;
    CHECK_HR(IStorage_OpenStorage(stg, L"sub", NULL, RW_EX | STGM_TRANSACTED, NULL, 0, &sub), S_OK);
    if (sub) {
        CHECK_HR(IStorage_DestroyElement(sub, L"renamed"), S_OK);
        CHECK_HR(IStorage_Commit(sub, STGC_DEFAULT), S_OK);
        IStorage_Release(sub);
    }
    IStorage_Release(stg);   /* the root never committed */
    CHECK_HR(StgOpenStorage(f, NULL, RW_EX, NULL, 0, &stg), S_OK);
    if (!stg) return;
    CHECK_HR(IStorage_OpenStorage(stg, L"sub", NULL, RW_EX, NULL, 0, &sub), S_OK);
    if (sub) { CHECK(stream_is(sub, L"renamed", d + 1, 4096)); IStorage_Release(sub); }
    IStorage_Release(stg);
}

/* releasing a storage reverts what was opened below it */
static void test_parent_free(void)
{
    IStorage *stg = NULL, *stg2 = NULL, *stg3 = NULL;
    IStream *stm = NULL;
    STATSTG st;
    CHECK_HR(StgCreateDocfile(path(L"parent.stg"), STGM_CREATE | RW_EX | STGM_DELETEONRELEASE, 0, &stg), S_OK);
    if (!stg) return;
    CHECK_HR(IStorage_CreateStorage(stg, L"a", RW_EX, 0, 0, &stg2), S_OK);
    CHECK_HR(IStorage_CreateStream(stg2, L"s", RW_EX, 0, 0, &stm), S_OK);
    CHECK_HR(IStorage_CreateStorage(stg2, L"b", RW_EX, 0, 0, &stg3), S_OK);
    CHECK(IStorage_Release(stg2) == 0);
    CHECK_HR(IStream_Write(stm, "x", 1, NULL), STG_E_REVERTED);
    CHECK_HR(IStorage_Stat(stg3, &st, STATFLAG_NONAME), STG_E_REVERTED);
    CHECK_HR(IStorage_SetStateBits(stg3, 1, 1), STG_E_REVERTED);
    IStream_Release(stm);
    IStorage_Release(stg3);
    /* access: a child gets no more than its parent */
    CHECK_HR(IStorage_OpenStorage(stg, L"a", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg2), S_OK);
    if (stg2) {
        CHECK_HR(IStorage_OpenStream(stg2, L"s", NULL, RW_EX, 0, &stm), STG_E_INVALIDFLAG);
        CHECK_HR(IStorage_OpenStream(stg2, L"s", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm), S_OK);
        IStorage_Release(stg2);   /* the stream outlives its parent object, reverted */
        if (stm) { BYTE b; ULONG n; CHECK_HR(IStream_Read(stm, &b, 1, &n), STG_E_REVERTED); IStream_Release(stm); }
    }
    /* destroying an open storage reverts it */
    CHECK_HR(IStorage_OpenStorage(stg, L"a", NULL, RW_EX, NULL, 0, &stg2), S_OK);
    CHECK_HR(IStorage_DestroyElement(stg, L"a"), S_OK);
    if (stg2) { CHECK_HR(IStorage_Commit(stg2, 0), STG_E_REVERTED); IStorage_Release(stg2); }
    IStorage_Release(stg);
}

/* ------------------------------------------------------------------ CopyTo, MoveElementTo */

static void test_copy_move(void)
{
    IStorage *a = NULL, *b = NULL, *sub = NULL, *sub2 = NULL;
    BYTE d[5000];
    fill(d, sizeof d, 9);
    CHECK_HR(StgCreateDocfile(path(L"copya.stg"), STGM_CREATE | RW_EX | STGM_DELETEONRELEASE, 0, &a), S_OK);
    CHECK_HR(StgCreateDocfile(path(L"copyb.stg"), STGM_CREATE | RW_EX | STGM_DELETEONRELEASE, 0, &b), S_OK);
    if (!a || !b) return;
    put_stream(a, L"s1", d, 5000);
    put_stream(a, L"s2", d, 10);
    IStorage_CreateStorage(a, L"st", RW_EX, 0, 0, &sub);
    put_stream(sub, L"in", d, 20);
    IStorage_SetClass(sub, &IID_IStream);
    IStorage_Release(sub);
    IStorage_SetClass(a, &IID_IStorage);
    put_stream(b, L"s2", d + 1, 33);       /* replaced */
    put_stream(b, L"other", d, 1);         /* kept */

    CHECK_HR(IStorage_CopyTo(a, 0, NULL, NULL, NULL), STG_E_INVALIDPOINTER);
    CHECK_HR(IStorage_CopyTo(a, 0, NULL, NULL, a), STG_E_ACCESSDENIED);
    CHECK_HR(IStorage_CopyTo(a, 0, NULL, NULL, b), S_OK);
    CHECK(stream_is(b, L"s1", d, 5000));
    CHECK(stream_is(b, L"s2", d, 10));
    CHECK(stream_is(b, L"other", d, 1));
    STATSTG st;
    IStorage_Stat(b, &st, STATFLAG_NONAME);
    CHECK(IsEqualGUID(&st.clsid, &IID_IStorage));
    CHECK_HR(IStorage_OpenStorage(b, L"st", NULL, RW_EX, NULL, 0, &sub), S_OK);
    if (sub) {
        CHECK(stream_is(sub, L"in", d, 20));
        IStorage_Stat(sub, &st, STATFLAG_NONAME);
        CHECK(IsEqualGUID(&st.clsid, &IID_IStream));
        /* into a descendant of itself */
        CHECK_HR(IStorage_CopyTo(b, 0, NULL, NULL, sub), STG_E_ACCESSDENIED);
        IStorage_Release(sub);
    }
    /* exclusions: by name and by interface */
    IStorage_DestroyElement(b, L"s1"); IStorage_DestroyElement(b, L"s2"); IStorage_DestroyElement(b, L"st");
    WCHAR s1[] = L"s1";
    WCHAR *snb[] = { s1, NULL };
    CHECK_HR(IStorage_CopyTo(a, 1, &IID_IStorage, snb, b), S_OK);
    IStream *stm = NULL;
    CHECK_HR(IStorage_OpenStream(b, L"s1", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm), STG_E_FILENOTFOUND);
    CHECK_HR(IStorage_OpenStorage(b, L"st", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &sub), STG_E_FILENOTFOUND);
    CHECK(stream_is(b, L"s2", d, 10));

    /* MoveElementTo: copy and move, between files and within one */
    CHECK_HR(IStorage_MoveElementTo(a, L"s1", b, L"moved", STGMOVE_COPY), S_OK);
    CHECK(stream_is(a, L"s1", d, 5000) && stream_is(b, L"moved", d, 5000));
    CHECK_HR(IStorage_MoveElementTo(a, L"st", b, L"st2", STGMOVE_MOVE), S_OK);
    CHECK_HR(IStorage_OpenStorage(a, L"st", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &sub), STG_E_FILENOTFOUND);
    CHECK_HR(IStorage_OpenStorage(b, L"st2", NULL, RW_EX, NULL, 0, &sub), S_OK);
    if (sub) {
        CHECK(stream_is(sub, L"in", d, 20));
        CHECK_HR(IStorage_CreateStorage(b, L"t", RW_EX, 0, 0, &sub2), S_OK);
        if (sub2) {
            CHECK_HR(IStorage_MoveElementTo(b, L"moved", sub2, L"m", STGMOVE_MOVE), S_OK);
            CHECK(stream_is(sub2, L"m", d, 5000));
            IStorage_Release(sub2);
        }
        IStorage_Release(sub);
    }
    CHECK_HR(IStorage_MoveElementTo(a, L"nope", b, L"x", STGMOVE_MOVE), STG_E_FILENOTFOUND);
    CHECK_HR(IStorage_MoveElementTo(a, L"s1", b, L"x", 2), STG_E_INVALIDFLAG);
    CHECK_HR(IStorage_MoveElementTo(a, L"s1", NULL, L"x", STGMOVE_COPY), STG_E_INVALIDPOINTER);
    IStorage_Release(a);
    IStorage_Release(b);
}

/* ------------------------------------------------------------------ ILockBytes, STGM_CONVERT, simple mode */

/* a docfile on the program's own ILockBytes: no ReadAt at or past its end (bug: after a short read at the end of a
 * truncated file, one more ReadAt at the end, the Guild Wars 2 crash class; StgIsStorageILockBytes read an empty one) */
static void test_lockbytes_bounds(void)
{
    ILockBytes *lb = NULL;
    IStorage *stg = NULL;
    IStream *st = NULL;
    static BYTE payload[5000];
    for (int i = 0; i < (int)sizeof payload; i++) payload[i] = (BYTE)(i * 31 + 7);
    CHECK_HR(CreateILockBytesOnHGlobal(NULL, TRUE, &lb), S_OK);
    CHECK_HR(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | RW_EX, 0, &stg), S_OK);
    if (!stg) { ILockBytes_Release(lb); return; }
    CHECK_HR(IStorage_CreateStream(stg, L"data", RW_EX, 0, 0, &st), S_OK);
    if (st) { ULONG w = 0; IStream_Write(st, payload, sizeof payload, &w); IStream_Release(st); }
    IStorage_Commit(stg, STGC_DEFAULT);
    IStorage_Release(stg);
    STATSTG ls;
    ILockBytes_Stat(lb, &ls, STATFLAG_NONAME);
    ULONG size = (ULONG)ls.cbSize.QuadPart;
    BYTE *file = malloc(size);
    ULARGE_INTEGER zero; zero.QuadPart = 0;
    ULONG got = 0;
    ILockBytes_ReadAt(lb, zero, file, size, &got);
    CHECK(got == size && size >= 1536 && size % 512 == 0);
    ILockBytes_Release(lb);

    /* whole, then cut inside its last sector, then a header only */
    const ULONG cuts[] = { size, size - 100, 512 };
    for (int k = 0; k < 3; k++) {
        strict_lockbytes t;
        strict_lockbytes_init(&t, file, cuts[k]);
        CHECK_HR(StgIsStorageILockBytes(&t.iface), S_OK);
        stg = NULL;
        HRESULT hr = StgOpenStorageOnILockBytes(&t.iface, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg);
        if (!k) CHECK_HR(hr, S_OK);
        if (stg) {
            st = NULL;
            if (IStorage_OpenStream(stg, L"data", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &st) == S_OK) {
                static BYTE back[sizeof payload + 16];
                ULONG n = 0;
                IStream_Read(st, back, sizeof back, &n);
                if (!k) CHECK(n == sizeof payload && !memcmp(back, payload, n));
                IStream_Release(st);
            }
            IStorage_Release(stg);
        }
        if (t.bad_reads) printf("cut %d: %d bad ReadAt of %d\n", k, t.bad_reads, t.reads);
        CHECK(t.bad_reads == 0 && t.ref == 1);
    }
    /* the stream's last sector named past the end of the array (FAT entries cover 128 sectors, the file has fewer):
     * bug: that sector was read there, a ReadAt past the program's end; it reads as zeros, like a short last sector */
    {
        BYTE *bad = malloc(size);
        memcpy(bad, file, size);
        ULONG fat0 = *(ULONG *)(bad + 0x4C), dir0 = *(ULONG *)(bad + 0x30), *fat = (ULONG *)(bad + 512 * (fat0 + 1)), secs = size / 512 - 1;
        BYTE *ent = NULL;
        for (int e = 0; e < 4; e++) if (!memcmp(bad + 512 * (dir0 + 1) + 128 * e, L"data", 10)) ent = bad + 512 * (dir0 + 1) + 128 * e;
        CHECK(ent != NULL && secs + 2 < 128);
        if (ent) {
            ULONG c = *(ULONG *)(ent + 116), prev = 0, n = 0;
            while (fat[c] != 0xFFFFFFFE && n < 64) { prev = c; c = fat[c]; n++; }
            CHECK(n == 9);   /* 5000 bytes: 10 sectors */
            fat[prev] = secs + 2; fat[secs + 2] = 0xFFFFFFFE;
            strict_lockbytes t;
            strict_lockbytes_init(&t, bad, size);
            stg = NULL;
            CHECK_HR(StgOpenStorageOnILockBytes(&t.iface, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg), S_OK);
            if (stg) {
                st = NULL;
                CHECK_HR(IStorage_OpenStream(stg, L"data", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &st), S_OK);
                if (st) {
                    static BYTE back[sizeof payload];
                    ULONG n2 = 0;
                    IStream_Read(st, back, sizeof back, &n2);
                    CHECK(n2 == sizeof payload && !memcmp(back, payload, 9 * 512) && !back[sizeof payload - 1]);
                    IStream_Release(st);
                }
                IStorage_Release(stg);
            }
            if (t.bad_reads) printf("past the end: %d bad ReadAt of %d\n", t.bad_reads, t.reads);
            CHECK(t.bad_reads == 0 && t.ref == 1);
        }
        free(bad);
    }
    /* empty and 1 byte: not a storage, nothing read at the end */
    for (ULONG n = 0; n < 2; n++) {
        strict_lockbytes t;
        strict_lockbytes_init(&t, file, n);
        CHECK_HR(StgIsStorageILockBytes(&t.iface), S_FALSE);
        stg = (IStorage *)1;
        CHECK(FAILED(StgOpenStorageOnILockBytes(&t.iface, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg)) && !stg);
        CHECK(t.bad_reads == 0);
    }
    free(file);
}

/* the program's own IStorage: ReadFmtUserTypeStg reads its \1CompObj stream up to the stream's size (bug: 4 KiB reads
 * until one returned nothing, a Read at the end of the program's stream) */
typedef struct { IStorage iface; strict_stream *st; } prog_storage;
static HRESULT STDMETHODCALLTYPE pstg_qi(IStorage *s, REFIID iid, void **o) { if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IStorage)) { *o = s; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE pstg_addref(IStorage *s) { (void)s; return 2; }
static ULONG STDMETHODCALLTYPE pstg_release(IStorage *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE pstg_createstream(IStorage *s, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStream **o) { (void)s; (void)n; (void)m; (void)r1; (void)r2; *o = NULL; return STG_E_ACCESSDENIED; }
static HRESULT STDMETHODCALLTYPE pstg_openstream(IStorage *s, const OLECHAR *n, void *r1, DWORD m, DWORD r2, IStream **o)
{
    (void)r1; (void)m; (void)r2;
    prog_storage *p = (prog_storage *)s;
    if (wcscmp(n, L"\1CompObj")) { *o = NULL; return STG_E_FILENOTFOUND; }
    p->st->pos = 0;
    *o = &p->st->iface; IStream_AddRef(*o);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE pstg_createstg(IStorage *s, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStorage **o) { (void)s; (void)n; (void)m; (void)r1; (void)r2; *o = NULL; return STG_E_ACCESSDENIED; }
static HRESULT STDMETHODCALLTYPE pstg_openstg(IStorage *s, const OLECHAR *n, IStorage *pr, DWORD m, SNB x, DWORD r, IStorage **o) { (void)s; (void)n; (void)pr; (void)m; (void)x; (void)r; *o = NULL; return STG_E_FILENOTFOUND; }
static HRESULT STDMETHODCALLTYPE pstg_copyto(IStorage *s, DWORD c, const IID *e, SNB x, IStorage *d) { (void)s; (void)c; (void)e; (void)x; (void)d; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pstg_moveto(IStorage *s, const OLECHAR *n, IStorage *d, const OLECHAR *nn, DWORD f) { (void)s; (void)n; (void)d; (void)nn; (void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pstg_commit(IStorage *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE pstg_revert(IStorage *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE pstg_enum(IStorage *s, DWORD a, void *b, DWORD c, IEnumSTATSTG **o) { (void)s; (void)a; (void)b; (void)c; *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pstg_destroy(IStorage *s, const OLECHAR *n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pstg_rename(IStorage *s, const OLECHAR *a, const OLECHAR *b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pstg_settimes(IStorage *s, const OLECHAR *n, const FILETIME *a, const FILETIME *b, const FILETIME *c) { (void)s; (void)n; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pstg_setclass(IStorage *s, REFCLSID c) { (void)s; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pstg_setstate(IStorage *s, DWORD a, DWORD b) { (void)s; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pstg_stat(IStorage *s, STATSTG *st, DWORD f) { (void)s; (void)f; memset(st, 0, sizeof *st); st->type = STGTY_STORAGE; return S_OK; }
static IStorageVtbl pstg_vtbl = { pstg_qi, pstg_addref, pstg_release, pstg_createstream, pstg_openstream, pstg_createstg, pstg_openstg, pstg_copyto, pstg_moveto,
                                pstg_commit, pstg_revert, pstg_enum, pstg_destroy, pstg_rename, pstg_settimes, pstg_setclass, pstg_setstate, pstg_stat };
static void test_program_storage_streams(void)
{
    ILockBytes *lb = NULL;
    IStorage *stg = NULL;
    IStream *st = NULL;
    CHECK_HR(CreateILockBytesOnHGlobal(NULL, TRUE, &lb), S_OK);
    CHECK_HR(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | RW_EX, 0, &stg), S_OK);
    if (!stg) { ILockBytes_Release(lb); return; }
    CHECK_HR(WriteFmtUserTypeStg(stg, CF_TEXT, L"Program Type"), S_OK);
    static BYTE compobj[4096];
    ULONG n = 0;
    CHECK_HR(IStorage_OpenStream(stg, L"\1CompObj", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &st), S_OK);
    if (st) { IStream_Read(st, compobj, sizeof compobj, &n); IStream_Release(st); }
    IStorage_Release(stg); ILockBytes_Release(lb);
    CHECK(n > 28 && n < sizeof compobj);
    /* the stream as it is, and with Stat failing (read until a Read finds the end) */
    for (int k = 0; k < 2; k++) {
        strict_stream t;
        strict_stream_init(&t, compobj, n);
        t.strict_cross = FALSE;
        if (k) t.stat_hr = E_NOTIMPL;
        prog_storage ps = { { &pstg_vtbl }, &t };
        CLIPFORMAT cf = 0; LPOLESTR type = NULL;
        CHECK_HR(ReadFmtUserTypeStg(&ps.iface, &cf, &type), S_OK);
        CHECK(cf == CF_TEXT && type && !wcscmp(type, L"Program Type"));
        CoTaskMemFree(type);
        CHECK(t.bad_seeks == 0 && t.bad_reads == (k ? t.bad_reads : 0) && t.ref == 1);
    }
}

static void test_lockbytes(void)
{
    ILockBytes *lb = NULL;
    IStorage *stg = NULL;
    STATSTG st;
    ULONG w;
    CHECK_HR(CreateILockBytesOnHGlobal(NULL, TRUE, &lb), S_OK);
    if (!lb) return;
    CHECK_HR(StgIsStorageILockBytes(lb), S_FALSE);
    CHECK_HR(StgIsStorageILockBytes(NULL), STG_E_INVALIDPOINTER);
    CHECK_HR(StgCreateDocfileOnILockBytes(NULL, STGM_CREATE | RW_EX, 0, &stg), STG_E_INVALIDPOINTER);
    CHECK_HR(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | RW_EX, 0, NULL), STG_E_INVALIDPOINTER);
    /* a read-only root on lock bytes is allowed; it just cannot commit (Win11 26100) */
    CHECK_HR(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stg), S_OK);
    if (stg) { CHECK_HR(IStorage_Commit(stg, 0), STG_E_ACCESSDENIED); IStorage_Release(stg); stg = NULL; }
    CHECK_HR(StgCreateDocfileOnILockBytes(lb, STGM_CREATE | RW_EX, 0, &stg), S_OK);
    if (!stg) return;
    CHECK_HR(StgIsStorageILockBytes(lb), S_OK);   /* the header is there at once */
    CHECK_HR(WriteClassStg(stg, &IID_IStream), S_OK);
    CHECK_HR(IStorage_Stat(stg, &st, STATFLAG_DEFAULT), S_OK);
    CHECK(st.pwcsName == NULL && st.type == STGTY_STORAGE && st.grfMode == RW_EX && IsEqualGUID(&st.clsid, &IID_IStream));
    put_stream(stg, L"data", "abc", 3);
    CHECK_HR(IStorage_Commit(stg, 0), S_OK);
    CHECK(IStorage_Release(stg) == 0);
    /* non-empty bytes without STGM_CREATE */
    CHECK_HR(StgCreateDocfileOnILockBytes(lb, RW_EX, 0, &stg), STG_E_FILEALREADYEXISTS);
    CHECK_HR(StgOpenStorageOnILockBytes(lb, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg), S_OK);
    if (stg) {
        CHECK(stream_is(stg, L"data", (const BYTE *)"abc", 3));
        GUID c;
        CHECK_HR(ReadClassStg(stg, &c), S_OK);
        CHECK(IsEqualGUID(&c, &IID_IStream));
        CHECK(IStorage_Release(stg) == 0);
    }
    CHECK(ILockBytes_Release(lb) == 0);   /* the storage released its reference */
    /* bytes that are not a compound file */
    CreateILockBytesOnHGlobal(NULL, TRUE, &lb);
    ULARGE_INTEGER o; o.QuadPart = 0;
    ILockBytes_WriteAt(lb, o, "not a docfile at all, padding padding padding padding padding padding padding padding", 85, &w);
    CHECK_HR(StgOpenStorageOnILockBytes(lb, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg), STG_E_FILEALREADYEXISTS);
    ILockBytes_Release(lb);
}

static void test_convert_simple(void)
{
    IStorage *stg = NULL;
    IStream *stm = NULL;
    WCHAR *f = path(L"convert.stg");
    write_file(f, "old contents", 12);
    CHECK_HR(StgCreateDocfile(f, STGM_CONVERT | RW_EX, 0, &stg), STG_S_CONVERTED);
    if (stg) {
        CHECK(stream_is(stg, L"\1CONTENTS", (const BYTE *)"old contents", 12));
        IStorage_Release(stg);
    }
    CHECK_HR(StgIsStorageFile(f), S_OK);
    DeleteFileW(f);
    CHECK_HR(StgCreateDocfile(f, STGM_CONVERT | RW_EX, 0, &stg), S_OK);   /* nothing to convert */
    if (stg) IStorage_Release(stg);

    /* simple mode: streams only */
    CHECK_HR(StgCreateDocfile(f, STGM_SIMPLE | STGM_CREATE | RW_EX, 0, &stg), S_OK);
    if (!stg) return;
    IStorage *sub = NULL;
    CHECK_HR(IStorage_CreateStorage(stg, L"sub", RW_EX, 0, 0, &sub), STG_E_INVALIDFUNCTION);
    CHECK_HR(IStorage_CreateStream(stg, L"s", RW_EX, 0, 0, &stm), S_OK);
    if (stm) { ULONG w; IStream_Write(stm, "simple", 6, &w); IStream_Release(stm); }
    IStorage_Release(stg);
    CHECK_HR(StgOpenStorage(f, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg), S_OK);
    if (stg) { CHECK(stream_is(stg, L"s", (const BYTE *)"simple", 6)); IStorage_Release(stg); }
}

/* ------------------------------------------------------------------ files from the spec, damaged files */

/* a version 3 file laid out as Windows writes it: header, FAT (sector 0), directory (1), mini FAT (2),
 * mini stream (3); root "Root Entry" with one stream "Hello" of 5 bytes ("world") and a storage "S" */
static BYTE ref_file[512 * 5];
static void put16(BYTE *p, WORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void put32(BYTE *p, DWORD v) { for (int i = 0; i < 4; i++) p[i] = (BYTE)(v >> (8 * i)); }
static void dirent(BYTE *d, const WCHAR *name, BYTE type, DWORD l, DWORD r, DWORD c, DWORD start, DWORD size)
{
    int n = lstrlenW(name);
    for (int i = 0; i < n; i++) put16(d + i * 2, name[i]);
    put16(d + 64, (WORD)((n + 1) * 2));
    d[66] = type; d[67] = 1;
    put32(d + 68, l); put32(d + 72, r); put32(d + 76, c);
    put32(d + 116, start); put32(d + 120, size);
}
static void make_ref(void)
{
    static const BYTE sig[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
    BYTE *h = ref_file;
    memset(ref_file, 0, sizeof ref_file);
    memcpy(h, sig, 8);
    put16(h + 0x18, 0x3E); put16(h + 0x1A, 3); put16(h + 0x1C, 0xFFFE); put16(h + 0x1E, 9); put16(h + 0x20, 6);
    put32(h + 0x2C, 1); put32(h + 0x30, 1); put32(h + 0x38, 4096); put32(h + 0x3C, 2); put32(h + 0x40, 1);
    put32(h + 0x44, 0xFFFFFFFE); put32(h + 0x48, 0);
    for (int i = 0; i < 109; i++) put32(h + 0x4C + i * 4, i ? 0xFFFFFFFF : 0);
    BYTE *fat = ref_file + 512;
    for (int i = 0; i < 128; i++) put32(fat + i * 4, 0xFFFFFFFF);
    put32(fat + 0, 0xFFFFFFFD); put32(fat + 4, 0xFFFFFFFE); put32(fat + 8, 0xFFFFFFFE); put32(fat + 12, 0xFFFFFFFE);
    BYTE *dir = ref_file + 1024;
    for (int i = 0; i < 4; i++) { put32(dir + i * 128 + 68, 0xFFFFFFFF); put32(dir + i * 128 + 72, 0xFFFFFFFF); put32(dir + i * 128 + 76, 0xFFFFFFFF); }
    dirent(dir, L"Root Entry", 5, 0xFFFFFFFF, 0xFFFFFFFF, 1, 3, 64);
    dirent(dir + 128, L"Hello", 2, 2, 0xFFFFFFFF, 0xFFFFFFFF, 0, 5);
    dirent(dir + 256, L"S", 1, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0, 0);
    BYTE *mf = ref_file + 1536;
    for (int i = 0; i < 128; i++) put32(mf + i * 4, 0xFFFFFFFF);
    put32(mf, 0xFFFFFFFE);
    memcpy(ref_file + 2048, "world", 5);
}
static HRESULT open_bytes(const BYTE *d, DWORD n, IStorage **out)
{
    WCHAR *f = path(L"bad.stg");
    write_file(f, d, n);
    *out = NULL;
    return StgOpenStorage(f, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, out);
}
static void test_reference_and_hostile(void)
{
    static BYTE b[512 * 5];
    IStorage *stg = NULL;
    IStream *stm = NULL;
    make_ref();
    CHECK_HR(open_bytes(ref_file, sizeof ref_file, &stg), S_OK);
    if (stg) {
        CHECK(stream_is(stg, L"hello", (const BYTE *)"world", 5));
        IStorage *s = NULL;
        CHECK_HR(IStorage_OpenStorage(stg, L"S", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &s), S_OK);
        if (s) IStorage_Release(s);
        IStorage_Release(stg);
    }
    /* the same bytes, written to and read back after a change */
    WCHAR *f = path(L"bad.stg");
    CHECK_HR(StgOpenStorage(f, NULL, RW_EX, NULL, 0, &stg), S_OK);
    if (stg) { CHECK_HR(put_stream(stg, L"Added", "12345678", 8), S_OK); IStorage_Release(stg); }
    CHECK_HR(StgOpenStorage(f, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg), S_OK);
    if (stg) { CHECK(stream_is(stg, L"Hello", (const BYTE *)"world", 5) && stream_is(stg, L"added", (const BYTE *)"12345678", 8)); IStorage_Release(stg); }

#define DAMAGE(off, v) do { memcpy(b, ref_file, sizeof b); put32(b + (off), (v)); } while (0)
    /* header damage */
    memcpy(b, ref_file, sizeof b); put16(b + 0x1E, 10);
    CHECK_HR(open_bytes(b, sizeof b, &stg), STG_E_INVALIDHEADER);
    memcpy(b, ref_file, sizeof b); put16(b + 0x1A, 4);   /* version 4 with 512-byte sectors */
    CHECK_HR(open_bytes(b, sizeof b, &stg), STG_E_INVALIDHEADER);
    DAMAGE(0x2C, 0x7FFFFFFF);                            /* more FAT sectors than the file holds */
    CHECK_HR(open_bytes(b, sizeof b, &stg), STG_E_DOCFILECORRUPT);
    DAMAGE(0x4C, 1000);                                  /* FAT sector beyond the end */
    CHECK_HR(open_bytes(b, sizeof b, &stg), STG_E_DOCFILECORRUPT);
    DAMAGE(0x30, 77);                                    /* directory beyond the FAT */
    CHECK_HR(open_bytes(b, sizeof b, &stg), STG_E_DOCFILECORRUPT);
    DAMAGE(512 + 4, 1);                                  /* directory chain loops on itself */
    CHECK_HR(open_bytes(b, sizeof b, &stg), STG_E_DOCFILECORRUPT);
    DAMAGE(0x2C, 2); put32(b + 0x44, 0); put32(b + 0x48, 1);   /* DIFAT chain into the FAT sector, looping */
    CHECK(open_bytes(b, sizeof b, &stg) == STG_E_DOCFILECORRUPT);
    /* directory damage */
    DAMAGE(1024 + 128 + 68, 1);                          /* an entry its own left child */
    CHECK_HR(open_bytes(b, sizeof b, &stg), STG_E_DOCFILECORRUPT);
    DAMAGE(1024 + 256 + 76, 1);                          /* storage S contains Hello, which hangs under the root too */
    CHECK_HR(open_bytes(b, sizeof b, &stg), STG_E_DOCFILECORRUPT);
    DAMAGE(1024 + 76, 0);                                /* the root its own child */
    CHECK_HR(open_bytes(b, sizeof b, &stg), STG_E_DOCFILECORRUPT);
    DAMAGE(1024 + 128 + 68, 9);                          /* child index past the directory */
    CHECK_HR(open_bytes(b, sizeof b, &stg), STG_E_DOCFILECORRUPT);
    DAMAGE(1024 + 128 + 68, 3);                          /* child pointing at an unused entry */
    CHECK_HR(open_bytes(b, sizeof b, &stg), STG_E_DOCFILECORRUPT);
    memcpy(b, ref_file, sizeof b); b[1024 + 66] = 1;     /* no root entry */
    CHECK_HR(open_bytes(b, sizeof b, &stg), STG_E_DOCFILECORRUPT);
    /* a stream larger than the file: refused at open (review 154 H1; it reached readers before) */
    DAMAGE(1024 + 128 + 120, 0x7FFFFFF0);
    CHECK_HR(open_bytes(b, sizeof b, &stg), STG_E_DOCFILECORRUPT);
    /* stream damage: the file opens, the stream does not read */
    (void)stm;
    DAMAGE(1024 + 128 + 116, 5);                         /* mini sector past the mini stream */
    CHECK_HR(open_bytes(b, sizeof b, &stg), S_OK);
    if (stg) { CHECK(!stream_is(stg, L"Hello", (const BYTE *)"world", 5)); IStorage_Release(stg); }
    {
        /* in a file large enough to hold it: a FAT stream whose chain ends early, or loops */
        static BYTE big[512 * 12];
        DAMAGE(1024 + 128 + 120, 5000); put32(b + 1024 + 128 + 116, 3);
        memset(big, 0, sizeof big); memcpy(big, b, sizeof b);
        CHECK_HR(open_bytes(big, sizeof big, &stg), S_OK);
        if (stg) { CHECK(!stream_is(stg, L"Hello", b, 5000)); IStorage_Release(stg); }
        put32(big + 512 + 12, 3);
        CHECK_HR(open_bytes(big, sizeof big, &stg), S_OK);
        if (stg) { CHECK(!stream_is(stg, L"Hello", b, 5000)); IStorage_Release(stg); }
    }
    DAMAGE(0x38, 0x2000);                                /* review 154 L1: another mini stream cutoff */
    CHECK_HR(open_bytes(b, sizeof b, &stg), STG_E_INVALIDHEADER);
    /* review 154 L2: names as other writers store them: an odd length, or a length past the terminator */
    memcpy(b, ref_file, sizeof b); put16(b + 1024 + 128 + 64, 11);
    CHECK_HR(open_bytes(b, sizeof b, &stg), S_OK);
    if (stg) { CHECK(stream_is(stg, L"Hello", (const BYTE *)"world", 5)); IStorage_Release(stg); }
    memcpy(b, ref_file, sizeof b); put16(b + 1024 + 128 + 64, 64); memcpy(b + 1024 + 128 + 14, "j\0u\0n\0k\0", 8);
    CHECK_HR(open_bytes(b, sizeof b, &stg), S_OK);
    if (stg) { CHECK(stream_is(stg, L"Hello", (const BYTE *)"world", 5)); IStorage_Release(stg); }
    /* review 154 M5: for writing, every sector in use is marked and owned once; reading does not care */
    DAMAGE(512, 0xFFFFFFFE);                             /* the FAT sector not marked FATSECT */
    CHECK_HR(open_bytes(b, sizeof b, &stg), S_OK);
    if (stg) IStorage_Release(stg);
    CHECK_HR(StgOpenStorage(path(L"bad.stg"), NULL, RW_EX, NULL, 0, &stg), STG_E_DOCFILECORRUPT);
    DAMAGE(1024 + 116, 2);                               /* the mini stream starts in the mini FAT's sector */
    CHECK_HR(StgOpenStorage((write_file(path(L"bad.stg"), b, sizeof b), path(L"bad.stg")), NULL, RW_EX, NULL, 0, &stg), STG_E_DOCFILECORRUPT);
    DAMAGE(1024 + 120, 0x40000000);                      /* a mini stream larger than the file */
    CHECK_HR(open_bytes(b, sizeof b, &stg), STG_E_DOCFILECORRUPT);
    /* truncated */
    CHECK_HR(open_bytes(ref_file, 512, &stg), STG_E_DOCFILECORRUPT);
    CHECK_HR(open_bytes(ref_file, 100, &stg), STG_E_FILEALREADYEXISTS);
    /* every single-byte change of the metadata: opens or fails, never crashes or hangs */
    for (int off = 0; off < 2048; off++) {
        if (off >= 0x4C + 4 && off < 512) continue;
        memcpy(b, ref_file, sizeof b);
        b[off] ^= 0xFF;
        if (open_bytes(b, sizeof b, &stg) == S_OK && stg) {
            IEnumSTATSTG *e = NULL; STATSTG st; ULONG n;
            if (IStorage_EnumElements(stg, 0, NULL, 0, &e) == S_OK) {
                while (IEnumSTATSTG_Next(e, 1, &st, &n) == S_OK) {
                    if (st.type == STGTY_STREAM) stream_is(stg, st.pwcsName, b, 0);
                    CoTaskMemFree(st.pwcsName);
                }
                IEnumSTATSTG_Release(e);
            }
            IStorage_Release(stg);
        }
    }
}


/* ------------------------------------------------------------------ property sets */

static void test_fmtid_names(void)
{
    WCHAR name[32];
    FMTID f;
    static const WCHAR iidname[] = L"\0050jaaaaaaAaaaaadaAaaaaaaaGc";
    CHECK_HR(FmtIdToPropStgName(NULL, name), E_INVALIDARG);
    CHECK_HR(FmtIdToPropStgName(&FMTID_SummaryInformation, NULL), E_INVALIDARG);
    CHECK_HR(FmtIdToPropStgName(&FMTID_SummaryInformation, name), S_OK);
    CHECK(!lstrcmpW(name, L"\005SummaryInformation"));
    CHECK_HR(FmtIdToPropStgName(&FMTID_UserDefinedProperties, name), S_OK);
    CHECK(!lstrcmpW(name, L"\005DocumentSummaryInformation"));
    CHECK_HR(FmtIdToPropStgName(&IID_IPropertySetStorage, name), S_OK);
    CHECK(!lstrcmpW(name, iidname));
    CHECK_HR(PropStgNameToFmtId(NULL, NULL), E_INVALIDARG);
    CHECK_HR(PropStgNameToFmtId(NULL, &f), STG_E_INVALIDNAME);
    CHECK_HR(PropStgNameToFmtId((LPOLESTR)iidname, NULL), E_INVALIDARG);
    CHECK_HR(PropStgNameToFmtId((LPOLESTR)iidname, &f), S_OK);
    CHECK(IsEqualGUID(&f, &IID_IPropertySetStorage));
    CHECK_HR(PropStgNameToFmtId(L"\005DOCUMENTSUMMARYINFORMATION", &f), S_OK);
    CHECK(IsEqualGUID(&f, &FMTID_DocSummaryInformation));
    memset(&f, 0xcc, sizeof f);
    CHECK_HR(PropStgNameToFmtId(L"\005SummaryInfo", &f), S_OK);   /* recorded on Windows 11 26100, with GUID_NULL */
    CHECK(IsEqualGUID(&f, &GUID_NULL));
    memset(&f, 0xcc, sizeof f);
    CHECK_HR(PropStgNameToFmtId(L"\0050jaaaaaaAaaaaadaAaaaaa!aGc", &f), S_OK);   /* recorded on Windows 11 26100, with GUID_NULL */
    CHECK(IsEqualGUID(&f, &GUID_NULL));
}

static void test_propsets(void)
{
    IStorage *stg = NULL;
    IPropertySetStorage *pss = NULL;
    IPropertyStorage *ps = NULL;
    PROPSPEC spec[8];
    PROPVARIANT v[8], r[8];
    WCHAR *f = path(L"props.stg");
    HRESULT hr;

    CHECK_HR(StgCreateDocfile(f, STGM_CREATE | RW_EX, 0, &stg), S_OK);
    if (!stg) return;
    CHECK_HR(StgCreatePropSetStg(stg, 1, &pss), S_OK);                                  /* Windows 11, storage:1105 */
    CHECK(pss != NULL);
    if (pss) { IPropertySetStorage_Release(pss); pss = NULL; }
    CHECK_HR(StgCreatePropSetStg(stg, 0, &pss), S_OK);
    if (!pss) { IStorage_Release(stg); return; }
    /* the tear-off answers for the storage */
    IStorage *back = NULL;
    CHECK_HR(IPropertySetStorage_QueryInterface(pss, &IID_IStorage, (void **)&back), S_OK);
    CHECK(back == stg);
    if (back) IStorage_Release(back);
    CHECK_HR(IPropertySetStorage_Create(pss, &FMTID_SummaryInformation, NULL, PROPSETFLAG_ANSI, STGM_READWRITE, &ps), STG_E_INVALIDFLAG);
    CHECK_HR(IPropertySetStorage_Create(pss, &FMTID_SummaryInformation, NULL, PROPSETFLAG_ANSI, RW_EX, NULL), E_INVALIDARG);
    CHECK_HR(IPropertySetStorage_Open(pss, &FMTID_SummaryInformation, STGM_READ | STGM_SHARE_EXCLUSIVE, &ps), STG_E_FILENOTFOUND);
    CHECK_HR(IPropertySetStorage_Create(pss, &FMTID_SummaryInformation, &IID_IStorage, PROPSETFLAG_ANSI, RW_EX, &ps), S_OK);
    if (!ps) { IPropertySetStorage_Release(pss); IStorage_Release(stg); return; }

    /* argument checks (Windows) */
    CHECK_HR(IPropertyStorage_WriteMultiple(ps, 0, NULL, NULL, 0), S_OK);
    CHECK_HR(IPropertyStorage_WriteMultiple(ps, 1, NULL, NULL, 0), E_INVALIDARG);
    CHECK_HR(IPropertyStorage_ReadMultiple(ps, 0, NULL, NULL), S_FALSE);
    CHECK_HR(IPropertyStorage_ReadMultiple(ps, 1, NULL, NULL), E_INVALIDARG);
    CHECK_HR(IPropertyStorage_DeleteMultiple(ps, 0, NULL), S_OK);
    CHECK_HR(IPropertyStorage_DeleteMultiple(ps, 1, NULL), E_INVALIDARG);
    memset(v, 0, sizeof v);
    spec[0].ulKind = PRSPEC_PROPID; spec[0].propid = PID_DICTIONARY;
    v[0].vt = VT_I4; v[0].lVal = 1;
    CHECK_HR(IPropertyStorage_WriteMultiple(ps, 1, spec, v, 0), STG_E_INVALIDPARAMETER);
    spec[0].propid = PID_BEHAVIOR;
    CHECK_HR(IPropertyStorage_WriteMultiple(ps, 1, spec, v, 0), STG_E_INVALIDPARAMETER);
    spec[0].ulKind = PRSPEC_LPWSTR; spec[0].lpwstr = (LPOLESTR)L"name";
    CHECK_HR(IPropertyStorage_WriteMultiple(ps, 1, spec, v, PID_DICTIONARY), STG_E_INVALIDPARAMETER);
    spec[0].ulKind = PRSPEC_PROPID; spec[0].propid = PID_CODEPAGE;
    CHECK_HR(IPropertyStorage_DeleteMultiple(ps, 1, spec), S_OK);   /* Win11 26100: deleting the codepage succeeds */

    /* the common summary properties */
    FILETIME ft = { 0x89ABCDEF, 0x01D80000 };
    spec[0].ulKind = PRSPEC_PROPID; spec[0].propid = PIDSI_TITLE;  v[0].vt = VT_LPSTR; v[0].pszVal = (LPSTR)"A Title";
    spec[1].ulKind = PRSPEC_PROPID; spec[1].propid = PIDSI_PAGECOUNT; v[1].vt = VT_I4; v[1].lVal = 42;
    spec[2].ulKind = PRSPEC_PROPID; spec[2].propid = PIDSI_LASTSAVE_DTM; v[2].vt = VT_FILETIME; v[2].filetime = ft;
    spec[3].ulKind = PRSPEC_PROPID; spec[3].propid = PIDSI_AUTHOR; v[3].vt = VT_LPWSTR; v[3].pwszVal = (LPWSTR)L"Wide Author";
    CHECK_HR(IPropertyStorage_WriteMultiple(ps, 4, spec, v, PID_FIRST_USABLE), S_OK);
    /* the code page can only change while the set is empty */
    spec[4].ulKind = PRSPEC_PROPID; spec[4].propid = PID_CODEPAGE; v[4].vt = VT_I2; v[4].iVal = 1200;
    CHECK_HR(IPropertyStorage_WriteMultiple(ps, 1, spec + 4, v + 4, 0), STG_E_INVALIDPARAMETER);
    CHECK_HR(IPropertyStorage_Commit(ps, STGC_DEFAULT), S_OK);
    CHECK(IPropertyStorage_Release(ps) == 0);
    IPropertySetStorage_Release(pss);
    IStorage_Release(stg);

    /* the stream as Windows writes it */
    CHECK_HR(StgOpenStorage(f, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg), S_OK);
    if (!stg) return;
    IStream *stm = NULL;
    BYTE hdr[64]; ULONG got = 0;
    CHECK_HR(IStorage_OpenStream(stg, L"\005SummaryInformation", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm), S_OK);
    if (stm) {
        IStream_Read(stm, hdr, sizeof hdr, &got);
        CHECK(got == 64 && hdr[0] == 0xFE && hdr[1] == 0xFF && hdr[24] == 1 && !memcmp(hdr + 28, &FMTID_SummaryInformation, 16));
        CHECK(!memcmp(hdr + 8, &IID_IStorage, 16) && *(DWORD *)(hdr + 44) == 48);
        IStream_Release(stm);
    }
    CHECK_HR(StgCreatePropSetStg(stg, 0, &pss), S_OK);
    CHECK_HR(IPropertySetStorage_Open(pss, &FMTID_SummaryInformation, STGM_READ | STGM_SHARE_DENY_WRITE, &ps), STG_E_INVALIDFLAG);
    CHECK_HR(IPropertySetStorage_Open(pss, &FMTID_SummaryInformation, STGM_READ | STGM_SHARE_EXCLUSIVE, &ps), S_OK);
    if (ps) {
        spec[4].propid = PID_CODEPAGE;
        spec[5].ulKind = PRSPEC_PROPID; spec[5].propid = 77;   /* absent */
        memset(r, 0x55, sizeof r);
        CHECK_HR(IPropertyStorage_ReadMultiple(ps, 6, spec, r), S_OK);
        CHECK(r[0].vt == VT_LPSTR && !strcmp(r[0].pszVal, "A Title"));
        CHECK(r[1].vt == VT_I4 && r[1].lVal == 42);
        CHECK(r[2].vt == VT_FILETIME && r[2].filetime.dwLowDateTime == ft.dwLowDateTime && r[2].filetime.dwHighDateTime == ft.dwHighDateTime);
        CHECK(r[3].vt == VT_LPWSTR && !lstrcmpW(r[3].pwszVal, L"Wide Author"));
        CHECK(r[4].vt == VT_I2 && (UINT)(USHORT)r[4].iVal == GetACP());
        CHECK(r[5].vt == VT_EMPTY);
        FreePropVariantArray(6, r);
        CHECK(r[0].vt == VT_EMPTY);
        STATPROPSETSTG st;
        CHECK_HR(IPropertyStorage_Stat(ps, &st), S_OK);
        CHECK(IsEqualGUID(&st.fmtid, &FMTID_SummaryInformation) && IsEqualGUID(&st.clsid, &IID_IStorage) && (st.grfFlags & PROPSETFLAG_ANSI));
        CHECK_HR(IPropertyStorage_WriteMultiple(ps, 1, spec, v, 2), STG_E_ACCESSDENIED);
        IEnumSTATPROPSTG *e = NULL;
        STATPROPSTG sp[8]; ULONG n = 0;
        CHECK_HR(IPropertyStorage_Enum(ps, &e), S_OK);
        if (e) {
            CHECK_HR(IEnumSTATPROPSTG_Next(e, 8, sp, &n), S_FALSE);
            CHECK(n == 4 && sp[0].propid == PIDSI_TITLE && sp[0].vt == VT_LPSTR && !sp[0].lpwstrName && sp[3].propid == PIDSI_PAGECOUNT);
            IEnumSTATPROPSTG_Release(e);
        }
        IPropertyStorage_Release(ps);
    }
    IPropertySetStorage_Release(pss);
    IStorage_Release(stg);

    /* Unicode set: names, vectors, the other types; DocumentSummary and UserDefined share a stream */
    CHECK_HR(StgOpenStorage(f, NULL, RW_EX, NULL, 0, &stg), S_OK);
    if (!stg) return;
    CHECK_HR(IStorage_QueryInterface(stg, &IID_IPropertySetStorage, (void **)&pss), S_OK);
    if (!pss) { IStorage_Release(stg); return; }
    CHECK_HR(IPropertySetStorage_Create(pss, &FMTID_SummaryInformation, NULL, 0, RW_EX, &ps), STG_E_FILEALREADYEXISTS);
    CHECK_HR(IPropertySetStorage_Create(pss, &FMTID_DocSummaryInformation, NULL, 0, RW_EX, &ps), S_OK);
    if (ps) {
        LPSTR parts[] = { (LPSTR)"Sheet1", (LPSTR)"Sheet2" };
        PROPVARIANT pairs[2];
        memset(pairs, 0, sizeof pairs);
        pairs[0].vt = VT_LPSTR; pairs[0].pszVal = (LPSTR)"Worksheets";
        pairs[1].vt = VT_I4; pairs[1].lVal = 2;
        memset(v, 0, sizeof v);
        spec[0].ulKind = PRSPEC_PROPID; spec[0].propid = PIDDSI_DOCPARTS; v[0].vt = VT_VECTOR | VT_LPSTR; v[0].calpstr.cElems = 2; v[0].calpstr.pElems = parts;
        spec[1].ulKind = PRSPEC_PROPID; spec[1].propid = PIDDSI_HEADINGPAIR; v[1].vt = VT_VECTOR | VT_VARIANT; v[1].capropvar.cElems = 2; v[1].capropvar.pElems = pairs;
        spec[2].ulKind = PRSPEC_PROPID; spec[2].propid = PIDDSI_SCALE; v[2].vt = VT_BOOL; v[2].boolVal = VARIANT_TRUE;
        CHECK_HR(IPropertyStorage_WriteMultiple(ps, 3, spec, v, 2), S_OK);
        IPropertyStorage_Release(ps);
    }
    /* PROPSETFLAG_UNBUFFERED is StgCreatePropStg's only (Win11 26100) */
    CHECK_HR(IPropertySetStorage_Create(pss, &FMTID_UserDefinedProperties, NULL, PROPSETFLAG_UNBUFFERED, RW_EX, &ps), STG_E_INVALIDFLAG);
    CHECK_HR(IPropertySetStorage_Create(pss, &FMTID_UserDefinedProperties, NULL, 0, RW_EX, &ps), S_OK);
    if (ps) {
        static BYTE blob[] = { 1, 2, 3, 4, 5 };
        static BYTE bytes[] = { 9, 8, 7 };
        GUID g = IID_IStream;
        memset(v, 0, sizeof v);
        spec[0].ulKind = PRSPEC_LPWSTR; spec[0].lpwstr = (LPOLESTR)L"Client";    v[0].vt = VT_LPSTR; v[0].pszVal = (LPSTR)"Contoso";
        spec[1].ulKind = PRSPEC_LPWSTR; spec[1].lpwstr = (LPOLESTR)L"Ratio";     v[1].vt = VT_R8; v[1].dblVal = 2.5;
        spec[2].ulKind = PRSPEC_LPWSTR; spec[2].lpwstr = (LPOLESTR)L"Data";      v[2].vt = VT_BLOB; v[2].blob.cbSize = 5; v[2].blob.pBlobData = blob;
        spec[3].ulKind = PRSPEC_LPWSTR; spec[3].lpwstr = (LPOLESTR)L"Id";        v[3].vt = VT_CLSID; v[3].puuid = &g;
        spec[4].ulKind = PRSPEC_LPWSTR; spec[4].lpwstr = (LPOLESTR)L"Bytes";     v[4].vt = VT_VECTOR | VT_UI1; v[4].caub.cElems = 3; v[4].caub.pElems = bytes;
        spec[5].ulKind = PRSPEC_LPWSTR; spec[5].lpwstr = (LPOLESTR)L"Big";       v[5].vt = VT_I8; v[5].hVal.QuadPart = -5;
        spec[6].ulKind = PRSPEC_LPWSTR; spec[6].lpwstr = (LPOLESTR)L"Obj";       v[6].vt = VT_UNKNOWN; v[6].punkVal = NULL;
        CHECK_HR(IPropertyStorage_WriteMultiple(ps, 7, spec, v, 1), STG_E_INVALIDPARAMETER);   /* propidNameFirst < 2 */
        CHECK_HR(IPropertyStorage_WriteMultiple(ps, 1, spec + 6, v + 6, 2), STG_E_INVALIDPARAMETER);   /* VT_UNKNOWN in a simple set */
        CHECK_HR(IPropertyStorage_WriteMultiple(ps, 6, spec, v, 100), S_OK);
        PROPID ids[2] = { 100, 105 };
        LPOLESTR names[2] = { NULL, NULL };
        CHECK_HR(IPropertyStorage_ReadPropertyNames(ps, 2, ids, names), S_OK);
        CHECK(names[0] && !lstrcmpW(names[0], L"Client") && names[1] && !lstrcmpW(names[1], L"Big"));
        CoTaskMemFree(names[0]); CoTaskMemFree(names[1]);
        ids[0] = 999;
        CHECK_HR(IPropertyStorage_ReadPropertyNames(ps, 1, ids, names), S_FALSE);
        CHECK(names[0] == NULL);
        IPropertyStorage_Release(ps);
    }
    IPropertySetStorage_Release(pss);
    IStorage_Release(stg);

    CHECK_HR(StgOpenStorage(f, NULL, RW_EX, NULL, 0, &stg), S_OK);
    if (!stg) return;
    CHECK_HR(StgCreatePropSetStg(stg, 0, &pss), S_OK);
    CHECK_HR(IPropertySetStorage_Open(pss, &FMTID_DocSummaryInformation, RW_EX, &ps), S_OK);
    if (ps) {
        spec[0].ulKind = PRSPEC_PROPID; spec[0].propid = PIDDSI_DOCPARTS;
        spec[1].ulKind = PRSPEC_PROPID; spec[1].propid = PIDDSI_HEADINGPAIR;
        spec[2].ulKind = PRSPEC_PROPID; spec[2].propid = PIDDSI_SCALE;
        CHECK_HR(IPropertyStorage_ReadMultiple(ps, 3, spec, r), S_OK);
        CHECK(r[0].vt == (VT_VECTOR | VT_LPSTR) && r[0].calpstr.cElems == 2 && !strcmp(r[0].calpstr.pElems[1], "Sheet2"));
        CHECK(r[1].vt == (VT_VECTOR | VT_VARIANT) && r[1].capropvar.cElems == 2 && r[1].capropvar.pElems[0].vt == VT_LPSTR &&
              !strcmp(r[1].capropvar.pElems[0].pszVal, "Worksheets") && r[1].capropvar.pElems[1].lVal == 2);
        CHECK(r[2].vt == VT_BOOL && r[2].boolVal == VARIANT_TRUE);
        PROPVARIANT copy;
        CHECK_HR(PropVariantCopy(&copy, &r[1]), S_OK);
        CHECK(copy.capropvar.pElems != r[1].capropvar.pElems && !strcmp(copy.capropvar.pElems[0].pszVal, "Worksheets"));
        PropVariantClear(&copy);
        FreePropVariantArray(3, r);
        IPropertyStorage_Release(ps);
    }
    CHECK_HR(IPropertySetStorage_Open(pss, &FMTID_UserDefinedProperties, RW_EX, &ps), S_OK);
    if (ps) {
        spec[0].ulKind = PRSPEC_LPWSTR; spec[0].lpwstr = (LPOLESTR)L"CLIENT";   /* names are case-insensitive */
        spec[1].ulKind = PRSPEC_LPWSTR; spec[1].lpwstr = (LPOLESTR)L"Ratio";
        spec[2].ulKind = PRSPEC_LPWSTR; spec[2].lpwstr = (LPOLESTR)L"Data";
        spec[3].ulKind = PRSPEC_LPWSTR; spec[3].lpwstr = (LPOLESTR)L"Id";
        spec[4].ulKind = PRSPEC_LPWSTR; spec[4].lpwstr = (LPOLESTR)L"Bytes";
        spec[5].ulKind = PRSPEC_LPWSTR; spec[5].lpwstr = (LPOLESTR)L"Big";
        CHECK_HR(IPropertyStorage_ReadMultiple(ps, 6, spec, r), S_OK);
        CHECK(r[0].vt == VT_LPSTR && !strcmp(r[0].pszVal, "Contoso"));
        CHECK(r[1].vt == VT_R8 && r[1].dblVal == 2.5);
        CHECK(r[2].vt == VT_BLOB && r[2].blob.cbSize == 5 && r[2].blob.pBlobData[4] == 5);
        CHECK(r[3].vt == VT_CLSID && IsEqualGUID(r[3].puuid, &IID_IStream));
        CHECK(r[4].vt == (VT_VECTOR | VT_UI1) && r[4].caub.cElems == 3 && r[4].caub.pElems[2] == 7);
        CHECK(r[5].vt == VT_I8 && r[5].hVal.QuadPart == -5);
        FreePropVariantArray(6, r);
        /* DeleteMultiple keeps the name */
        CHECK_HR(IPropertyStorage_DeleteMultiple(ps, 1, spec + 1), S_OK);
        CHECK_HR(IPropertyStorage_ReadMultiple(ps, 1, spec + 1, r), S_FALSE);
        CHECK_HR(IPropertyStorage_Revert(ps), S_OK);   /* opened buffered: Revert brings it back */
        CHECK_HR(IPropertyStorage_ReadMultiple(ps, 1, spec + 1, r), S_OK);
        CHECK(r[0].vt == VT_R8);
        IPropertyStorage_Release(ps);
    }
    /* Enum: the three sets */
    IEnumSTATPROPSETSTG *se = NULL;
    CHECK_HR(IPropertySetStorage_Enum(pss, NULL), E_INVALIDARG);
    CHECK_HR(IPropertySetStorage_Enum(pss, &se), S_OK);
    if (se) {
        STATPROPSETSTG st[4]; ULONG n = 0;
        hr = IEnumSTATPROPSETSTG_Next(se, 4, st, &n);
        CHECK(hr == S_FALSE && n == 2);
        int seen = 0;
        for (ULONG i = 0; i < n; i++) {
            if (IsEqualGUID(&st[i].fmtid, &FMTID_SummaryInformation)) seen |= 1;
            if (IsEqualGUID(&st[i].fmtid, &FMTID_DocSummaryInformation)) seen |= 2;
            if (IsEqualGUID(&st[i].fmtid, &FMTID_UserDefinedProperties)) seen |= 4;
        }
        CHECK(seen == 3);
        IEnumSTATPROPSETSTG_Release(se);
    }
    /* deleting the user-defined set keeps the document summary */
    CHECK_HR(IPropertySetStorage_Delete(pss, &FMTID_UserDefinedProperties), S_OK);
    CHECK_HR(IPropertySetStorage_Open(pss, &FMTID_UserDefinedProperties, RW_EX, &ps), STG_E_FILENOTFOUND);
    CHECK_HR(IPropertySetStorage_Open(pss, &FMTID_DocSummaryInformation, RW_EX, &ps), S_OK);
    if (ps) IPropertyStorage_Release(ps);
    CHECK_HR(IPropertySetStorage_Delete(pss, &FMTID_SummaryInformation), S_OK);
    CHECK_HR(IPropertySetStorage_Delete(pss, &FMTID_SummaryInformation), STG_E_FILENOTFOUND);
    /* a non-simple set: a storage with CONTENTS */
    CHECK_HR(IPropertySetStorage_Create(pss, &IID_IPropertySetStorage, NULL, PROPSETFLAG_NONSIMPLE, RW_EX, &ps), S_OK);
    if (ps) {
        spec[0].ulKind = PRSPEC_PROPID; spec[0].propid = 2; v[0].vt = VT_UI4; v[0].ulVal = 7;
        CHECK_HR(IPropertyStorage_WriteMultiple(ps, 1, spec, v, 2), S_OK);
        CHECK_HR(IPropertyStorage_Commit(ps, 0), S_OK);
        IPropertyStorage_Release(ps);
    }
    IStorage *sub = NULL;
    CHECK_HR(IStorage_OpenStorage(stg, L"\0050jaaaaaaAaaaaadaAaaaaaaaGc", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &sub), S_OK);
    if (sub) { CHECK_HR(IStorage_OpenStream(sub, L"CONTENTS", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm), S_OK); if (stm) IStream_Release(stm); IStorage_Release(sub); }
    CHECK_HR(IPropertySetStorage_Open(pss, &IID_IPropertySetStorage, RW_EX, &ps), S_OK);
    if (ps) {
        CHECK_HR(IPropertyStorage_ReadMultiple(ps, 1, spec, r), S_OK);
        CHECK(r[0].vt == VT_UI4 && r[0].ulVal == 7);
        IPropertyStorage_Release(ps);
    }
    IPropertySetStorage_Release(pss);
    IStorage_Release(stg);

    /* StgCreatePropStg / StgOpenPropStg on a stream; a damaged set */
    IStream *ms = NULL;
    CHECK_HR(CreateStreamOnHGlobal(NULL, TRUE, &ms), S_OK);
    if (ms) {
        CHECK_HR(StgCreatePropStg((IUnknown *)ms, &FMTID_SummaryInformation, NULL, 0, 1, &ps), STG_E_INVALIDPARAMETER);
        CHECK_HR(StgCreatePropStg((IUnknown *)ms, &FMTID_SummaryInformation, NULL, 0, 0, &ps), S_OK);
        if (ps) {
            spec[0].ulKind = PRSPEC_PROPID; spec[0].propid = PIDSI_SUBJECT; v[0].vt = VT_BSTR; v[0].bstrVal = SysAllocString(L"bstr value");
            CHECK_HR(IPropertyStorage_WriteMultiple(ps, 1, spec, v, 2), S_OK);
            SysFreeString(v[0].bstrVal);
            CHECK_HR(IPropertyStorage_Commit(ps, 0), S_OK);
            IPropertyStorage_Release(ps);
        }
        CHECK_HR(StgOpenPropStg((IUnknown *)ms, &FMTID_SummaryInformation, 0, 0, &ps), S_OK);
        if (ps) {
            CHECK_HR(IPropertyStorage_ReadMultiple(ps, 1, spec, r), S_OK);
            CHECK(r[0].vt == VT_BSTR && !lstrcmpW(r[0].bstrVal, L"bstr value") && SysStringLen(r[0].bstrVal) == 10);
            PropVariantClear(&r[0]);
            IPropertyStorage_Release(ps);
        }
        CHECK_HR(StgOpenPropStg((IUnknown *)ms, &FMTID_DocSummaryInformation, 0, 0, &ps), STG_E_FILENOTFOUND);
        /* damage every byte of the header and section in turn: an error or a set, never a crash */
        STATSTG st; IStream_Stat(ms, &st, STATFLAG_NONAME);
        BYTE orig[512]; ULONG n = 0; LARGE_INTEGER z; z.QuadPart = 0; ULARGE_INTEGER zz;
        IStream_Seek(ms, z, STREAM_SEEK_SET, NULL);
        IStream_Read(ms, orig, sizeof orig, &n);
        for (ULONG i = 0; i < n; i++) {
            BYTE b[512]; memcpy(b, orig, n); b[i] ^= 0xFF;
            IStream_Seek(ms, z, STREAM_SEEK_SET, NULL); IStream_Write(ms, b, n, NULL);
            if (StgOpenPropStg((IUnknown *)ms, &FMTID_SummaryInformation, 0, 0, &ps) == S_OK) {
                if (IPropertyStorage_ReadMultiple(ps, 1, spec, r) == S_OK) PropVariantClear(&r[0]);
                IPropertyStorage_Release(ps);
            }
        }
        zz.QuadPart = 0; (void)zz;
        IStream_Release(ms);
    }
}

/* a share violation across processes: a child opens the file this process holds exclusively */
static int child_share(const WCHAR *f)
{
    IStorage *stg = NULL;
    HRESULT hr = StgOpenStorage(f, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg);
    if (stg) IStorage_Release(stg);
    return hr == STG_E_SHAREVIOLATION ? 0 : 1;
}
static void test_share_process(void)
{
    IStorage *stg = NULL;
    WCHAR *f = path(L"share.stg"), cmd[2 * MAX_PATH], exe[MAX_PATH];
    CHECK_HR(StgCreateDocfile(f, STGM_CREATE | RW_EX, 0, &stg), S_OK);
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    wsprintfW(cmd, L"\"%s\" share \"%s\"", exe, f);
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi;
    DWORD code = 99;
    if (CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 20000);
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    CHECK(code == 0);
    if (stg) IStorage_Release(stg);
}

/* ------------------------------------------------------------------ OLE persistence and monikers */

/* a test document class: IPersistStorage (stream "Data" holds a DWORD), IPersistFile (records the
   path), IOleItemContainer (GetObject answers with the document itself and records the item) */
static const CLSID CLSID_TestDoc = { 0x7a1d0c11, 0x2b3c, 0x4d5e, { 0x8f, 0x90, 0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6 } };
typedef struct TestDoc {
    IPersistStorage ps;
    IPersistFile pf;
    IOleItemContainer ic;
    LONG refs;
    DWORD value;
    int init_new, loads, file_loads;
    WCHAR file[MAX_PATH], item[64];
} TestDoc;
static const CLSID CLSID_ItemMoniker_ = { 0x00000304, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const CLSID CLSID_FileMoniker_ = { 0x00000303, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static TestDoc *last_doc;
#define DOC_PS(i) ((TestDoc *)(i))
#define DOC_PF(i) ((TestDoc *)((char *)(i) - offsetof(TestDoc, pf)))
#define DOC_IC(i) ((TestDoc *)((char *)(i) - offsetof(TestDoc, ic)))
static HRESULT doc_qi(TestDoc *d, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IPersistStorage) || IsEqualGUID(iid, &IID_IPersist)) *out = &d->ps;
    else if (IsEqualGUID(iid, &IID_IPersistFile)) *out = &d->pf;
    else if (IsEqualGUID(iid, &IID_IOleItemContainer) || IsEqualGUID(iid, &IID_IOleContainer) || IsEqualGUID(iid, &IID_IParseDisplayName)) *out = &d->ic;
    else { *out = NULL; return E_NOINTERFACE; }
    InterlockedIncrement(&d->refs);
    return S_OK;
}
static ULONG doc_release(TestDoc *d) { LONG r = InterlockedDecrement(&d->refs); if (!r) { if (last_doc == d) last_doc = NULL; HeapFree(GetProcessHeap(), 0, d); } return r; }
static HRESULT WINAPI ps_qi(IPersistStorage *i, REFIID iid, void **out) { return doc_qi(DOC_PS(i), iid, out); }
static ULONG WINAPI ps_addref(IPersistStorage *i) { return InterlockedIncrement(&DOC_PS(i)->refs); }
static ULONG WINAPI ps_release(IPersistStorage *i) { return doc_release(DOC_PS(i)); }
static HRESULT WINAPI ps_classid(IPersistStorage *i, CLSID *c) { (void)i; *c = CLSID_TestDoc; return S_OK; }
static HRESULT WINAPI ps_dirty(IPersistStorage *i) { (void)i; return S_FALSE; }
static HRESULT WINAPI ps_initnew(IPersistStorage *i, IStorage *s) { (void)s; DOC_PS(i)->init_new++; return S_OK; }
static HRESULT WINAPI ps_load(IPersistStorage *i, IStorage *s)
{
    IStream *stm;
    HRESULT hr = IStorage_OpenStream(s, L"Data", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm);
    if (FAILED(hr)) return hr;
    hr = IStream_Read(stm, &DOC_PS(i)->value, 4, NULL);
    IStream_Release(stm);
    DOC_PS(i)->loads++;
    return hr;
}
static HRESULT WINAPI ps_save(IPersistStorage *i, IStorage *s, BOOL same)
{
    IStream *stm;
    (void)same;
    HRESULT hr = IStorage_CreateStream(s, L"Data", STGM_CREATE | RW_EX, 0, 0, &stm);
    if (FAILED(hr)) return hr;
    hr = IStream_Write(stm, &DOC_PS(i)->value, 4, NULL);
    IStream_Release(stm);
    return hr;
}
static HRESULT WINAPI ps_completed(IPersistStorage *i, IStorage *s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI ps_handsoff(IPersistStorage *i) { (void)i; return S_OK; }
static IPersistStorageVtbl ps_vt = { ps_qi, ps_addref, ps_release, ps_classid, ps_dirty, ps_initnew, ps_load, ps_save, ps_completed, ps_handsoff };
static HRESULT WINAPI pf_qi(IPersistFile *i, REFIID iid, void **out) { return doc_qi(DOC_PF(i), iid, out); }
static ULONG WINAPI pf_addref(IPersistFile *i) { return InterlockedIncrement(&DOC_PF(i)->refs); }
static ULONG WINAPI pf_release(IPersistFile *i) { return doc_release(DOC_PF(i)); }
static HRESULT WINAPI pf_classid(IPersistFile *i, CLSID *c) { (void)i; *c = CLSID_TestDoc; return S_OK; }
static HRESULT WINAPI pf_dirty(IPersistFile *i) { (void)i; return S_FALSE; }
static HRESULT WINAPI pf_load(IPersistFile *i, LPCOLESTR name, DWORD mode)
{
    (void)mode;
    lstrcpynW(DOC_PF(i)->file, name, MAX_PATH);
    DOC_PF(i)->file_loads++;
    return S_OK;
}
static HRESULT WINAPI pf_save(IPersistFile *i, LPCOLESTR n, BOOL r) { (void)i; (void)n; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI pf_completed(IPersistFile *i, LPCOLESTR n) { (void)i; (void)n; return S_OK; }
static HRESULT WINAPI pf_curfile(IPersistFile *i, LPOLESTR *n) { (void)i; *n = NULL; return E_NOTIMPL; }
static IPersistFileVtbl pf_vt = { pf_qi, pf_addref, pf_release, pf_classid, pf_dirty, pf_load, pf_save, pf_completed, pf_curfile };
static HRESULT WINAPI ic_qi(IOleItemContainer *i, REFIID iid, void **out) { return doc_qi(DOC_IC(i), iid, out); }
static ULONG WINAPI ic_addref(IOleItemContainer *i) { return InterlockedIncrement(&DOC_IC(i)->refs); }
static ULONG WINAPI ic_release(IOleItemContainer *i) { return doc_release(DOC_IC(i)); }
static HRESULT WINAPI ic_parse(IOleItemContainer *i, IBindCtx *bc, LPOLESTR n, ULONG *e, IMoniker **m) { (void)i; (void)bc; (void)n; *e = 0; *m = NULL; return MK_E_SYNTAX; }
static HRESULT WINAPI ic_enum(IOleItemContainer *i, DWORD f, IEnumUnknown **e) { (void)i; (void)f; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI ic_lock(IOleItemContainer *i, BOOL l) { (void)i; (void)l; return S_OK; }
static HRESULT WINAPI ic_getobject(IOleItemContainer *i, LPOLESTR item, DWORD speed, IBindCtx *bc, REFIID iid, void **out)
{
    (void)speed; (void)bc;
    if (!lstrcmpiW(item, L"missing")) { *out = NULL; return MK_E_NOOBJECT; }
    lstrcpynW(DOC_IC(i)->item, item, 64);
    return doc_qi(DOC_IC(i), iid, out);
}
static HRESULT WINAPI ic_getstorage(IOleItemContainer *i, LPOLESTR item, IBindCtx *bc, REFIID iid, void **out) { (void)i; (void)item; (void)bc; (void)iid; *out = NULL; return MK_E_NOSTORAGE; }
static HRESULT WINAPI ic_running(IOleItemContainer *i, LPOLESTR item) { (void)i; return lstrcmpiW(item, L"missing") ? S_OK : S_FALSE; }
static IOleItemContainerVtbl ic_vt = { ic_qi, ic_addref, ic_release, ic_parse, ic_enum, ic_lock, ic_getobject, ic_getstorage, ic_running };
static TestDoc *new_doc(void)
{
    TestDoc *d = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof *d);
    d->ps.lpVtbl = &ps_vt; d->pf.lpVtbl = &pf_vt; d->ic.lpVtbl = &ic_vt;
    d->refs = 1;
    return d;
}
static HRESULT WINAPI cf_qi(IClassFactory *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IClassFactory)) { *out = i; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cf_addref(IClassFactory *i) { (void)i; return 2; }
static ULONG WINAPI cf_release(IClassFactory *i) { (void)i; return 1; }
static HRESULT WINAPI cf_create(IClassFactory *i, IUnknown *outer, REFIID iid, void **out)
{
    (void)i;
    if (outer) return CLASS_E_NOAGGREGATION;
    TestDoc *d = new_doc();
    HRESULT hr = doc_qi(d, iid, out);
    last_doc = d;
    doc_release(d);
    return hr;
}
static HRESULT WINAPI cf_lock(IClassFactory *i, BOOL l) { (void)i; (void)l; return S_OK; }
static IClassFactoryVtbl cf_vt = { cf_qi, cf_addref, cf_release, cf_create, cf_lock };
static IClassFactory doc_factory = { &cf_vt };

static void test_ole_persist(void)
{
    DWORD cookie = 0;
    IStorage *stg = NULL, *sub = NULL;
    IPersistStorage *ps = NULL;
    WCHAR *f = path(L"ole.stg");
    CHECK_HR(CoRegisterClassObject(&CLSID_TestDoc, (IUnknown *)&doc_factory, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie), S_OK);
    CHECK_HR(StgCreateDocfile(f, STGM_CREATE | RW_EX, 0, &stg), S_OK);
    if (!stg) return;
    CHECK_HR(IStorage_CreateStorage(stg, L"Embedding 1", RW_EX, 0, 0, &sub), S_OK);
    if (!sub) { IStorage_Release(stg); return; }

    /* OleCreate: InitNew on the container's storage */
    CHECK_HR(OleCreate(&CLSID_TestDoc, &IID_IPersistStorage, OLERENDER_NONE, NULL, NULL, sub, NULL), E_INVALIDARG);
    CHECK_HR(OleCreate(&CLSID_TestDoc, &IID_IPersistStorage, OLERENDER_NONE, NULL, NULL, NULL, (void **)&ps), E_INVALIDARG);
    CHECK_HR(OleCreate(&CLSID_TestDoc, &IID_IPersistStorage, OLERENDER_FORMAT, NULL, NULL, sub, (void **)&ps), E_INVALIDARG);
    CHECK(ps == NULL);
    CHECK_HR(OleCreate(&IID_IStream, &IID_IPersistStorage, OLERENDER_NONE, NULL, NULL, sub, (void **)&ps), REGDB_E_CLASSNOTREG);
    CHECK_HR(OleCreate(&CLSID_TestDoc, &IID_IPersistStorage, OLERENDER_DRAW, NULL, NULL, sub, (void **)&ps), S_OK);
    if (ps) {
        TestDoc *d = DOC_PS(ps);
        CHECK(d->init_new == 1 && d->loads == 0);
        d->value = 0xC0FFEE;
        CHECK_HR(OleSave(NULL, sub, TRUE), E_INVALIDARG);
        CHECK_HR(OleSave(ps, NULL, TRUE), E_INVALIDARG);
        CHECK_HR(OleSave(ps, sub, TRUE), S_OK);
        IPersistStorage_Release(ps); ps = NULL;
    }
    /* the class is in the storage */
    CLSID c;
    CHECK_HR(ReadClassStg(sub, &c), S_OK);
    CHECK(IsEqualGUID(&c, &CLSID_TestDoc));
    CHECK_HR(IStorage_Commit(sub, 0), S_OK);
    IStorage_Release(sub);
    /* the whole file is a document of the class, too (OleCreateFromFile below) */
    CHECK_HR(OleCreate(&CLSID_TestDoc, &IID_IPersistStorage, OLERENDER_NONE, NULL, NULL, stg, (void **)&ps), S_OK);
    if (ps) { DOC_PS(ps)->value = 0x1234; CHECK_HR(OleSave(ps, stg, TRUE), S_OK); IPersistStorage_Release(ps); ps = NULL; }
    IStorage_Release(stg);

    /* OleLoad from the reopened file */
    CHECK_HR(StgOpenStorage(f, NULL, RW_EX, NULL, 0, &stg), S_OK);
    if (!stg) return;
    CHECK_HR(IStorage_OpenStorage(stg, L"Embedding 1", NULL, RW_EX, NULL, 0, &sub), S_OK);
    if (sub) {
        CHECK_HR(OleLoad(sub, &IID_IPersistStorage, NULL, NULL), E_INVALIDARG);
        CHECK_HR(OleLoad(NULL, &IID_IPersistStorage, NULL, (void **)&ps), E_INVALIDARG);
        CHECK_HR(OleLoad(sub, &IID_IPersistStorage, NULL, (void **)&ps), S_OK);
        if (ps) {
            CHECK(DOC_PS(ps)->loads == 1 && DOC_PS(ps)->init_new == 0 && DOC_PS(ps)->value == 0xC0FFEE);
            IPersistStorage_Release(ps); ps = NULL;
        }
        IStorage_Release(sub);
    }
    /* a storage without a class: nothing to make */
    CHECK_HR(IStorage_CreateStorage(stg, L"empty", RW_EX, 0, 0, &sub), S_OK);
    if (sub) { CHECK_HR(OleLoad(sub, &IID_IPersistStorage, NULL, (void **)&ps), REGDB_E_CLASSNOTREG);   /* Windows 11, storage:1576/1577 */
        CHECK(ps == NULL);
        if (ps) { IPersistStorage_Release(ps); ps = NULL; } IStorage_Release(sub); }
    IStorage_Release(stg);

    /* OleCreateFromFile: a compound file is copied in and loaded; another file goes through IPersistFile */
    IStorage *host = NULL;
    CHECK_HR(StgCreateDocfile(NULL, STGM_CREATE | RW_EX | STGM_DELETEONRELEASE, 0, &host), S_OK);
    if (host) {
        CHECK_HR(OleCreateFromFile(&IID_IStream, f, &IID_IPersistStorage, OLERENDER_NONE, NULL, NULL, host, (void **)&ps), E_INVALIDARG);
        CHECK_HR(OleCreateFromFile(&CLSID_NULL, path(L"nonexistent.stg"), &IID_IPersistStorage, OLERENDER_NONE, NULL, NULL, host, (void **)&ps), MK_E_CANTOPENFILE);
        CHECK_HR(OleCreateFromFile(&CLSID_NULL, f, &IID_IPersistStorage, OLERENDER_NONE, NULL, NULL, host, (void **)&ps), S_OK);
        if (ps) {
            CHECK(DOC_PS(ps)->loads == 1 && DOC_PS(ps)->value == 0x1234);
            IPersistStorage_Release(ps);
        }
        IStorage_Release(host);
    }
    /* GetClassFile */
    CHECK_HR(GetClassFile(f, NULL), E_INVALIDARG);
    CHECK_HR(GetClassFile(f, &c), S_OK);
    CHECK(IsEqualGUID(&c, &CLSID_TestDoc));
    CHECK_HR(GetClassFile(path(L"nonexistent.stg"), &c), MK_E_CANTOPENFILE);
    HANDLE h = CreateFileW(path(L"plain.zzqq"), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CloseHandle(h);
    CHECK_HR(GetClassFile(path(L"plain.zzqq"), &c), MK_E_INVALIDEXTENSION);
    CHECK(IsEqualGUID(&c, &CLSID_NULL));
    /* an extension registered to a ProgID */
    HKEY k;
    if (!RegCreateKeyW(HKEY_CLASSES_ROOT, L".ttdoc", &k)) { RegSetValueW(k, NULL, REG_SZ, L"Titania.TestDoc", sizeof L"Titania.TestDoc"); RegCloseKey(k); }
    if (!RegCreateKeyW(HKEY_CLASSES_ROOT, L"Titania.TestDoc\\CLSID", &k)) { RegSetValueW(k, NULL, REG_SZ, L"{7A1D0C11-2B3C-4D5E-8F90-A1B2C3D4E5F6}", sizeof L"{7A1D0C11-2B3C-4D5E-8F90-A1B2C3D4E5F6}"); RegCloseKey(k); }
    WCHAR *tf = path(L"text.ttdoc");
    h = CreateFileW(tf, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CloseHandle(h);
    CHECK_HR(GetClassFile(tf, &c), S_OK);
    CHECK(IsEqualGUID(&c, &CLSID_TestDoc));
    CHECK_HR(StgCreateDocfile(NULL, STGM_CREATE | RW_EX | STGM_DELETEONRELEASE, 0, &host), S_OK);
    if (host) {
        CHECK_HR(OleCreateFromFile(&CLSID_NULL, tf, &IID_IPersistStorage, OLERENDER_NONE, NULL, NULL, host, (void **)&ps), S_OK);
        if (ps) {
            CHECK(DOC_PS(ps)->init_new == 1 && DOC_PS(ps)->file_loads == 1 && !lstrcmpW(DOC_PS(ps)->file, tf));
            IPersistStorage_Release(ps);
        }
        IStorage_Release(host);
    }
    CoRevokeClassObject(cookie);
}

static void test_monikers(void)
{
    IMoniker *fm = NULL, *im = NULL, *comp = NULL, *anti = NULL, *m = NULL;
    IBindCtx *bc = NULL;
    WCHAR *name = NULL;
    DWORD cookie = 0, k, h1, h2;
    WCHAR *tf = path(L"text.ttdoc");

    CHECK_HR(CreateBindCtx(0, &bc), S_OK);
    if (!bc) return;
    CHECK_HR(CoRegisterClassObject(&CLSID_TestDoc, (IUnknown *)&doc_factory, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie), S_OK);

    CHECK_HR(CreateFileMoniker(tf, NULL), E_INVALIDARG);
    CHECK_HR(CreateItemMoniker(L"!", L"x", NULL), E_INVALIDARG);
    CHECK_HR(CreateFileMoniker(tf, &fm), S_OK);
    CHECK_HR(CreateItemMoniker(L"!", L"Sheet1", &im), S_OK);
    CHECK_HR(CreateAntiMoniker(&anti), S_OK);
    if (!fm || !im || !anti) goto done;

    CHECK_HR(IMoniker_IsSystemMoniker(fm, &k), S_OK); CHECK(k == MKSYS_FILEMONIKER);
    CHECK_HR(IMoniker_IsSystemMoniker(im, &k), S_OK); CHECK(k == MKSYS_ITEMMONIKER);
    CHECK_HR(IMoniker_IsSystemMoniker(anti, &k), S_OK); CHECK(k == MKSYS_ANTIMONIKER);
    CLSID c;
    CHECK_HR(IMoniker_GetClassID(fm, &c), S_OK); CHECK(IsEqualGUID(&c, &CLSID_FileMoniker_));
    CHECK_HR(IMoniker_GetDisplayName(fm, NULL, NULL, &name), E_INVALIDARG);
    CHECK_HR(IMoniker_GetDisplayName(fm, bc, NULL, &name), S_OK);
    CHECK(name && !lstrcmpW(name, tf)); CoTaskMemFree(name);
    CHECK_HR(IMoniker_GetDisplayName(im, bc, NULL, &name), S_OK);
    CHECK(name && !lstrcmpW(name, L"!Sheet1")); CoTaskMemFree(name);

    /* equality and hashes are case-insensitive */
    WCHAR upper[MAX_PATH]; lstrcpyW(upper, tf); CharUpperW(upper);
    CHECK_HR(CreateFileMoniker(upper, &m), S_OK);
    if (m) {
        CHECK_HR(IMoniker_IsEqual(fm, m), S_OK);
        IMoniker_Hash(fm, &h1); IMoniker_Hash(m, &h2); CHECK(h1 == h2);
        CHECK_HR(IMoniker_IsEqual(fm, im), S_FALSE);
        IMoniker_Release(m); m = NULL;
    }

    /* file + item: a generic composite; + anti cancels the item */
    CHECK_HR(CreateGenericComposite(NULL, NULL, &m), S_OK); CHECK(!m);
    CHECK_HR(CreateGenericComposite(fm, NULL, &m), S_OK); CHECK(m == fm); if (m) IMoniker_Release(m);
    CHECK_HR(CreateGenericComposite(fm, im, &comp), S_OK);
    if (!comp) goto done;
    CHECK_HR(IMoniker_IsSystemMoniker(comp, &k), S_OK); CHECK(k == MKSYS_GENERICCOMPOSITE);
    CHECK_HR(IMoniker_GetDisplayName(comp, bc, NULL, &name), S_OK);
    WCHAR want[MAX_PATH + 16]; lstrcpyW(want, tf); lstrcatW(want, L"!Sheet1");
    CHECK(name && !lstrcmpW(name, want)); CoTaskMemFree(name);
    m = NULL;
    CHECK_HR(IMoniker_ComposeWith(im, anti, FALSE, &m), S_OK); CHECK(!m);
    CHECK_HR(IMoniker_ComposeWith(im, fm, TRUE, &m), MK_E_NEEDGENERIC);
    CHECK_HR(CreateGenericComposite(comp, anti, &m), S_OK);
    if (m) { CHECK_HR(IMoniker_IsEqual(m, fm), S_OK); IMoniker_Release(m); m = NULL; }
    IEnumMoniker *en = NULL;
    CHECK_HR(IMoniker_Enum(comp, TRUE, &en), S_OK);
    if (en) {
        IMoniker *parts[3]; ULONG n = 0;
        CHECK_HR(IEnumMoniker_Next(en, 3, parts, &n), S_FALSE);
        CHECK(n == 2 && IMoniker_IsEqual(parts[0], fm) == S_OK && IMoniker_IsEqual(parts[1], im) == S_OK);
        for (ULONG i = 0; i < n; i++) IMoniker_Release(parts[i]);
        IEnumMoniker_Release(en);
    }

    /* MkParseDisplayName: a path and "!item" parts */
    ULONG eaten = 0;
    CHECK_HR(MkParseDisplayName(bc, NULL, &eaten, &m), E_INVALIDARG);
    CHECK_HR(MkParseDisplayName(bc, want, &eaten, &m), S_OK);
    CHECK(eaten == (ULONG)lstrlenW(want));
    if (m) { CHECK_HR(IMoniker_IsEqual(m, comp), S_OK); IMoniker_Release(m); m = NULL; }

    /* persistence through OleSaveToStream / OleLoadFromStream, for each kind */
    IMoniker *all[4] = { fm, im, anti, comp };
    for (int i = 0; i < 4; i++) {
        IStream *s = NULL;
        CHECK_HR(CreateStreamOnHGlobal(NULL, TRUE, &s), S_OK);
        if (!s) continue;
        CHECK_HR(OleSaveToStream((IPersistStream *)all[i], s), S_OK);
        LARGE_INTEGER z; z.QuadPart = 0;
        IStream_Seek(s, z, STREAM_SEEK_SET, NULL);
        CHECK_HR(OleLoadFromStream(s, &IID_IMoniker, (void **)&m), S_OK);
        if (m) { CHECK_HR(IMoniker_IsEqual(m, all[i]), S_OK); IMoniker_Release(m); m = NULL; }
        /* a truncated stream fails cleanly */
        ULARGE_INTEGER sz; IStream_Seek(s, z, STREAM_SEEK_CUR, &sz);
        sz.QuadPart -= 1; IStream_SetSize(s, sz);
        IStream_Seek(s, z, STREAM_SEEK_SET, NULL);
        CHECK(FAILED(OleLoadFromStream(s, &IID_IMoniker, (void **)&m)) && !m);
        IStream_Release(s);
    }

    /* binding: not running -> the class of the file, loaded through IPersistFile */
    IPersistFile *pf = NULL;
    CHECK_HR(IMoniker_BindToObject(fm, NULL, NULL, &IID_IPersistFile, (void **)&pf), E_INVALIDARG);
    CHECK_HR(BindMoniker(fm, 0, &IID_IPersistFile, (void **)&pf), S_OK);
    if (pf) {
        CHECK(DOC_PF(pf)->file_loads == 1 && !lstrcmpW(DOC_PF(pf)->file, tf));
        /* running: the ROT answers with the same object */
        IRunningObjectTable *rot = NULL; DWORD reg = 0;
        CHECK_HR(GetRunningObjectTable(0, &rot), S_OK);
        if (rot) {
            CHECK_HR(IRunningObjectTable_Register(rot, 0, (IUnknown *)pf, fm, &reg), S_OK);
            IPersistFile *again = NULL;
            CHECK_HR(BindMoniker(fm, 0, &IID_IPersistFile, (void **)&again), S_OK);
            CHECK(again == pf);
            if (again) IPersistFile_Release(again);
            CHECK_HR(IMoniker_IsRunning(fm, bc, NULL, NULL), S_OK);
            /* an item of the running document */
            IUnknown *obj = NULL;
            CHECK_HR(IMoniker_BindToObject(comp, bc, NULL, &IID_IUnknown, (void **)&obj), S_OK);
            CHECK(obj == (IUnknown *)&DOC_PF(pf)->ps && !lstrcmpW(DOC_PF(pf)->item, L"Sheet1"));
            if (obj) IUnknown_Release(obj);
            CHECK_HR(IMoniker_IsRunning(comp, bc, NULL, NULL), S_OK);
            IMoniker *miss = NULL, *cm = NULL;
            CreateItemMoniker(L"!", L"missing", &miss);
            CreateGenericComposite(fm, miss, &cm);
            if (cm) {
                CHECK_HR(IMoniker_BindToObject(cm, bc, NULL, &IID_IUnknown, (void **)&obj), MK_E_NOOBJECT);
                CHECK_HR(IMoniker_IsRunning(cm, bc, NULL, NULL), S_FALSE);
                IMoniker_Release(cm);
            }
            if (miss) IMoniker_Release(miss);
            IRunningObjectTable_Revoke(rot, reg);
            IRunningObjectTable_Release(rot);
        }
        IPersistFile_Release(pf);
    }
    CHECK_HR(IMoniker_IsRunning(fm, bc, NULL, NULL), S_FALSE);
    /* an item moniker alone has nothing to bind through */
    IUnknown *obj = NULL;
    CHECK(FAILED(IMoniker_BindToObject(im, bc, NULL, &IID_IUnknown, (void **)&obj)) && !obj);
    /* a file of no known class */
    IMoniker *plain = NULL;
    CreateFileMoniker(path(L"plain.zzqq"), &plain);
    if (plain) { CHECK_HR(BindMoniker(plain, 0, &IID_IUnknown, (void **)&obj), MK_E_INVALIDEXTENSION); IMoniker_Release(plain); }
    /* BindToStorage: default bind ctx lacks STGM_SHARE_* (STG_E_INVALIDFLAG),
     * explicit share flags open the compound file itself. */
    IMoniker *sm = NULL;
    CreateFileMoniker(path(L"ole.stg"), &sm);
    if (sm) {
        IStorage *stg = NULL;
        CHECK_HR(IMoniker_BindToStorage(sm, bc, NULL, &IID_IStorage, (void **)&stg), STG_E_INVALIDFLAG);
        CHECK(!stg);
        IBindCtx *sbc = NULL;
        CHECK_HR(CreateBindCtx(0, &sbc), S_OK);
        if (sbc) {
            BIND_OPTS bo = { sizeof(bo), 0, STGM_READ | STGM_SHARE_DENY_WRITE, 0 };
            CHECK_HR(IBindCtx_SetBindOptions(sbc, &bo), S_OK);
            CHECK_HR(IMoniker_BindToStorage(sm, sbc, NULL, &IID_IStorage, (void **)&stg), S_OK);
            if (stg) {
                CHECK_HR(ReadClassStg(stg, &c), S_OK);
                CHECK(IsEqualGUID(&c, &CLSID_TestDoc));
                IStorage_Release(stg);
            }
            IBindCtx_Release(sbc);
        }
        IMoniker_Release(sm);
    }
done:
    if (comp) IMoniker_Release(comp);
    if (fm) IMoniker_Release(fm);
    if (im) IMoniker_Release(im);
    if (anti) IMoniker_Release(anti);
    IBindCtx_Release(bc);
    CoRevokeClassObject(cookie);
}

/* a program's moniker that claims the item moniker's class and the composite's system kind:
   Titania must not read it as one of its own (regression: fields read through a static cast) */
/* review 154 L4: it answers every IID with itself, so a private IID does not tell ours apart */
static HRESULT WINAPI fk_qi(IMoniker *i, REFIID iid, void **out) { (void)iid; *out = i; return S_OK; }
static ULONG WINAPI fk_addref(IMoniker *i) { (void)i; return 2; }
static ULONG WINAPI fk_release(IMoniker *i) { (void)i; return 1; }
static HRESULT WINAPI fk_classid(IMoniker *i, CLSID *c) { (void)i; *c = CLSID_ItemMoniker_; return S_OK; }
static HRESULT WINAPI fk_dirty(IMoniker *i) { (void)i; return S_FALSE; }
static HRESULT WINAPI fk_load(IMoniker *i, IStream *s) { (void)i; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI fk_save(IMoniker *i, IStream *s, BOOL c) { (void)i; (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI fk_sizemax(IMoniker *i, ULARGE_INTEGER *n) { (void)i; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI fk_bind(IMoniker *i, IBindCtx *b, IMoniker *l, REFIID r, void **o) { (void)i; (void)b; (void)l; (void)r; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fk_reduce(IMoniker *i, IBindCtx *b, DWORD d, IMoniker **l, IMoniker **o) { (void)i; (void)b; (void)d; (void)l; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fk_compose(IMoniker *i, IMoniker *r, BOOL g, IMoniker **o) { (void)i; (void)r; (void)g; *o = NULL; return MK_E_NEEDGENERIC; }
static HRESULT WINAPI fk_enum(IMoniker *i, BOOL f, IEnumMoniker **e) { (void)i; (void)f; *e = NULL; return S_OK; }
static HRESULT WINAPI fk_isequal(IMoniker *i, IMoniker *o) { return i == o ? S_OK : S_FALSE; }
static HRESULT WINAPI fk_hash(IMoniker *i, DWORD *h) { (void)i; *h = 7; return S_OK; }
static HRESULT WINAPI fk_running(IMoniker *i, IBindCtx *b, IMoniker *l, IMoniker *n) { (void)i; (void)b; (void)l; (void)n; return S_FALSE; }
static HRESULT WINAPI fk_time(IMoniker *i, IBindCtx *b, IMoniker *l, FILETIME *t) { (void)i; (void)b; (void)l; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI fk_inverse(IMoniker *i, IMoniker **o) { (void)i; *o = NULL; return MK_E_NOINVERSE; }
static HRESULT WINAPI fk_prefix(IMoniker *i, IMoniker *x, IMoniker **o) { (void)i; (void)x; *o = NULL; return MK_E_NOPREFIX; }
static HRESULT WINAPI fk_relative(IMoniker *i, IMoniker *x, IMoniker **o) { (void)i; (void)x; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fk_display(IMoniker *i, IBindCtx *b, IMoniker *l, LPOLESTR *n) { (void)i; (void)b; (void)l; *n = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fk_parse(IMoniker *i, IBindCtx *b, IMoniker *l, LPOLESTR n, ULONG *e, IMoniker **o) { (void)i; (void)b; (void)l; (void)n; *e = 0; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fk_sys(IMoniker *i, DWORD *k) { (void)i; *k = MKSYS_GENERICCOMPOSITE; return S_OK; }
static IMonikerVtbl fk_vt = { fk_qi, fk_addref, fk_release, fk_classid, fk_dirty, fk_load, fk_save, fk_sizemax, fk_bind, fk_bind,
                              fk_reduce, fk_compose, fk_enum, fk_isequal, fk_hash, fk_running, fk_time, fk_inverse, fk_prefix,
                              fk_relative, fk_display, fk_parse, fk_sys };
static IMoniker fake_moniker = { &fk_vt };

static void test_moniker_hostile(void)
{
    IMoniker *im = NULL, *m = NULL;
    CHECK_HR(CreateItemMoniker(L"!", L"x", &im), S_OK);
    if (!im) return;
    CHECK_HR(IMoniker_IsEqual(im, &fake_moniker), S_FALSE);
    CHECK_HR(CreateGenericComposite(im, &fake_moniker, &m), S_OK);
    if (m) {
        IEnumMoniker *e = NULL; IMoniker *p[3]; ULONG n = 0;
        IMoniker_Enum(m, TRUE, &e);
        if (e) { IEnumMoniker_Next(e, 3, p, &n); for (ULONG i = 0; i < n; i++) IMoniker_Release(p[i]); IEnumMoniker_Release(e); }
        CHECK(n == 2);   /* kept whole, not flattened */
        IMoniker_Release(m);
    }
    IMoniker_Release(im);

    /* persistent composites: one part, and nesting deeper than any real one */
    static const CLSID comp = { 0x00000309, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    IStream *s = NULL;
    LARGE_INTEGER z; z.QuadPart = 0;
    DWORD one = 1, two = 2;
    CHECK_HR(CreateStreamOnHGlobal(NULL, TRUE, &s), S_OK);
    if (!s) return;
    IStream_Write(s, &comp, 16, NULL); IStream_Write(s, &one, 4, NULL);
    CreateAntiMoniker(&m);
    if (m) { OleSaveToStream((IPersistStream *)m, s); IMoniker_Release(m); m = NULL; }
    IStream_Seek(s, z, STREAM_SEEK_SET, NULL);
    CHECK_HR(OleLoadFromStream(s, &IID_IMoniker, (void **)&m), E_INVALIDARG);
    CHECK(!m);
    IStream_Release(s);
    CHECK_HR(CreateStreamOnHGlobal(NULL, TRUE, &s), S_OK);
    if (!s) return;
    for (int i = 0; i < 5000; i++) { IStream_Write(s, &comp, 16, NULL); IStream_Write(s, &two, 4, NULL); }
    IStream_Seek(s, z, STREAM_SEEK_SET, NULL);
    CHECK(FAILED(OleLoadFromStream(s, &IID_IMoniker, (void **)&m)) && !m);
    IStream_Release(s);
}

/* ------------------------------------------------------------------ review 154 */

/* an ILockBytes in memory: writes can fail after a count (fault injection); or it claims a size it
   does not hold and makes its contents up (a sparse file of many gigabytes) */
typedef struct MemLB {
    ILockBytes iface;
    LONG refs;
    BYTE *p;
    ULONG n;
    int fail_after;          /* writes left before they fail; -1: never */
    int fail_reads, fail_flush;   /* reads / Flush fail while set */
    int fail_read0;               /* reads at offset 0 left to fail */
    int locks_supported;          /* Win11: Commit re-reads header only on locking ILockBytes */
    ULONGLONG fake_size;
    void (*gen)(ULONGLONG off, BYTE *buf, ULONG cb);
} MemLB;
static HRESULT WINAPI mlb_qi(ILockBytes *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_ILockBytes)) { *out = i; ILockBytes_AddRef(i); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mlb_addref(ILockBytes *i) { return InterlockedIncrement(&((MemLB *)i)->refs); }
static ULONG WINAPI mlb_release(ILockBytes *i)
{
    MemLB *m = (MemLB *)i;
    LONG r = InterlockedDecrement(&m->refs);
    if (!r) { free(m->p); free(m); }
    return r;
}
static HRESULT WINAPI mlb_read(ILockBytes *i, ULARGE_INTEGER off, void *buf, ULONG cb, ULONG *got)
{
    MemLB *m = (MemLB *)i;
    if (got) *got = 0;
    if (m->fail_reads) return STG_E_READFAULT;
    if (!off.QuadPart && m->fail_read0 > 0) { m->fail_read0--; return STG_E_READFAULT; }
    if (m->gen) { m->gen(off.QuadPart, buf, cb); if (got) *got = cb; return S_OK; }
    ULONG k = off.QuadPart >= m->n ? 0 : (ULONG)min((ULONGLONG)cb, m->n - off.QuadPart);
    if (k) memcpy(buf, m->p + off.QuadPart, k);
    if (got) *got = k;
    return S_OK;
}
static HRESULT mlb_grow(MemLB *m, ULONGLONG n)
{
    if (n <= m->n) return S_OK;
    BYTE *p = realloc(m->p, (size_t)n);
    if (!p) return STG_E_MEDIUMFULL;
    memset(p + m->n, 0, (size_t)(n - m->n));
    m->p = p; m->n = (ULONG)n;
    return S_OK;
}
static HRESULT WINAPI mlb_write(ILockBytes *i, ULARGE_INTEGER off, const void *buf, ULONG cb, ULONG *w)
{
    MemLB *m = (MemLB *)i;
    if (w) *w = 0;
    if (m->fail_after == 0) return STG_E_WRITEFAULT;
    if (m->fail_after > 0) m->fail_after--;
    HRESULT hr = mlb_grow(m, off.QuadPart + cb);
    if (hr != S_OK) return hr;
    memcpy(m->p + off.QuadPart, buf, cb);
    if (w) *w = cb;
    return S_OK;
}
static HRESULT WINAPI mlb_flush(ILockBytes *i) { return ((MemLB *)i)->fail_flush ? STG_E_WRITEFAULT : S_OK; }
static HRESULT WINAPI mlb_setsize(ILockBytes *i, ULARGE_INTEGER n)
{
    MemLB *m = (MemLB *)i;
    if (n.QuadPart < m->n) { m->n = (ULONG)n.QuadPart; return S_OK; }
    return mlb_grow(m, n.QuadPart);
}
static HRESULT WINAPI mlb_lock(ILockBytes *i, ULARGE_INTEGER o, ULARGE_INTEGER n, DWORD t)
{
    (void)o; (void)n; (void)t;
    return ((MemLB *)i)->locks_supported ? S_OK : STG_E_INVALIDFUNCTION;
}
static HRESULT WINAPI mlb_stat(ILockBytes *i, STATSTG *st, DWORD f)
{
    MemLB *m = (MemLB *)i;
    (void)f;
    memset(st, 0, sizeof *st);
    st->type = STGTY_LOCKBYTES;
    st->cbSize.QuadPart = m->fake_size ? m->fake_size : m->n;
    if (m->locks_supported) st->grfLocksSupported = LOCK_WRITE | LOCK_EXCLUSIVE | LOCK_ONLYONCE;
    return S_OK;
}
static ILockBytesVtbl mlb_vt = { mlb_qi, mlb_addref, mlb_release, mlb_read, mlb_write, mlb_flush, mlb_setsize, mlb_lock, mlb_lock, mlb_stat };
static MemLB *mlb_new(const BYTE *d, ULONG n)
{
    MemLB *m = calloc(1, sizeof *m);
    m->iface.lpVtbl = &mlb_vt; m->refs = 1; m->fail_after = -1;
    if (n) { m->p = malloc(n); memcpy(m->p, d, n); m->n = n; }
    return m;
}

/* the versions a commit switches between */
static BYTE v_old_b[8000], v_new_b[9000];
static int has_version(MemLB *src, int newer)
{
    MemLB *copy = mlb_new(src->p, src->n);   /* the bytes as they are now: as if the process died here */
    IStorage *stg = NULL;
    int ok = StgOpenStorageOnILockBytes(&copy->iface, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg) == S_OK;
    if (ok && newer) {
        ok = stream_is(stg, L"A", (const BYTE *)"new-a-longer", 12) && stream_is(stg, L"B", v_new_b, sizeof v_new_b) &&
             stream_is(stg, L"C", v_new_b, 100);
        IStorage *sub = NULL;
        ok = ok && IStorage_OpenStorage(stg, L"S", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &sub) == STG_E_FILENOTFOUND;
    } else if (ok) {
        ok = stream_is(stg, L"A", (const BYTE *)"old-a", 5) && stream_is(stg, L"B", v_old_b, sizeof v_old_b);
        IStorage *sub = NULL;
        IStream *c = NULL;
        ok = ok && IStorage_OpenStream(stg, L"C", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &c) == STG_E_FILENOTFOUND;
        ok = ok && IStorage_OpenStorage(stg, L"S", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &sub) == S_OK;
        if (sub) { ok = ok && stream_is(sub, L"x", (const BYTE *)"in S", 4); IStorage_Release(sub); }
    }
    if (stg) IStorage_Release(stg);
    ILockBytes_Release(&copy->iface);
    return ok;
}
static void new_version(IStorage *stg)
{
    put_stream(stg, L"A", "new-a-longer", 12);
    put_stream(stg, L"B", v_new_b, sizeof v_new_b);
    put_stream(stg, L"C", v_new_b, 100);
    IStorage_DestroyElement(stg, L"S");
}

/* review 154 H3: a transacted commit is all or nothing. Every write of a commit fails in turn: the
   bytes at that moment hold the old version, the commit reports the error, and the storage keeps
   its changes for the next try */
static void test_atomic_commit(void)
{
    MemLB *lb = mlb_new(NULL, 0);
    IStorage *stg = NULL, *sub = NULL;
    fill(v_old_b, sizeof v_old_b, 1); fill(v_new_b, sizeof v_new_b, 2);
    CHECK_HR(StgCreateDocfileOnILockBytes(&lb->iface, STGM_CREATE | RW_EX | STGM_TRANSACTED, 0, &stg), S_OK);
    if (!stg) { ILockBytes_Release(&lb->iface); return; }
    put_stream(stg, L"A", "old-a", 5);
    put_stream(stg, L"B", v_old_b, sizeof v_old_b);
    CHECK_HR(IStorage_CreateStorage(stg, L"S", RW_EX, 0, 0, &sub), S_OK);
    if (sub) { put_stream(sub, L"x", "in S", 4); IStorage_Commit(sub, 0); IStorage_Release(sub); }
    CHECK_HR(IStorage_Commit(stg, 0), S_OK);
    CHECK(has_version(lb, 0));
    int failed = 0, n;
    for (n = 0; n < 200; n++) {
        new_version(stg);
        lb->fail_after = n;
        HRESULT hr = IStorage_Commit(stg, 0);
        lb->fail_after = -1;
        if (hr == S_OK) break;
        failed++;
        CHECK_HR(hr, STG_E_WRITEFAULT);
        if (!has_version(lb, 0)) { printf("FAIL: the old version is gone after write %d of a commit failed\n", n); fails++; break; }
        /* the storage still holds the new version */
        CHECK(stream_is(stg, L"A", (const BYTE *)"new-a-longer", 12));
    }
    CHECK(failed >= 3 && n < 200);
    CHECK(has_version(lb, 1));
    /* a commit that fails later leaves the new version, and a commit of nothing writes nothing */
    put_stream(stg, L"A", "third", 5);
    lb->fail_after = 2;
    CHECK_HR(IStorage_Commit(stg, 0), STG_E_WRITEFAULT);
    lb->fail_after = -1;
    CHECK(has_version(lb, 1));
    CHECK_HR(IStorage_Revert(stg), S_OK);
    lb->fail_after = 0;
    CHECK_HR(IStorage_Commit(stg, 0), S_OK);
    lb->fail_after = -1;
    IStorage_Release(stg);
    CHECK(has_version(lb, 1));
    ILockBytes_Release(&lb->iface);
}

/* review 154 re-check R2: a failed commit whose reload cannot read the file left a half-loaded FAT (a later
 * write went out of bounds); now everything is reverted. Low: a failed sync stops the commit before the header */
static void test_commit_reload_fails(void)
{
    MemLB *lb = mlb_new(NULL, 0);
    IStorage *stg = NULL;
    IStream *s = NULL;
    fill(v_old_b, sizeof v_old_b, 1); fill(v_new_b, sizeof v_new_b, 2);
    CHECK_HR(StgCreateDocfileOnILockBytes(&lb->iface, STGM_CREATE | RW_EX | STGM_TRANSACTED, 0, &stg), S_OK);
    if (!stg) { ILockBytes_Release(&lb->iface); return; }
    put_stream(stg, L"A", "old-a", 5);
    put_stream(stg, L"B", v_old_b, sizeof v_old_b);
    IStorage *sub = NULL;
    CHECK_HR(IStorage_CreateStorage(stg, L"S", RW_EX, 0, 0, &sub), S_OK);
    if (sub) { put_stream(sub, L"x", "in S", 4); IStorage_Commit(sub, 0); IStorage_Release(sub); }
    CHECK_HR(IStorage_Commit(stg, 0), S_OK);
    new_version(stg);
    lb->fail_flush = 1;
    CHECK_HR(IStorage_Commit(stg, 0), STG_E_WRITEFAULT);
    lb->fail_flush = 0;
    CHECK(has_version(lb, 0));
    CHECK(stream_is(stg, L"A", (const BYTE *)"new-a-longer", 12));
    CHECK_HR(IStorage_OpenStream(stg, L"B", NULL, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &s), S_OK);
    lb->fail_after = 1; lb->fail_reads = 1;
    CHECK(FAILED(IStorage_Commit(stg, 0)));
    lb->fail_after = -1; lb->fail_reads = 0;
    CHECK(has_version(lb, 0));
    ULARGE_INTEGER sz = { .QuadPart = 100000 };
    ULONG w = 0;
    if (s) {
        CHECK_HR(IStream_SetSize(s, sz), STG_E_REVERTED);
        CHECK_HR(IStream_Write(s, v_new_b, 4000, &w), STG_E_REVERTED);
        IStream_Release(s);
    }
    CHECK_HR(IStorage_Commit(stg, 0), STG_E_REVERTED);
    CHECK_HR(IStorage_CreateStream(stg, L"C", RW_EX | STGM_CREATE, 0, 0, &s), STG_E_REVERTED);
    IStorage_Release(stg);
    CHECK(has_version(lb, 0));
    ILockBytes_Release(&lb->iface);
}

/* rev-823: a transacted root's commit checks the header is still a docfile's; a read fault there is no overwritten
 * header (bug: STG_E_INVALIDHEADER for a transient fault of the program's ILockBytes): the commit goes on */
static void test_commit_header_read_fault(void)
{
    MemLB *lb = mlb_new(NULL, 0);
    lb->locks_supported = 1;
    IStorage *stg = NULL;
    fill(v_old_b, sizeof v_old_b, 1); fill(v_new_b, sizeof v_new_b, 2);
    CHECK_HR(StgCreateDocfileOnILockBytes(&lb->iface, STGM_CREATE | RW_EX | STGM_TRANSACTED, 0, &stg), S_OK);
    if (!stg) { ILockBytes_Release(&lb->iface); return; }
    put_stream(stg, L"A", "old-a", 5);
    put_stream(stg, L"B", v_old_b, sizeof v_old_b);
    CHECK_HR(IStorage_Commit(stg, 0), S_OK);
    new_version(stg);
    lb->fail_read0 = 1;
    CHECK_HR(IStorage_Commit(stg, 0), S_OK);
    CHECK(lb->fail_read0 == 0);   /* (the header was read) */
    CHECK(has_version(lb, 1));
    /* a header that really is overwritten: refused, the bytes untouched */
    BYTE keep = lb->p[0];
    lb->p[0] = 0;
    put_stream(stg, L"A", "third", 5);
    CHECK_HR(IStorage_Commit(stg, 0), STG_E_INVALIDHEADER);
    lb->p[0] = keep;
    CHECK(has_version(lb, 1));
    IStorage_Release(stg);
    ILockBytes_Release(&lb->iface);
}

/* review 154 re-check R1: in a version 4 file a size near 2^64 wrapped the sector count to 0, freed the
 * stream and stored the size: the file no longer opened */
static void test_v4_huge_size(void)
{
    IStorage *stg = NULL;
    IStream *s = NULL;
    WCHAR *f = path(L"v4huge.stg");
    static BYTE d[6000];
    STGOPTIONS o = { 1, 0, 4096 };
    CHECK_HR(StgCreateStorageEx(f, STGM_CREATE | RW_EX, STGFMT_DOCFILE, 0, &o, NULL, &IID_IStorage, (void **)&stg), S_OK);
    if (!stg) return;
    fill(d, sizeof d, 7);
    put_stream(stg, L"S", d, sizeof d);
    CHECK_HR(IStorage_OpenStream(stg, L"S", NULL, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &s), S_OK);
    if (s) {
        ULARGE_INTEGER big = { .QuadPart = ~0ull };
        CHECK(FAILED(IStream_SetSize(s, big)));
        big.QuadPart = (ULONGLONG)0xFFFFFFFB << 12;
        CHECK(FAILED(IStream_SetSize(s, big)));
        LARGE_INTEGER at = { .QuadPart = (LONGLONG)1 << 62 };   /* (a seek reaches 2^63 at most) */
        ULONG w = 0;
        CHECK_HR(IStream_Seek(s, at, STREAM_SEEK_SET, NULL), S_OK);
        CHECK(FAILED(IStream_Write(s, d, 50, &w)) && !w);
        IStream_Release(s);
    }
    CHECK(stream_is(stg, L"S", d, sizeof d));
    IStorage_Release(stg);
    stg = NULL;
    CHECK_HR(StgOpenStorage(f, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg), S_OK);
    if (stg) { CHECK(stream_is(stg, L"S", d, sizeof d)); IStorage_Release(stg); }
}

/* review 154 M3: two transacted writers that share the file see each other's commits */
static void test_two_writers(void)
{
    IStorage *a = NULL, *b = NULL, *stg = NULL;
    WCHAR *f = path(L"two.stg");
    const DWORD m = STGM_TRANSACTED | STGM_READWRITE | STGM_SHARE_DENY_NONE;
    CHECK_HR(StgCreateDocfile(f, STGM_CREATE | RW_EX, 0, &stg), S_OK);
    if (!stg) return;
    put_stream(stg, L"base", "base", 4);
    IStorage_Release(stg);
    CHECK_HR(StgOpenStorage(f, NULL, m, NULL, 0, &a), S_OK);
    CHECK_HR(StgOpenStorage(f, NULL, m, NULL, 0, &b), S_OK);
    if (!a || !b) { if (a) IStorage_Release(a); if (b) IStorage_Release(b); return; }
    CHECK_HR(put_stream(a, L"fromA", "aaaa", 4), S_OK);
    CHECK_HR(IStorage_Commit(a, STGC_ONLYIFCURRENT), S_OK);
    /* b still reads its snapshot */
    CHECK(stream_is(b, L"base", (const BYTE *)"base", 4));
    CHECK_HR(put_stream(b, L"fromB", "bbbb", 4), S_OK);
    CHECK_HR(IStorage_Commit(b, STGC_ONLYIFCURRENT), STG_E_NOTCURRENT);
    CHECK_HR(IStorage_Commit(b, STGC_DEFAULT), S_OK);   /* b's version replaces a's */
    CHECK_HR(put_stream(a, L"again", "a2", 2), S_OK);
    CHECK_HR(IStorage_Commit(a, STGC_ONLYIFCURRENT), STG_E_NOTCURRENT);
    IStorage_Release(a);
    CHECK_HR(IStorage_Commit(b, STGC_ONLYIFCURRENT), S_OK);
    IStorage_Release(b);
    CHECK_HR(StgOpenStorage(f, NULL, RW_EX, NULL, 0, &stg), S_OK);   /* a consistent file, writable */
    if (stg) {
        IStream *s = NULL;
        CHECK(stream_is(stg, L"base", (const BYTE *)"base", 4) && stream_is(stg, L"fromB", (const BYTE *)"bbbb", 4));
        CHECK_HR(IStorage_OpenStream(stg, L"fromA", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s), STG_E_FILENOTFOUND);
        IStorage_Release(stg);
    }
}

/* review 154 M4, M5 */
static void test_exclude_and_noop(void)
{
    IStorage *stg = NULL, *sub = NULL;
    WCHAR *f = path(L"snb.stg");
    WCHAR keep[] = L"keep", *snb[] = { keep, NULL };
    CHECK_HR(StgCreateDocfile(f, STGM_CREATE | RW_EX, 0, &stg), S_OK);
    if (!stg) return;
    CHECK_HR(IStorage_CreateStorage(stg, L"S", RW_EX, 0, 0, &sub), S_OK);
    if (sub) { put_stream(sub, L"keep", "data", 4); IStorage_Release(sub); sub = NULL; }
    /* direct mode would destroy what it leaves out (Windows: snbExclude must be NULL here) */
    CHECK_HR(IStorage_OpenStorage(stg, L"S", NULL, RW_EX, snb, 0, &sub), STG_E_INVALIDPARAMETER);
    CHECK(!sub);
    CHECK_HR(IStorage_OpenStorage(stg, L"S", NULL, RW_EX | STGM_TRANSACTED, snb, 0, &sub), S_OK);
    if (sub) { CHECK(stream_is(sub, L"keep", NULL, 0)); IStorage_Release(sub); sub = NULL; }
    CHECK_HR(IStorage_OpenStorage(stg, L"S", NULL, RW_EX, NULL, 0, &sub), S_OK);
    if (sub) { CHECK(stream_is(sub, L"keep", (const BYTE *)"data", 4)); IStorage_Release(sub); }
    IStorage_Release(stg);

    /* opening for writing and changing nothing leaves the file alone, even bytes past its end */
    static BYTE before[16384], after[16384];
    HANDLE h = CreateFileW(f, FILE_APPEND_DATA, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD w; WriteFile(h, "trailing bytes of another tool", 30, &w, NULL); CloseHandle(h);
    int n0 = read_file(f, before, sizeof before);
    CHECK_HR(StgOpenStorage(f, NULL, RW_EX, NULL, 0, &stg), S_OK);
    if (stg) { CHECK_HR(IStorage_Commit(stg, 0), S_OK); IStorage_Release(stg); }
    CHECK_HR(StgOpenStorage(f, NULL, RW_EX | STGM_TRANSACTED, NULL, 0, &stg), S_OK);
    if (stg) { CHECK_HR(IStorage_Commit(stg, 0), S_OK); IStorage_Release(stg); }
    int n1 = read_file(f, after, sizeof after);
    CHECK(n0 > 0 && n0 == n1 && !memcmp(before, after, n0));
}

/* review 154 H1, M1, M2: sizes and nesting a hostile file can claim */
#define BIG_NFAT ((1u << 22) + 1)
#define BIG_NDIFAT ((BIG_NFAT - 109 + 1022) / 1023)
static DWORD big_word(ULONGLONG w)
{
    ULONGLONG a = w * 4;
    if (a < 4096) {
        DWORD i = (DWORD)w;
        static const DWORD hdr[18] = { 0xE011CFD0, 0xE11AB1A1, 0, 0, 0, 0, 0x0004003E, 0x000CFFFE, 6, 0, 0, BIG_NFAT, 0, 0,
                                       4096, 0xFFFFFFFE, 0, 1 };
        if (i < 18) return hdr[i];
        if (i == 18) return BIG_NDIFAT;
        if (i >= 19 && i < 19 + 109) return 5000000 + (i - 19);
        return 0;
    }
    ULONGLONG s = a / 4096 - 1, j = (a % 4096) / 4;
    if (s >= 1 && s <= BIG_NDIFAT) {
        if (j < 1023) return (DWORD)(5000000 + 109 + (s - 1) * 1023 + j);
        return s < BIG_NDIFAT ? (DWORD)(s + 1) : 0xFFFFFFFE;
    }
    return 0;
}
static void gen_big(ULONGLONG off, BYTE *buf, ULONG cb)
{
    for (ULONG i = 0; i < cb; i++) { ULONGLONG a = off + i; buf[i] = (BYTE)(big_word(a / 4) >> (8 * (a % 4))); }
}
static void test_hostile_sizes(void)
{
    IStorage *stg = NULL;
    WCHAR *f = path(L"v4big.stg");
    static BYTE d[65536];
    STGOPTIONS o = { 1, 0, 4096 };
    /* a version 4 stream whose size is near 2^64: the sector count wrapped to 0 and a reader aborted */
    CHECK_HR(StgCreateStorageEx(f, STGM_CREATE | RW_EX, STGFMT_DOCFILE, 0, &o, NULL, &IID_IStorage, (void **)&stg), S_OK);
    if (stg) { fill(d, 5000, 3); put_stream(stg, L"Big", d, 5000); IStorage_Release(stg); }
    int n = read_file(f, d, sizeof d), at = -1;
    for (int i = 4096; i + 128 <= n; i += 128) if (!memcmp(d + i, L"Big", 8)) at = i;
    CHECK(at > 0);
    if (at > 0) {
        static const DWORD sizes[][2] = { { 0xFFFFFFF0, 0xFFFFFFFF }, { 0xFFFFFFFF, 0xFFFFFFFF }, { 5000, 1 } };
        for (int k = 0; k < 3; k++) {
            put32(d + at + 120, sizes[k][0]); put32(d + at + 124, sizes[k][1]);
            CHECK_HR(open_bytes(d, n, &stg), STG_E_DOCFILECORRUPT);
        }
    }
    /* a FAT of 2^22 + 1 sectors in a sparse 64 GB "file": nfat * per wrapped on i386 (a heap overflow) */
    MemLB *lb = mlb_new(NULL, 0);
    lb->gen = gen_big; lb->fake_size = 1ull << 36;
    CHECK_HR(StgOpenStorageOnILockBytes(&lb->iface, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg), STG_E_INSUFFICIENTMEMORY);
    ILockBytes_Release(&lb->iface);
}

/* a version 4 file of N storages, each the only child of the one before */
#define DEEP_N 100000
#define DEEP_DIR ((DEEP_N + 1 + 31) / 32)
static BYTE *make_deep(DWORD *size, const GUID *clsid)
{
    DWORD nsec = 4 + DEEP_DIR;
    BYTE *b = calloc(1, (size_t)(nsec + 1) * 4096);
    static const BYTE sig[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
    memcpy(b, sig, 8);
    put16(b + 0x18, 0x3E); put16(b + 0x1A, 4); put16(b + 0x1C, 0xFFFE); put16(b + 0x1E, 12); put16(b + 0x20, 6);
    put32(b + 0x28, DEEP_DIR); put32(b + 0x2C, 4); put32(b + 0x30, 4); put32(b + 0x38, 4096);
    put32(b + 0x3C, 0xFFFFFFFE); put32(b + 0x44, 0xFFFFFFFE);
    for (int i = 0; i < 109; i++) put32(b + 0x4C + i * 4, i < 4 ? (DWORD)i : 0xFFFFFFFF);
    BYTE *fat = b + 4096;
    for (DWORD s = 0; s < 4096; s++) {
        DWORD v = 0xFFFFFFFF;
        if (s < 4) v = 0xFFFFFFFD;
        else if (s < nsec) v = s + 1 < nsec ? s + 1 : 0xFFFFFFFE;
        put32(fat + s * 4, v);
    }
    BYTE *dir = b + 5 * 4096;
    for (DWORD i = 0; i < DEEP_DIR * 32; i++) {
        BYTE *e = dir + (size_t)i * 128;
        put32(e + 68, 0xFFFFFFFF); put32(e + 72, 0xFFFFFFFF); put32(e + 76, 0xFFFFFFFF);
        if (i > DEEP_N) continue;
        if (!i) { dirent(e, L"Root Entry", 5, 0xFFFFFFFF, 0xFFFFFFFF, 1, 0xFFFFFFFE, 0); if (clsid) memcpy(e + 80, clsid, 16); }
        else dirent(e, L"s", 1, 0xFFFFFFFF, 0xFFFFFFFF, i < DEEP_N ? i + 1 : 0xFFFFFFFF, 0, 0);
    }
    *size = (nsec + 1) * 4096;
    return b;
}
static void test_deep_nesting(void)
{
    DWORD n, cookie = 0;
    IStorage *src = NULL, *dst = NULL;
    IPersistStorage *ps = NULL;
    BYTE *b = make_deep(&n, &CLSID_TestDoc);
    WCHAR *f = path(L"deep.stg");
    write_file(f, b, n);
    free(b);
    CHECK_HR(StgOpenStorage(f, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &src), S_OK);
    CHECK_HR(StgCreateDocfile(NULL, STGM_CREATE | RW_EX | STGM_DELETEONRELEASE, 0, &dst), S_OK);
    if (src && dst) CHECK_HR(IStorage_CopyTo(src, 0, NULL, NULL, dst), STG_E_INSUFFICIENTMEMORY);   /* the stack ran out */
    if (dst) IStorage_Release(dst);
    if (src) IStorage_Release(src);
    /* an embedded file: the same through OleCreateFromFile */
    CHECK_HR(CoRegisterClassObject(&CLSID_TestDoc, (IUnknown *)&doc_factory, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie), S_OK);
    CHECK_HR(StgCreateDocfile(NULL, STGM_CREATE | RW_EX | STGM_DELETEONRELEASE, 0, &dst), S_OK);
    if (dst) {
        CHECK_HR(OleCreateFromFile(&CLSID_NULL, f, &IID_IPersistStorage, OLERENDER_NONE, NULL, NULL, dst, (void **)&ps), STG_E_INSUFFICIENTMEMORY);
        CHECK(!ps);
        IStorage_Release(dst);
    }
    CoRevokeClassObject(cookie);
}

/* review 154 H2, L7: offsets and counts of a property set */
static void test_propset_hostile(void)
{
    static BYTE d[256];
    IPropertyStorage *ps = NULL;
    static const DWORD offs[] = { 0xFFFFFFF8, 0xFFFFFFFC, 0xFFFFFFFF };
    for (int k = 0; k < 3; k++) {
        IStream *s = NULL;
        memset(d, 0, sizeof d);
        put16(d, 0xFFFE); put32(d + 24, 1); memcpy(d + 28, &FMTID_SummaryInformation, 16); put32(d + 44, 48);
        BYTE *sec = d + 48;
        put32(sec, 32); put32(sec + 4, 2);
        put32(sec + 8, PID_CODEPAGE); put32(sec + 12, offs[k]);   /* past the end, wrapping in 32 bits */
        put32(sec + 16, 2); put32(sec + 20, 24);
        put16(sec + 24, VT_I4); put32(sec + 28, 42);
        CHECK_HR(CreateStreamOnHGlobal(NULL, TRUE, &s), S_OK);
        if (!s) continue;
        IStream_Write(s, d, 48 + 32, NULL);
        CHECK(FAILED(StgOpenPropStg((IUnknown *)s, &FMTID_SummaryInformation, 0, 0, &ps)) && !ps);
        IStream_Release(s);
    }
    /* a vector that claims more elements than its bytes can hold */
    IStream *s = NULL;
    memset(d, 0, sizeof d);
    put16(d, 0xFFFE); put32(d + 24, 1); memcpy(d + 28, &FMTID_SummaryInformation, 16); put32(d + 44, 48);
    BYTE *sec = d + 48;
    put32(sec, 40); put32(sec + 4, 1); put32(sec + 8, 2); put32(sec + 12, 16);
    put16(sec + 16, VT_VECTOR | VT_CLSID); put32(sec + 20, 10);   /* 10 CLSIDs in 20 bytes */
    CHECK_HR(CreateStreamOnHGlobal(NULL, TRUE, &s), S_OK);
    if (s) {
        IStream_Write(s, d, 48 + 40, NULL);
        CHECK(FAILED(StgOpenPropStg((IUnknown *)s, &FMTID_SummaryInformation, 0, 0, &ps)) && !ps);
        IStream_Release(s);
    }
}

/* review 154 L5: a class a document names is made in-process only (a local server starts when it runs) */
static void test_oleload_context(void)
{
    DWORD cookie = 0;
    IStorage *stg = NULL;
    IPersistStorage *ps = NULL;
    /* MULTI_SEPARATE: MULTIPLEUSE with LOCAL_SERVER registers in-process too (Windows) */
    CHECK_HR(CoRegisterClassObject(&CLSID_TestDoc, (IUnknown *)&doc_factory, CLSCTX_LOCAL_SERVER, REGCLS_MULTI_SEPARATE, &cookie), S_OK);
    CHECK_HR(StgCreateDocfile(NULL, STGM_CREATE | RW_EX | STGM_DELETEONRELEASE, 0, &stg), S_OK);
    if (stg) {
        CHECK_HR(WriteClassStg(stg, &CLSID_TestDoc), S_OK);
        CHECK_HR(OleLoad(stg, &IID_IPersistStorage, NULL, (void **)&ps), S_OK);   /* the default handler stands in for an unknown class */
        CHECK(ps != NULL);
        if (ps) { IPersistStorage_Release(ps); ps = NULL; }
        CHECK_HR(OleCreate(&CLSID_TestDoc, &IID_IPersistStorage, OLERENDER_NONE, NULL, NULL, stg, (void **)&ps), REGDB_E_CLASSNOTREG);
        IStorage_Release(stg);
    }
    CoRevokeClassObject(cookie);
}

/* review 154 L6: a display name of many parts parses in linear time */
static void test_parse_long(void)
{
    IBindCtx *bc = NULL;
    IMoniker *m = NULL;
    ULONG eaten = 0;
    int parts = 200000;
    WCHAR *f = path(L"parse_long.doc");
    write_file(f, "x", 1);
    int flen = lstrlenW(f);
    WCHAR *s = malloc((flen + parts * 2 + 16) * sizeof(WCHAR));
    lstrcpyW(s, f);
    WCHAR *p = s + flen;
    for (int i = 0; i < parts; i++) { *p++ = '!'; *p++ = 'a'; }
    *p = 0;
    CHECK_HR(CreateBindCtx(0, &bc), S_OK);
    DWORD t = GetTickCount();
    if (bc) CHECK_HR(MkParseDisplayName(bc, s, &eaten, &m), S_OK);
    CHECK(GetTickCount() - t < 5000);
    CHECK(eaten == (ULONG)lstrlenW(s));
    if (m) {
        DWORD k = 0;
        IMoniker_IsSystemMoniker(m, &k);
        CHECK(k == MKSYS_GENERICCOMPOSITE);
        IMoniker_Release(m);
    }
    if (bc) IBindCtx_Release(bc);
    free(s);
    DeleteFileW(f);
}

/* regression: CFB lazy red-black tree rebuild on Commit/EnumElements after bulk create/rename/destroy */
static void test_lazy_rb_tree(void)
{
    WCHAR *f = path(L"lazyrb.stg");
    IStorage *stg = NULL;
    CHECK_HR(StgCreateDocfile(f, STGM_CREATE | RW_EX, 0, &stg), S_OK);
    if (!stg) return;
    WCHAR nm[32], nm2[32];
    for (int i = 199; i >= 0; i--) {
        swprintf(nm, 32, L"stm_%03d", i);
        DWORD v = (DWORD)(0x10000 + i);
        put_stream(stg, nm, &v, sizeof v);
    }
    for (int i = 0; i < 30; i++) {
        swprintf(nm, 32, L"stm_%03d", i);
        swprintf(nm2, 32, L"ren_%03d", i);
        CHECK_HR(IStorage_RenameElement(stg, nm, nm2), S_OK);
    }
    for (int i = 150; i < 200; i++) {
        swprintf(nm, 32, L"stm_%03d", i);
        CHECK_HR(IStorage_DestroyElement(stg, nm), S_OK);
    }
    CHECK_HR(IStorage_Commit(stg, STGC_DEFAULT), S_OK);
    IStorage_Release(stg);
    /* reopen and verify all 150 survivors and their data */
    CHECK_HR(StgOpenStorage(f, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg), S_OK);
    if (!stg) return;
    IEnumSTATSTG *en = NULL;
    CHECK_HR(IStorage_EnumElements(stg, 0, NULL, 0, &en), S_OK);
    int seen = 0;
    if (en) {
        STATSTG st; ULONG got = 0;
        while (IEnumSTATSTG_Next(en, 1, &st, &got) == S_OK && got == 1) {
            seen++;
            CoTaskMemFree(st.pwcsName);
        }
        IEnumSTATSTG_Release(en);
    }
    CHECK(seen == 150);
    for (int i = 0; i < 30; i++) {
        swprintf(nm2, 32, L"ren_%03d", i);
        DWORD v = (DWORD)(0x10000 + i);
        CHECK(stream_is(stg, nm2, (const BYTE *)&v, sizeof v));
    }
    for (int i = 30; i < 150; i++) {
        swprintf(nm, 32, L"stm_%03d", i);
        DWORD v = (DWORD)(0x10000 + i);
        CHECK(stream_is(stg, nm, (const BYTE *)&v, sizeof v));
    }
    IStorage_Release(stg);
    DeleteFileW(f);
}

/* regression: ROT must not hold rot_lock across IMoniker::IsEqual (re-entering ROT inside IsEqual must not deadlock) */
static IRunningObjectTable *reent_rot;
static int reent_calls;
static HRESULT WINAPI reent_isequal(IMoniker *p, IMoniker *o)
{
    if (reent_rot && reent_calls < 1) {
        reent_calls++;
        /* Re-entering ROT from inside IsEqual would self-deadlock if rot_lock were held. */
        IRunningObjectTable_IsRunning(reent_rot, p);
    }
    return p == o ? S_OK : S_FALSE;
}
static void test_rot_reentrant_isequal(void)
{
    IMonikerVtbl vt = fk_vt;
    vt.IsEqual = reent_isequal;
    IMoniker m1 = { &vt }, m2 = { &vt };
    IRunningObjectTable *rot = NULL;
    CHECK_HR(GetRunningObjectTable(0, &rot), S_OK);
    if (!rot) return;
    reent_rot = rot; reent_calls = 0;
    DWORD cookie = 0;
    CHECK_HR(IRunningObjectTable_Register(rot, 0, (IUnknown *)&m1, &m1, &cookie), S_OK);
    CHECK_HR(IRunningObjectTable_IsRunning(rot, &m2), S_FALSE);
    CHECK(reent_calls == 1);
    CHECK_HR(IRunningObjectTable_Revoke(rot, cookie), S_OK);
    reent_rot = NULL;
    IRunningObjectTable_Release(rot);
}

/* regression (review 341): BindCtx::GetObjectParam & CoGetClassObject re-entrant AddRef, plus
 * MSHLFLAGS_TABLEWEAK CoDisconnectObject waiting for concurrent unlocked UnmarshalInterface AddRef */
typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    int mode; /* 0 = plain, 1 = BindCtx re-enter, 2 = ClassObject re-enter, 3 = TABLEWEAK delay */
    IBindCtx *bc;
    IUnknown *replacement;
    DWORD class_cookie;
    int reentered;
    DWORD target_tid;
    HANDLE ev_entered;
    LONG addref_done;
} ReviewUnk;

static HRESULT WINAPI ru_qi(IUnknown *p, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *out = p;
        IUnknown_AddRef(p);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ru_addref(IUnknown *p)
{
    ReviewUnk *u = (ReviewUnk *)p;
    ULONG r = (ULONG)InterlockedIncrement(&u->refs);
    if (u->mode == 1 && !u->reentered && u->bc) {
        u->reentered = 1;
        IBindCtx_RevokeObjectParam(u->bc, L"k");
        if (u->replacement) IBindCtx_RegisterObjectParam(u->bc, L"k", u->replacement);
    } else if (u->mode == 2 && !u->reentered && u->class_cookie) {
        u->reentered = 1;
        CoRevokeClassObject(u->class_cookie);
    } else if (u->mode == 3 && u->target_tid && GetCurrentThreadId() == u->target_tid && !u->reentered) {
        u->reentered = 1;
        if (u->ev_entered) SetEvent(u->ev_entered);
        Sleep(50);
        InterlockedExchange(&u->addref_done, 1);
    }
    return r;
}
static ULONG WINAPI ru_release(IUnknown *p)
{
    ReviewUnk *u = (ReviewUnk *)p;
    return (ULONG)InterlockedDecrement(&u->refs);
}
static const IUnknownVtbl ru_vt = { ru_qi, ru_addref, ru_release };

typedef struct {
    IStream *st;
    ReviewUnk *obj;
    HRESULT hr;
} WeakUnmarshalCtx;

static DWORD WINAPI weak_unmarshal_thread(void *arg)
{
    WeakUnmarshalCtx *ctx = (WeakUnmarshalCtx *)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    ctx->obj->target_tid = GetCurrentThreadId();
    IUnknown *out = NULL;
    ctx->hr = CoUnmarshalInterface(ctx->st, &IID_IUnknown, (void **)&out);
    if (out) IUnknown_Release(out);
    CoUninitialize();
    return 0;
}

static void test_com_review_regressions(void)
{
    /* 1. BindCtx::GetObjectParam must not hold lock_ across guest AddRef() */
    {
        IBindCtx *bc = NULL;
        CHECK_HR(CreateBindCtx(0, &bc), S_OK);
        if (bc) {
            ReviewUnk plain = { &ru_vt, 1, 0, NULL, NULL, 0, 0, 0, NULL, 0 };
            ReviewUnk reent = { &ru_vt, 1, 0, bc, (IUnknown *)&plain, 0, 0, 0, NULL, 0 };
            CHECK_HR(IBindCtx_RegisterObjectParam(bc, L"k", (IUnknown *)&reent), S_OK);
            reent.mode = 1;
            IUnknown *got = NULL;
            CHECK_HR(IBindCtx_GetObjectParam(bc, L"k", &got), S_OK);
            CHECK(got == (IUnknown *)&reent && reent.reentered == 1);
            if (got) IUnknown_Release(got);
            got = NULL;
            CHECK_HR(IBindCtx_GetObjectParam(bc, L"k", &got), S_OK);
            CHECK(got == (IUnknown *)&plain);
            if (got) IUnknown_Release(got);
            IBindCtx_Release(bc);
            CHECK(reent.refs == 1 && plain.refs == 1);
        }
    }

    /* 2. CoGetClassObject must not hold classes_lock across guest AddRef() */
    {
        static const GUID CLSID_ReentFactory = { 0x3411c1a5, 0x77b2, 0x4e91, { 0x91, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 } };
        ReviewUnk fac = { &ru_vt, 1, 0, NULL, NULL, 0, 0, 0, NULL, 0 };
        DWORD cookie = 0;
        CHECK_HR(CoRegisterClassObject(&CLSID_ReentFactory, (IUnknown *)&fac, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie), S_OK);
        fac.class_cookie = cookie;
        fac.mode = 2;
        IUnknown *got = NULL;
        CHECK_HR(CoGetClassObject(&CLSID_ReentFactory, CLSCTX_INPROC_SERVER, NULL, &IID_IUnknown, (void **)&got), S_OK);
        CHECK(got == (IUnknown *)&fac && fac.reentered == 1);
        if (got) IUnknown_Release(got);
        got = NULL;
        CHECK_HR(CoGetClassObject(&CLSID_ReentFactory, CLSCTX_INPROC_SERVER, NULL, &IID_IUnknown, (void **)&got), REGDB_E_CLASSNOTREG);
        CHECK(fac.refs == 1);
    }

    /* 3. MSHLFLAGS_TABLEWEAK CoDisconnectObject must wait for concurrent UnmarshalInterface AddRef() */
    {
        IStream *st = NULL;
        CHECK_HR(CreateStreamOnHGlobal(NULL, TRUE, &st), S_OK);
        if (st) {
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            ReviewUnk obj = { &ru_vt, 1, 0, NULL, NULL, 0, 0, 0, ev, 0 };
            CHECK_HR(CoMarshalInterface(st, &IID_IUnknown, (IUnknown *)&obj, MSHCTX_INPROC, NULL, MSHLFLAGS_TABLEWEAK), S_OK);
            LARGE_INTEGER zero = { 0 };
            CHECK_HR(IStream_Seek(st, zero, STREAM_SEEK_SET, NULL), S_OK);
            obj.mode = 3;
            WeakUnmarshalCtx ctx = { st, &obj, E_FAIL };
            HANDLE th = CreateThread(NULL, 0, weak_unmarshal_thread, &ctx, 0, NULL);
            CHECK(th != NULL);
            if (th) {
                CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0);
                CHECK_HR(CoDisconnectObject((IUnknown *)&obj, 0), S_OK);
                /* CoDisconnectObject must not return while worker's AddRef() is still in flight */
                CHECK(InterlockedCompareExchange(&obj.addref_done, 0, 0) == 1);
                CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
                CloseHandle(th);
                CHECK_HR(ctx.hr, S_OK);
            }
            CloseHandle(ev);
            IStream_Release(st);
            CHECK(obj.refs == 1);
        }
    }
}

static void test_audit_m5_regressions(void)
{
    /* regression (#23): PropVariantCopy and PropVariantClear must handle VT_ARRAY (SAFEARRAY) */
    {
        SAFEARRAY *sa = SafeArrayCreateVector(VT_I4, 0, 3);
        CHECK(sa != NULL);
        if (sa) {
            for (LONG i = 0; i < 3; i++) { LONG v = (i + 1) * 10; CHECK_HR(SafeArrayPutElement(sa, &i, &v), S_OK); }
            PROPVARIANT src, dst;
            PropVariantInit(&src); PropVariantInit(&dst);
            src.vt = VT_ARRAY | VT_I4;
            src.parray = sa;
            CHECK_HR(PropVariantCopy(&dst, &src), S_OK);
            CHECK(dst.vt == (VT_ARRAY | VT_I4) && dst.parray != NULL && dst.parray != src.parray);
            if (dst.parray) {
                for (LONG i = 0; i < 3; i++) {
                    LONG v = 0;
                    CHECK_HR(SafeArrayGetElement(dst.parray, &i, &v), S_OK);
                    CHECK(v == (i + 1) * 10);
                }
                CHECK_HR(SafeArrayLock(dst.parray), S_OK);
                CHECK_HR(PropVariantClear(&dst), DISP_E_ARRAYISLOCKED);
                CHECK(dst.parray != NULL);
                CHECK_HR(SafeArrayUnlock(dst.parray), S_OK);
            }
            CHECK_HR(PropVariantClear(&dst), S_OK);
            CHECK(dst.vt == VT_EMPTY && dst.parray == NULL);
            CHECK_HR(PropVariantClear(&src), S_OK);
            CHECK(src.vt == VT_EMPTY && src.parray == NULL);

            /* NULL parray copy/clear */
            PropVariantInit(&src); PropVariantInit(&dst);
            src.vt = VT_ARRAY | VT_I4; src.parray = NULL;
            CHECK_HR(PropVariantCopy(&dst, &src), S_OK);
            CHECK(dst.vt == (VT_ARRAY | VT_I4) && dst.parray == NULL);
            CHECK_HR(PropVariantClear(&dst), S_OK);
            CHECK(dst.vt == VT_EMPTY);

            /* invalid VT_ARRAY | VT_VECTOR rejected */
            src.vt = VT_ARRAY | VT_VECTOR | VT_I4;
            CHECK_HR(PropVariantCopy(&dst, &src), DISP_E_BADVARTYPE);
            CHECK_HR(PropVariantClear(&src), STG_E_INVALIDPARAMETER);   /* a vector of arrays: emptied all the same */
            CHECK(src.vt == VT_EMPTY);
        }
    }

    /* regression (#23): CompositeMoniker with <2 parts (CoCreateInstance or failed Load) must not crash */
    {
        static const GUID CLSID_CompositeMoniker_ = { 0x00000309, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        IMoniker *cm = NULL;
        IBindCtx *bc = NULL;
        CHECK_HR(CoCreateInstance(&CLSID_CompositeMoniker_, NULL, CLSCTX_INPROC_SERVER, &IID_IMoniker, (void **)&cm), S_OK);
        CHECK_HR(CreateBindCtx(0, &bc), S_OK);
        if (cm && bc) {
            void *obj = (void *)1;
            CHECK_HR(IMoniker_BindToObject(cm, bc, NULL, &IID_IUnknown, &obj), E_UNEXPECTED);
            CHECK(obj == NULL);
            obj = (void *)1;
            CHECK_HR(IMoniker_BindToStorage(cm, bc, NULL, &IID_IStorage, &obj), E_UNEXPECTED);
            CHECK(obj == NULL);
            CHECK_HR(IMoniker_IsRunning(cm, bc, NULL, NULL), E_UNEXPECTED);
            IMoniker *inv = (IMoniker *)1;
            CHECK_HR(IMoniker_Inverse(cm, &inv), E_UNEXPECTED);
            CHECK(inv == NULL);
            ULONG eaten = 99;
            IMoniker *pm = (IMoniker *)1;
            CHECK_HR(IMoniker_ParseDisplayName(cm, bc, NULL, L"item", &eaten, &pm), E_UNEXPECTED);
            CHECK(eaten == 0 && pm == NULL);

            /* partial Load failure: stream says 2 parts, only 1 valid item moniker present */
            IStream *stm = NULL;
            IMoniker *item = NULL;
            IPersistStream *ps = NULL;
            CHECK_HR(CreateStreamOnHGlobal(NULL, TRUE, &stm), S_OK);
            CHECK_HR(CreateItemMoniker(L"!", L"one", &item), S_OK);
            CHECK_HR(IMoniker_QueryInterface(cm, &IID_IPersistStream, (void **)&ps), S_OK);
            if (stm && item && ps) {
                DWORD two = 2; ULONG wr = 0;
                CHECK_HR(IStream_Write(stm, &two, sizeof two, &wr), S_OK);
                CHECK_HR(OleSaveToStream((IPersistStream *)item, stm), S_OK);
                LARGE_INTEGER zero = { 0 };
                CHECK_HR(IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL), S_OK);
                CHECK(FAILED(IPersistStream_Load(ps, stm)));
                obj = (void *)1;
                CHECK_HR(IMoniker_BindToObject(cm, bc, NULL, &IID_IUnknown, &obj), E_UNEXPECTED);
                CHECK(obj == NULL);
                CHECK_HR(IMoniker_IsRunning(cm, bc, NULL, NULL), E_UNEXPECTED);
            }
            if (ps) IPersistStream_Release(ps);
            if (item) IMoniker_Release(item);
            if (stm) IStream_Release(stm);
        }
        if (bc) IBindCtx_Release(bc);
        if (cm) IMoniker_Release(cm);
    }
}

int main(int argc, char **argv)
{
    GetTempPathW(MAX_PATH, tmpdir);
    lstrcatW(tmpdir, L"ttstg\\");
    CreateDirectoryW(tmpdir, NULL);
    if (argc == 3 && !strcmp(argv[1], "share")) {
        WCHAR f[MAX_PATH];
        MultiByteToWideChar(CP_ACP, 0, argv[2], -1, f, MAX_PATH);
        return child_share(f);
    }
    CoInitialize(NULL);
    test_create_modes();
    test_open_modes();
    test_streams();
    test_written_is_readable();
    test_copy_deep();
    round_trip(0);
    round_trip(1);
    test_enum();
    test_transacted();
    test_parent_free();
    test_copy_move();
    test_lockbytes();
    test_lockbytes_bounds();
    test_program_storage_streams();
    test_convert_simple();
    test_reference_and_hostile();
    test_share_process();
    test_fmtid_names();
    test_propsets();
    test_ole_persist();
    test_monikers();
    test_moniker_hostile();
    test_atomic_commit();
    test_commit_reload_fails();
    test_commit_header_read_fault();
    test_v4_huge_size();
    test_two_writers();
    test_exclude_and_noop();
    test_hostile_sizes();
    test_deep_nesting();
    test_propset_hostile();
    test_oleload_context();
    test_parse_long();
    test_lazy_rb_tree();
    test_rot_reentrant_isequal();
    test_com_review_regressions();
    test_audit_m5_regressions();
    RegDeleteTreeW(HKEY_CLASSES_ROOT, L".ttdoc");
    RegDeleteTreeW(HKEY_CLASSES_ROOT, L"Titania.TestDoc");
    CoUninitialize();
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("STORAGE OK\n");
    return 0;
}
