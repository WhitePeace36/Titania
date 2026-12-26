/* Regression test for Hunt-16 H16S-HOST-RODATA-TO-GUEST (9 files):
 *  1. src/ole32_storage.cpp  (SIB-H16CB2-14): Stream::CopyTo & Storage::copy_one_foreign buf + name
 *  2. src/shlwapi.cpp        (SIB-H16CB2-15): Stream::CopyTo buf
 *  3. src/shlwapi_stream.cpp (SIB-H16CB2-15): FileStream::CopyTo buf + SHReadDataBlockList scratch
 *  4. src/shell32_menu.cpp   (SIB-H16CB2-15): ContextMenu GetAttributesOf/GetUIObjectOf PIDLs + IIDs
 *  5. src/gdi_ext.cpp        (SIB-H16CB2-20): EnumICMProfilesW/A buf
 *  6. src/imm.cpp            (SIB-H16CB2-20): ImmEnumRegisterWordW/A + custom IME A<->W buffers
 *  7. src/prntvpt.cpp        (SIB-H16CB2-20): write_stream_consume guest staging buffer
 *  8. src/xps.cpp            (SIB-H16CB2-20): SeekableBufferStream::CopyTo chunk + QI IIDs
 *  9. src/ui_satellites.cpp  (SIB-H16CB2-20): cpsui_page_dlgproc view + PROPSHEETUI_INFO
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <prsht.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void check_guest_vm(const void *p, const char *what)
{
    CHECK(p != NULL, "%s: pointer is NULL", what);
    if (!p) return;
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    SIZE_T r = VirtualQuery(p, &mbi, sizeof(mbi));
    CHECK(r == sizeof(mbi) && mbi.State == MEM_COMMIT,
          "%s: ptr=%p not in committed guest VM (vq=%lu state=0x%lx)",
          what, p, (unsigned long)r, (unsigned long)mbi.State);
#if !defined(_WIN64)
    CHECK((uintptr_t)p < 0x7FFF0000u, "%s: i386 ptr=%p exceeds 2GiB user limit", what, p);
#endif
}

static void check_guest_heap(const void *p, const char *what)
{
    check_guest_vm(p, what);
    if (!p) return;
    BOOL hv = HeapValidate(GetProcessHeap(), 0, p);
    CHECK(hv != 0, "%s: ptr=%p failed HeapValidate(GetProcessHeap())", what, p);
}

static void check_in_guest_heap(const void *p, const char *what)
{
    check_guest_vm(p, what);
    if (!p) return;
    HANDLE h = GetProcessHeap();
    if (HeapValidate(h, 0, p)) return;
    PROCESS_HEAP_ENTRY e;
    memset(&e, 0, sizeof(e));
    int found = 0;
    while (HeapWalk(h, &e)) {
        if ((e.wFlags & PROCESS_HEAP_ENTRY_BUSY) && e.lpData) {
            uintptr_t lo = (uintptr_t)e.lpData;
            uintptr_t hi = lo + e.cbData;
            uintptr_t a = (uintptr_t)p;
            if (a >= lo && a < hi) { found = 1; break; }
        }
    }
    CHECK(found != 0, "%s: ptr=%p not in any GetProcessHeap() block", what, p);
}

/* =========================================================================
 * Shared custom guest IStream that validates every Write() buffer pointer
 * ========================================================================= */

typedef struct {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    const char *tag;
    BOOL require_heap;
    int write_calls;
    BYTE captured[8192];
    ULONG cap_len;
    const BYTE *read_src;
    ULONG read_len;
    ULONG read_pos;
    int read_calls;
} CaptureStream;

static HRESULT STDMETHODCALLTYPE cap_qi(IStream *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        *ppv = iface;
        InterlockedIncrement(&((CaptureStream *)iface)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE cap_addref(IStream *iface)
{
    return (ULONG)InterlockedIncrement(&((CaptureStream *)iface)->refs);
}

static ULONG STDMETHODCALLTYPE cap_release(IStream *iface)
{
    return (ULONG)InterlockedDecrement(&((CaptureStream *)iface)->refs);
}

static HRESULT STDMETHODCALLTYPE cap_read(IStream *iface, void *pv, ULONG cb, ULONG *pcbRead)
{
    CaptureStream *s = (CaptureStream *)iface;
    s->read_calls++;
    if (cb > 0) {
        if (s->require_heap) check_guest_heap(pv, s->tag);
        else if (cb > 4) check_in_guest_heap(pv, s->tag);
        else check_guest_vm(pv, s->tag);
    }
    ULONG avail = s->read_pos < s->read_len ? s->read_len - s->read_pos : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n && s->read_src) {
        memcpy(pv, s->read_src + s->read_pos, n);
        s->read_pos += n;
    }
    if (pcbRead) *pcbRead = n;
    return n == cb ? S_OK : S_FALSE;
}

static HRESULT STDMETHODCALLTYPE cap_write(IStream *iface, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    CaptureStream *s = (CaptureStream *)iface;
    s->write_calls++;
    if (cb > 0) {
        if (s->require_heap) check_guest_heap(pv, s->tag);
        else check_guest_vm(pv, s->tag);
        ULONG space = (ULONG)sizeof(s->captured) - s->cap_len;
        ULONG take = cb < space ? cb : space;
        if (take) {
            memcpy(s->captured + s->cap_len, pv, take);
            s->cap_len += take;
        }
    }
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE cap_seek(IStream *iface, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    (void)iface; (void)move; (void)origin;
    if (newpos) newpos->QuadPart = 0;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE cap_setsize(IStream *iface, ULARGE_INTEGER sz) { (void)iface; (void)sz; return S_OK; }
static HRESULT STDMETHODCALLTYPE cap_copyto(IStream *iface, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)iface; (void)p; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cap_commit(IStream *iface, DWORD f) { (void)iface; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE cap_revert(IStream *iface) { (void)iface; return S_OK; }
static HRESULT STDMETHODCALLTYPE cap_lock(IStream *iface, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t)
{ (void)iface; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cap_unlock(IStream *iface, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t)
{ (void)iface; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cap_stat(IStream *iface, STATSTG *st, DWORD f)
{ (void)iface; (void)f; if (st) memset(st, 0, sizeof(*st)); return S_OK; }
static HRESULT STDMETHODCALLTYPE cap_clone(IStream *iface, IStream **pp) { (void)iface; if (pp) *pp = NULL; return E_NOTIMPL; }

static const IStreamVtbl g_cap_vtbl = {
    cap_qi, cap_addref, cap_release,
    cap_read, cap_write, cap_seek, cap_setsize, cap_copyto,
    cap_commit, cap_revert, cap_lock, cap_unlock, cap_stat, cap_clone
};

static void cap_init(CaptureStream *s, const char *tag, BOOL require_heap)
{
    memset(s, 0, sizeof(*s));
    s->lpVtbl = &g_cap_vtbl;
    s->refs = 1;
    s->tag = tag;
    s->require_heap = require_heap;
}

/* =========================================================================
 * 1. src/ole32_storage.cpp (Stream::CopyTo + Storage::copy_one_foreign)
 * ========================================================================= */

typedef struct {
    const IStorageVtbl *lpVtbl;
    LONG refs;
    int create_stream_calls;
    int create_storage_calls;
    CaptureStream *child_stream;
} CaptureStorage;

static HRESULT STDMETHODCALLTYPE cstg_qi(IStorage *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IStorage)) {
        *ppv = iface;
        InterlockedIncrement(&((CaptureStorage *)iface)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE cstg_addref(IStorage *iface) { return (ULONG)InterlockedIncrement(&((CaptureStorage *)iface)->refs); }
static ULONG STDMETHODCALLTYPE cstg_release(IStorage *iface) { return (ULONG)InterlockedDecrement(&((CaptureStorage *)iface)->refs); }

static HRESULT STDMETHODCALLTYPE cstg_create_stream(IStorage *iface, const OLECHAR *name, DWORD mode, DWORD r1, DWORD r2, IStream **ppstm)
{
    (void)mode; (void)r1; (void)r2;
    CaptureStorage *st = (CaptureStorage *)iface;
    st->create_stream_calls++;
    check_in_guest_heap(name, "ole32_storage copy_one_foreign CreateStream name");
    *ppstm = (IStream *)st->child_stream;
    IStream_AddRef(*ppstm);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE cstg_open_stream(IStorage *iface, const OLECHAR *n, void *r1, DWORD m, DWORD r2, IStream **pp)
{ (void)iface; (void)n; (void)r1; (void)m; (void)r2; if (pp) *pp = NULL; return E_NOTIMPL; }

static HRESULT STDMETHODCALLTYPE cstg_create_storage(IStorage *iface, const OLECHAR *name, DWORD mode, DWORD r1, DWORD r2, IStorage **ppstg)
{
    (void)mode; (void)r1; (void)r2;
    CaptureStorage *st = (CaptureStorage *)iface;
    st->create_storage_calls++;
    check_in_guest_heap(name, "ole32_storage copy_one_foreign CreateStorage name");
    *ppstg = iface;
    IStorage_AddRef(iface);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE cstg_open_storage(IStorage *iface, const OLECHAR *n, IStorage *p, DWORD m, SNB s, DWORD r, IStorage **pp)
{ (void)iface; (void)n; (void)p; (void)m; (void)s; (void)r; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cstg_copyto(IStorage *iface, DWORD n, const IID *i, SNB s, IStorage *d)
{ (void)iface; (void)n; (void)i; (void)s; (void)d; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cstg_move(IStorage *iface, const OLECHAR *n, IStorage *d, const OLECHAR *nn, DWORD f)
{ (void)iface; (void)n; (void)d; (void)nn; (void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cstg_commit(IStorage *iface, DWORD f) { (void)iface; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE cstg_revert(IStorage *iface) { (void)iface; return S_OK; }
static HRESULT STDMETHODCALLTYPE cstg_enum(IStorage *iface, DWORD r1, void *r2, DWORD r3, IEnumSTATSTG **pp)
{ (void)iface; (void)r1; (void)r2; (void)r3; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cstg_destroy(IStorage *iface, const OLECHAR *n) { (void)iface; (void)n; return S_OK; }
static HRESULT STDMETHODCALLTYPE cstg_rename(IStorage *iface, const OLECHAR *o, const OLECHAR *n) { (void)iface; (void)o; (void)n; return S_OK; }
static HRESULT STDMETHODCALLTYPE cstg_settimes(IStorage *iface, const OLECHAR *n, const FILETIME *a, const FILETIME *b, const FILETIME *c)
{ (void)iface; (void)n; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE cstg_setclass(IStorage *iface, REFCLSID clsid)
{
    (void)iface;
    check_guest_vm(clsid, "ole32_storage copy_foreign SetClass clsid");
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE cstg_setstate(IStorage *iface, DWORD s, DWORD m) { (void)iface; (void)s; (void)m; return S_OK; }
static HRESULT STDMETHODCALLTYPE cstg_stat(IStorage *iface, STATSTG *st, DWORD f)
{ (void)iface; (void)f; if (st) memset(st, 0, sizeof(*st)); return S_OK; }

static const IStorageVtbl g_cstg_vtbl = {
    cstg_qi, cstg_addref, cstg_release,
    cstg_create_stream, cstg_open_stream, cstg_create_storage, cstg_open_storage,
    cstg_copyto, cstg_move, cstg_commit, cstg_revert, cstg_enum,
    cstg_destroy, cstg_rename, cstg_settimes, cstg_setclass, cstg_setstate, cstg_stat
};

static void test_ole32_storage(void)
{
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "StgCreateDocfile hr=0x%lx", (unsigned long)hr);
    if (!stg) return;

    IStream *stm = NULL;
    hr = IStorage_CreateStream(stg, L"data_stm", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
    CHECK(hr == S_OK && stm != NULL, "IStorage::CreateStream hr=0x%lx", (unsigned long)hr);
    const char payload[] = "OLE32_STORAGE_RODATA_TEST_PAYLOAD_1440";
    ULONG wr = 0;
    if (stm) {
        hr = IStream_Write(stm, payload, (ULONG)sizeof(payload), &wr);
        CHECK(hr == S_OK && wr == sizeof(payload), "IStream::Write");
        LARGE_INTEGER z = { { 0, 0 } };
        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);

        CaptureStream dst;
        cap_init(&dst, "ole32_storage Stream::CopyTo", TRUE);
        ULARGE_INTEGER cb, r = { { 0, 0 } }, w = { { 0, 0 } };
        cb.QuadPart = sizeof(payload);
        hr = IStream_CopyTo(stm, (IStream *)&dst, cb, &r, &w);
        CHECK(hr == S_OK && dst.write_calls == 1 && dst.cap_len == sizeof(payload) &&
              memcmp(dst.captured, payload, sizeof(payload)) == 0,
              "ole32_storage Stream::CopyTo hr=0x%lx calls=%d len=%lu", (unsigned long)hr, dst.write_calls, (unsigned long)dst.cap_len);
        IStream_Release(stm);
    }

    IStorage *sub = NULL;
    hr = IStorage_CreateStorage(stg, L"sub_stg", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &sub);
    CHECK(hr == S_OK && sub != NULL, "IStorage::CreateStorage");
    if (sub) IStorage_Release(sub);

    CaptureStream fstm;
    cap_init(&fstm, "ole32_storage copy_one_foreign buf", TRUE);
    CaptureStorage fstg;
    memset(&fstg, 0, sizeof(fstg));
    fstg.lpVtbl = &g_cstg_vtbl;
    fstg.refs = 1;
    fstg.child_stream = &fstm;

    hr = IStorage_CopyTo(stg, 0, NULL, NULL, (IStorage *)&fstg);
    CHECK(hr == S_OK && fstg.create_stream_calls == 1 && fstg.create_storage_calls == 1 &&
          fstm.write_calls == 1 && fstm.cap_len == sizeof(payload) &&
          memcmp(fstm.captured, payload, sizeof(payload)) == 0,
          "ole32_storage Storage::CopyTo foreign hr=0x%lx cstm=%d cstg=%d w=%d",
          (unsigned long)hr, fstg.create_stream_calls, fstg.create_storage_calls, fstm.write_calls);

    cap_init(&fstm, "ole32_storage MoveElementTo foreign buf", TRUE);
    fstg.create_stream_calls = 0;
    hr = IStorage_MoveElementTo(stg, L"data_stm", (IStorage *)&fstg, L"moved_stm", STGMOVE_COPY);
    CHECK(hr == S_OK && fstg.create_stream_calls == 1 && fstm.write_calls == 1 &&
          fstm.cap_len == sizeof(payload) && memcmp(fstm.captured, payload, sizeof(payload)) == 0,
          "ole32_storage MoveElementTo foreign hr=0x%lx", (unsigned long)hr);

    IStorage_Release(stg);
}

/* =========================================================================
 * 2 & 3. src/shlwapi.cpp & src/shlwapi_stream.cpp
 * ========================================================================= */

static void test_shlwapi_streams(void)
{
    HMODULE sh = LoadLibraryA("shlwapi.dll");
    CHECK(sh != NULL, "LoadLibrary shlwapi.dll");
    if (!sh) return;

    typedef IStream *(WINAPI *pfn_SHCreateMemStream)(const BYTE *, UINT);
    typedef HRESULT (WINAPI *pfn_SHCreateStreamOnFileW)(LPCWSTR, DWORD, IStream **);
    typedef HRESULT (WINAPI *pfn_SHReadDataBlockList)(IStream *, void **);
    typedef void (WINAPI *pfn_SHFreeDataBlockList)(void *);

    pfn_SHCreateMemStream pMem = (pfn_SHCreateMemStream)(void *)GetProcAddress(sh, "SHCreateMemStream");
    pfn_SHCreateStreamOnFileW pFile = (pfn_SHCreateStreamOnFileW)(void *)GetProcAddress(sh, "SHCreateStreamOnFileW");
    pfn_SHReadDataBlockList pReadDB = (pfn_SHReadDataBlockList)(void *)GetProcAddress(sh, (LPCSTR)(ULONG_PTR)18);
    pfn_SHFreeDataBlockList pFreeDB = (pfn_SHFreeDataBlockList)(void *)GetProcAddress(sh, (LPCSTR)(ULONG_PTR)19);

    const char payload[] = "SHLWAPI_MEM_AND_FILE_STREAM_1440";
    if (pMem) {
        IStream *ms = pMem((const BYTE *)payload, (UINT)sizeof(payload));
        CHECK(ms != NULL, "SHCreateMemStream");
        if (ms) {
            CaptureStream dst;
            cap_init(&dst, "shlwapi Stream::CopyTo", TRUE);
            ULARGE_INTEGER cb; cb.QuadPart = sizeof(payload);
            HRESULT hr = IStream_CopyTo(ms, (IStream *)&dst, cb, NULL, NULL);
            CHECK(hr == S_OK && dst.write_calls == 1 && dst.cap_len == sizeof(payload) &&
                  memcmp(dst.captured, payload, sizeof(payload)) == 0,
                  "shlwapi Stream::CopyTo hr=0x%lx calls=%d", (unsigned long)hr, dst.write_calls);
            IStream_Release(ms);
        }
    }

    if (pFile) {
        WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        GetTempFileNameW(tmpdir, L"h16", 0, tmpfile);
        IStream *fs = NULL;
        HRESULT hr = pFile(tmpfile, STGM_CREATE | STGM_READWRITE | STGM_SHARE_DENY_NONE, &fs);
        CHECK(hr == S_OK && fs != NULL, "SHCreateStreamOnFileW hr=0x%lx", (unsigned long)hr);
        if (fs) {
            ULONG wr = 0;
            IStream_Write(fs, payload, (ULONG)sizeof(payload), &wr);
            LARGE_INTEGER z = { { 0, 0 } };
            IStream_Seek(fs, z, STREAM_SEEK_SET, NULL);
            CaptureStream dst;
            cap_init(&dst, "shlwapi_stream FileStream::CopyTo", TRUE);
            ULARGE_INTEGER cb; cb.QuadPart = sizeof(payload);
            hr = IStream_CopyTo(fs, (IStream *)&dst, cb, NULL, NULL);
            CHECK(hr == S_OK && dst.write_calls == 1 && dst.cap_len == sizeof(payload) &&
                  memcmp(dst.captured, payload, sizeof(payload)) == 0,
                  "shlwapi_stream FileStream::CopyTo hr=0x%lx calls=%d", (unsigned long)hr, dst.write_calls);
            IStream_Release(fs);
        }
        DeleteFileW(tmpfile);
    }

    if (pReadDB && pFreeDB) {
        DWORD blob[5] = { 16u, 0xA0000001u, 0x11223344u, 0x55667788u, 0u };
        CaptureStream src;
        cap_init(&src, "shlwapi_stream SHReadDataBlockList scratch", FALSE);
        src.read_src = (const BYTE *)blob;
        src.read_len = sizeof(blob);
        void *list = NULL;
        HRESULT hr = pReadDB((IStream *)&src, &list);
        CHECK(hr == S_OK && list != NULL && src.read_calls >= 2,
              "SHReadDataBlockList hr=0x%lx calls=%d", (unsigned long)hr, src.read_calls);
        if (list) pFreeDB(list);
    }

    FreeLibrary(sh);
}

/* =========================================================================
 * 4. src/shell32_menu.cpp (GetAttributesOf + GetUIObjectOf PIDLs & IIDs)
 * ========================================================================= */

static const GUID kIID_IDataObject     = { 0x0000010e, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IContextMenu    = { 0x000214e4, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IShellFolder    = { 0x000214e6, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct MockSF MockSF;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(MockSF *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(MockSF *);
    ULONG   (STDMETHODCALLTYPE *Release)(MockSF *);
    HRESULT (STDMETHODCALLTYPE *ParseDisplayName)(MockSF *, HWND, void *, LPWSTR, ULONG *, void **, ULONG *);
    HRESULT (STDMETHODCALLTYPE *EnumObjects)(MockSF *, HWND, DWORD, void **);
    HRESULT (STDMETHODCALLTYPE *BindToObject)(MockSF *, const void *, void *, REFIID, void **);
    HRESULT (STDMETHODCALLTYPE *BindToStorage)(MockSF *, const void *, void *, REFIID, void **);
    HRESULT (STDMETHODCALLTYPE *CompareIDs)(MockSF *, LPARAM, const void *, const void *);
    HRESULT (STDMETHODCALLTYPE *CreateViewObject)(MockSF *, HWND, REFIID, void **);
    HRESULT (STDMETHODCALLTYPE *GetAttributesOf)(MockSF *, UINT, const void **, ULONG *);
    HRESULT (STDMETHODCALLTYPE *GetUIObjectOf)(MockSF *, HWND, UINT, const void **, REFIID, UINT *, void **);
    HRESULT (STDMETHODCALLTYPE *GetDisplayNameOf)(MockSF *, const void *, DWORD, void *);
    HRESULT (STDMETHODCALLTYPE *SetNameOf)(MockSF *, HWND, const void *, LPCWSTR, DWORD, void **);
} MockSFVtbl;

struct MockSF {
    const MockSFVtbl *lpVtbl;
    LONG refs;
    int get_attrs_calls;
    int get_ui_calls;
    int qi_calls;
};

static HRESULT STDMETHODCALLTYPE msf_qi(MockSF *self, REFIID riid, void **ppv)
{
    self->qi_calls++;
    check_guest_vm(riid, "shell32_menu IShellFolder::QueryInterface riid");
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IShellFolder)) {
        *ppv = self;
        InterlockedIncrement(&self->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE msf_addref(MockSF *self) { return (ULONG)InterlockedIncrement(&self->refs); }
static ULONG STDMETHODCALLTYPE msf_release(MockSF *self) { return (ULONG)InterlockedDecrement(&self->refs); }
static HRESULT STDMETHODCALLTYPE msf_parse(MockSF *s, HWND h, void *b, LPWSTR n, ULONG *e, void **p, ULONG *a)
{ (void)s;(void)h;(void)b;(void)n;(void)e;(void)p;(void)a; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE msf_enum(MockSF *s, HWND h, DWORD f, void **pp)
{ (void)s;(void)h;(void)f;(void)pp; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE msf_bindo(MockSF *s, const void *p, void *b, REFIID r, void **pp)
{ (void)s;(void)p;(void)b;(void)r;(void)pp; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE msf_binds(MockSF *s, const void *p, void *b, REFIID r, void **pp)
{ (void)s;(void)p;(void)b;(void)r;(void)pp; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE msf_cmp(MockSF *s, LPARAM l, const void *a, const void *b)
{ (void)s;(void)l;(void)a;(void)b; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE msf_cvo(MockSF *s, HWND h, REFIID r, void **pp)
{ (void)s;(void)h;(void)r;(void)pp; return E_NOTIMPL; }

static void verify_staged_pidls(UINT cidl, const void **apidl, const char *ctx)
{
    CHECK(cidl == 2, "%s: cidl=%u expected 2", ctx, cidl);
    check_in_guest_heap(apidl, ctx);
    if (!apidl || cidl != 2) return;
    check_in_guest_heap(apidl[0], ctx);
    check_in_guest_heap(apidl[1], ctx);
    const BYTE *p0 = (const BYTE *)apidl[0];
    const BYTE *p1 = (const BYTE *)apidl[1];
    CHECK(p0[0] == 4 && p0[1] == 0 && p0[2] == 'A' && p0[3] == 'B' && p0[4] == 0 && p0[5] == 0,
          "%s: pidl[0] bytes mismatch", ctx);
    CHECK(p1[0] == 4 && p1[1] == 0 && p1[2] == 'C' && p1[3] == 'D' && p1[4] == 0 && p1[5] == 0,
          "%s: pidl[1] bytes mismatch", ctx);
}

static HRESULT STDMETHODCALLTYPE msf_attrs(MockSF *self, UINT cidl, const void **apidl, ULONG *rgf)
{
    self->get_attrs_calls++;
    verify_staged_pidls(cidl, apidl, "shell32_menu GetAttributesOf");
    if (rgf) *rgf = 0;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE msf_uiobj(MockSF *self, HWND hwnd, UINT cidl, const void **apidl, REFIID riid, UINT *res, void **ppv)
{
    (void)hwnd; (void)res;
    self->get_ui_calls++;
    verify_staged_pidls(cidl, apidl, "shell32_menu GetUIObjectOf");
    check_guest_vm(riid, "shell32_menu GetUIObjectOf riid");
    CHECK(riid && IsEqualIID(riid, &kIID_IDataObject), "shell32_menu GetUIObjectOf IID_IDataObject");
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE msf_disp(MockSF *s, const void *p, DWORD f, void *n)
{ (void)s;(void)p;(void)f;(void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE msf_setname(MockSF *s, HWND h, const void *p, LPCWSTR n, DWORD f, void **pp)
{ (void)s;(void)h;(void)p;(void)n;(void)f;(void)pp; return E_NOTIMPL; }

static const MockSFVtbl g_msf_vtbl = {
    msf_qi, msf_addref, msf_release, msf_parse, msf_enum, msf_bindo, msf_binds,
    msf_cmp, msf_cvo, msf_attrs, msf_uiobj, msf_disp, msf_setname
};

static HRESULT CALLBACK dfm_dummy_cb(void *psf, HWND hwnd, void *pdtobj, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)psf; (void)hwnd; (void)pdtobj; (void)msg; (void)wp; (void)lp;
    return S_OK;
}

typedef struct IContextMenuMin IContextMenuMin;
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IContextMenuMin *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IContextMenuMin *);
    ULONG   (STDMETHODCALLTYPE *Release)(IContextMenuMin *);
    HRESULT (STDMETHODCALLTYPE *QueryContextMenu)(IContextMenuMin *, HMENU, UINT, UINT, UINT, UINT);
} IContextMenuMinVtbl;
struct IContextMenuMin { const IContextMenuMinVtbl *lpVtbl; };

static void test_shell32_menu(void)
{
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    CHECK(sh32 != NULL, "LoadLibrary shell32.dll");
    if (!sh32) return;
    typedef HRESULT (WINAPI *pfn_CDefFolderMenu_Create2)(const void *, HWND, UINT, const void **, void *, void *, UINT, const HKEY *, void **);
    pfn_CDefFolderMenu_Create2 pCreate = (pfn_CDefFolderMenu_Create2)(void *)GetProcAddress(sh32, "CDefFolderMenu_Create2");
    CHECK(pCreate != NULL, "GetProcAddress CDefFolderMenu_Create2");
    if (!pCreate) { FreeLibrary(sh32); return; }

    MockSF sf;
    memset(&sf, 0, sizeof(sf));
    sf.lpVtbl = &g_msf_vtbl;
    sf.refs = 1;

    static const BYTE pidl0[6] = { 4, 0, 'A', 'B', 0, 0 };
    static const BYTE pidl1[6] = { 4, 0, 'C', 'D', 0, 0 };
    const void *apidl[2] = { pidl0, pidl1 };

    IContextMenuMin *pcm = NULL;
    HRESULT hr = pCreate(NULL, NULL, 2, apidl, &sf, (void *)dfm_dummy_cb, 0, NULL, (void **)&pcm);
    CHECK(hr == S_OK && pcm != NULL, "CDefFolderMenu_Create2 hr=0x%lx", (unsigned long)hr);
    if (pcm) {
        HMENU hm = CreatePopupMenu();
        hr = pcm->lpVtbl->QueryContextMenu(pcm, hm, 0, 1, 100, 0);
        CHECK(SUCCEEDED(hr), "QueryContextMenu hr=0x%lx", (unsigned long)hr);
        CHECK(sf.get_attrs_calls >= 1, "shell32_menu GetAttributesOf called (%d)", sf.get_attrs_calls);
        CHECK(sf.get_ui_calls >= 1, "shell32_menu GetUIObjectOf called (%d)", sf.get_ui_calls);
        DestroyMenu(hm);
        pcm->lpVtbl->Release(pcm);
    }
    FreeLibrary(sh32);
}

/* =========================================================================
 * 5. src/gdi_ext.cpp (EnumICMProfilesW / EnumICMProfilesA)
 * ========================================================================= */

static int g_icm_w_hits = 0, g_icm_a_hits = 0;

static int CALLBACK icm_enum_w_cb(LPWSTR name, LPARAM lp)
{
    (void)lp;
    g_icm_w_hits++;
    check_guest_heap(name, "gdi_ext EnumICMProfilesW buf");
    CHECK(name && wcscmp(name, L"sRGB.icm") == 0, "EnumICMProfilesW name mismatch");
    return 1;
}

static int CALLBACK icm_enum_a_cb(LPSTR name, LPARAM lp)
{
    (void)lp;
    g_icm_a_hits++;
    check_guest_heap(name, "gdi_ext EnumICMProfilesA buf");
    CHECK(name && strcmp(name, "sRGB.icm") == 0, "EnumICMProfilesA name mismatch");
    return 1;
}

static void test_gdi_icm(void)
{
    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL, "CreateCompatibleDC");
    if (!hdc) return;
    CHECK(SetICMProfileW(hdc, L"sRGB.icm") != 0, "SetICMProfileW");
    g_icm_w_hits = 0;
    g_icm_a_hits = 0;
    EnumICMProfilesW(hdc, icm_enum_w_cb, 0);
    EnumICMProfilesA(hdc, icm_enum_a_cb, 0);
    CHECK(g_icm_w_hits == 1, "EnumICMProfilesW hit count=%d", g_icm_w_hits);
    CHECK(g_icm_a_hits == 1, "EnumICMProfilesA hit count=%d", g_icm_a_hits);
    DeleteDC(hdc);
}

/* =========================================================================
 * 6. src/imm.cpp (built-in ImmEnumRegisterWordW/A + custom IME A<->W paths)
 * ========================================================================= */

typedef struct {
    DWORD dwPrivateDataSize;
    DWORD fdwProperty;
    DWORD fdwConversionCaps;
    DWORD fdwSentenceCaps;
    DWORD fdwUICaps;
    DWORD fdwSCSCaps;
    DWORD fdwSelectCaps;
} IMEINFO_T;

typedef struct { DWORD dwStyle; WCHAR szDescription[32]; } STYLEBUFW_T;
typedef struct { DWORD dwStyle; char  szDescription[32]; } STYLEBUFA_T;

typedef int (WINAPI *pfn_RegWordEnumW)(LPCWSTR, DWORD, LPCWSTR, void *);
typedef int (WINAPI *pfn_RegWordEnumA)(LPCSTR, DWORD, LPCSTR, void *);

static int g_ime_want_unicode = 0;
static int g_ime_setcomp_a_hits = 0, g_ime_setcomp_w_hits = 0;
static int g_ime_reg_a_hits = 0, g_ime_reg_w_hits = 0;
static int g_ime_unreg_a_hits = 0, g_ime_unreg_w_hits = 0;
static int g_ime_enum_a_hits = 0, g_ime_enum_w_hits = 0;
static int g_ime_style_a_hits = 0, g_ime_style_w_hits = 0;

#if defined(_WIN64)
#define IME_DECL __declspec(dllexport)
#define IME_FN(name) name
#else
#define IME_DECL __attribute__((used))
#define IME_FN(name) impl_##name
__asm__(
    ".section .drectve,\"yn\"\n"
    ".ascii \" -export:ImeInquire=impl_ImeInquire@12\"\n"
    ".ascii \" -export:ImeSetCompositionString=impl_ImeSetCompositionString@24\"\n"
    ".ascii \" -export:ImeRegisterWord=impl_ImeRegisterWord@12\"\n"
    ".ascii \" -export:ImeUnregisterWord=impl_ImeUnregisterWord@12\"\n"
    ".ascii \" -export:ImeEnumRegisterWord=impl_ImeEnumRegisterWord@20\"\n"
    ".ascii \" -export:ImeGetRegisterWordStyle=impl_ImeGetRegisterWordStyle@8\"\n"
    ".text\n"
);
#endif

IME_DECL BOOL WINAPI IME_FN(ImeInquire)(IMEINFO_T *ii, void *uic, DWORD flags)
{
    (void)flags;
    memset(ii, 0, sizeof(*ii));
    if (g_ime_want_unicode) {
        ii->fdwProperty = 0x00080000u; /* IME_PROP_UNICODE */
        wcscpy((WCHAR *)uic, L"TestImeUiW");
    } else {
        ii->fdwProperty = 0;
        strcpy((char *)uic, "TestImeUiA");
    }
    return TRUE;
}

IME_DECL BOOL WINAPI IME_FN(ImeSetCompositionString)(HANDLE himc, DWORD idx, const void *c, DWORD cl, const void *r, DWORD rl)
{
    (void)himc; (void)idx;
    if (g_ime_want_unicode) {
        g_ime_setcomp_w_hits++;
        check_in_guest_heap(c, "imm ImeSetCompositionString W comp");
        check_in_guest_heap(r, "imm ImeSetCompositionString W read");
        CHECK(cl == 8 && c && memcmp(c, L"Comp", 8) == 0, "ImeSetCompositionString W comp mismatch (cl=%lu)", (unsigned long)cl);
        CHECK(rl == 8 && r && memcmp(r, L"Read", 8) == 0, "ImeSetCompositionString W read mismatch (rl=%lu)", (unsigned long)rl);
    } else {
        g_ime_setcomp_a_hits++;
        check_in_guest_heap(c, "imm ImeSetCompositionString A comp");
        check_in_guest_heap(r, "imm ImeSetCompositionString A read");
        CHECK(cl == 4 && c && memcmp(c, "Comp", 4) == 0, "ImeSetCompositionString A comp mismatch (cl=%lu)", (unsigned long)cl);
        CHECK(rl == 4 && r && memcmp(r, "Read", 4) == 0, "ImeSetCompositionString A read mismatch (rl=%lu)", (unsigned long)rl);
    }
    return TRUE;
}

IME_DECL BOOL WINAPI IME_FN(ImeRegisterWord)(const void *r, DWORD s, const void *w)
{
    (void)s;
    if (g_ime_want_unicode) {
        g_ime_reg_w_hits++;
        check_in_guest_heap(r, "imm ImeRegisterWord W reading");
        check_in_guest_heap(w, "imm ImeRegisterWord W word");
        CHECK(r && wcscmp((const WCHAR *)r, L"rdA") == 0 && w && wcscmp((const WCHAR *)w, L"wdA") == 0,
              "ImeRegisterWord W strings mismatch");
    } else {
        g_ime_reg_a_hits++;
        check_in_guest_heap(r, "imm ImeRegisterWord A reading");
        check_in_guest_heap(w, "imm ImeRegisterWord A word");
        CHECK(r && strcmp((const char *)r, "rdW") == 0 && w && strcmp((const char *)w, "wdW") == 0,
              "ImeRegisterWord A strings mismatch");
    }
    return TRUE;
}

IME_DECL BOOL WINAPI IME_FN(ImeUnregisterWord)(const void *r, DWORD s, const void *w)
{
    (void)s;
    if (g_ime_want_unicode) {
        g_ime_unreg_w_hits++;
        check_in_guest_heap(r, "imm ImeUnregisterWord W reading");
        check_in_guest_heap(w, "imm ImeUnregisterWord W word");
    } else {
        g_ime_unreg_a_hits++;
        check_in_guest_heap(r, "imm ImeUnregisterWord A reading");
        check_in_guest_heap(w, "imm ImeUnregisterWord A word");
    }
    return TRUE;
}

IME_DECL UINT WINAPI IME_FN(ImeEnumRegisterWord)(void *proc, const void *r, DWORD s, const void *w, void *d)
{
    if (g_ime_want_unicode) {
        g_ime_enum_w_hits++;
        check_in_guest_heap(r, "imm ImeEnumRegisterWord W reading");
        check_in_guest_heap(w, "imm ImeEnumRegisterWord W word");
        return (UINT)((pfn_RegWordEnumW)proc)(L"cb_rd_w", s ? s : 1, L"cb_wd_w", d);
    } else {
        g_ime_enum_a_hits++;
        check_in_guest_heap(r, "imm ImeEnumRegisterWord A reading");
        check_in_guest_heap(w, "imm ImeEnumRegisterWord A word");
        return (UINT)((pfn_RegWordEnumA)proc)("cb_rd_a", s ? s : 1, "cb_wd_a", d);
    }
}

IME_DECL UINT WINAPI IME_FN(ImeGetRegisterWordStyle)(UINT n, void *buf)
{
    if (n == 0 || !buf) return 1;
    if (g_ime_want_unicode) {
        g_ime_style_w_hits++;
        check_guest_heap(buf, "imm ImeGetRegisterWordStyle W buf");
        STYLEBUFW_T *b = (STYLEBUFW_T *)buf;
        b[0].dwStyle = 7;
        wcscpy(b[0].szDescription, L"StyleW");
        return 1;
    } else {
        g_ime_style_a_hits++;
        check_guest_heap(buf, "imm ImeGetRegisterWordStyle A buf");
        STYLEBUFA_T *b = (STYLEBUFA_T *)buf;
        b[0].dwStyle = 5;
        strcpy(b[0].szDescription, "StyleA");
        return 1;
    }
}

static int g_reg_cb_w_hits = 0, g_reg_cb_a_hits = 0;
static const WCHAR *g_exp_w_rd = NULL, *g_exp_w_wd = NULL;
static const char  *g_exp_a_rd = NULL, *g_exp_a_wd = NULL;

static int WINAPI regword_cb_w(LPCWSTR r, DWORD s, LPCWSTR w, void *d)
{
    (void)s; (void)d;
    g_reg_cb_w_hits++;
    check_in_guest_heap(r, "imm ImmEnumRegisterWordW cb reading");
    check_in_guest_heap(w, "imm ImmEnumRegisterWordW cb word");
    if (g_exp_w_rd) CHECK(r && wcscmp(r, g_exp_w_rd) == 0, "regword_cb_w reading mismatch");
    if (g_exp_w_wd) CHECK(w && wcscmp(w, g_exp_w_wd) == 0, "regword_cb_w word mismatch");
    return 1;
}

static int WINAPI regword_cb_a(LPCSTR r, DWORD s, LPCSTR w, void *d)
{
    (void)s; (void)d;
    g_reg_cb_a_hits++;
    check_in_guest_heap(r, "imm ImmEnumRegisterWordA cb reading");
    check_in_guest_heap(w, "imm ImmEnumRegisterWordA cb word");
    if (g_exp_a_rd) CHECK(r && strcmp(r, g_exp_a_rd) == 0, "regword_cb_a reading mismatch");
    if (g_exp_a_wd) CHECK(w && strcmp(w, g_exp_a_wd) == 0, "regword_cb_a word mismatch");
    return 1;
}

static void test_imm(void)
{
    HMODULE imm = LoadLibraryA("imm32.dll");
    CHECK(imm != NULL, "LoadLibrary imm32.dll");
    if (!imm) return;

    typedef HKL  (WINAPI *pfn_InstallW)(LPCWSTR, LPCWSTR);
    typedef BOOL (WINAPI *pfn_RegW)(HKL, LPCWSTR, DWORD, LPCWSTR);
    typedef BOOL (WINAPI *pfn_RegA)(HKL, LPCSTR, DWORD, LPCSTR);
    typedef UINT (WINAPI *pfn_EnumW)(HKL, pfn_RegWordEnumW, LPCWSTR, DWORD, LPCWSTR, void *);
    typedef UINT (WINAPI *pfn_EnumA)(HKL, pfn_RegWordEnumA, LPCSTR, DWORD, LPCSTR, void *);
    typedef UINT (WINAPI *pfn_StyleW)(HKL, UINT, STYLEBUFW_T *);
    typedef UINT (WINAPI *pfn_StyleA)(HKL, UINT, STYLEBUFA_T *);
    typedef HANDLE (WINAPI *pfn_CreateCtx)(void);
    typedef BOOL (WINAPI *pfn_DestroyCtx)(HANDLE);
    typedef BOOL (WINAPI *pfn_SetCompW)(HANDLE, DWORD, const void *, DWORD, const void *, DWORD);
    typedef BOOL (WINAPI *pfn_SetCompA)(HANDLE, DWORD, const void *, DWORD, const void *, DWORD);

    pfn_InstallW pInst   = (pfn_InstallW)(void *)GetProcAddress(imm, "ImmInstallIMEW");
    pfn_RegW     pRegW   = (pfn_RegW)(void *)GetProcAddress(imm, "ImmRegisterWordW");
    pfn_RegA     pRegA   = (pfn_RegA)(void *)GetProcAddress(imm, "ImmRegisterWordA");
    pfn_RegW     pUnregW = (pfn_RegW)(void *)GetProcAddress(imm, "ImmUnregisterWordW");
    pfn_RegA     pUnregA = (pfn_RegA)(void *)GetProcAddress(imm, "ImmUnregisterWordA");
    pfn_EnumW    pEnumW  = (pfn_EnumW)(void *)GetProcAddress(imm, "ImmEnumRegisterWordW");
    pfn_EnumA    pEnumA  = (pfn_EnumA)(void *)GetProcAddress(imm, "ImmEnumRegisterWordA");
    pfn_StyleW   pStyleW = (pfn_StyleW)(void *)GetProcAddress(imm, "ImmGetRegisterWordStyleW");
    pfn_StyleA   pStyleA = (pfn_StyleA)(void *)GetProcAddress(imm, "ImmGetRegisterWordStyleA");
    pfn_CreateCtx pCrCtx = (pfn_CreateCtx)(void *)GetProcAddress(imm, "ImmCreateContext");
    pfn_DestroyCtx pDsCtx = (pfn_DestroyCtx)(void *)GetProcAddress(imm, "ImmDestroyContext");
    pfn_SetCompW pSetW   = (pfn_SetCompW)(void *)GetProcAddress(imm, "ImmSetCompositionStringW");
    pfn_SetCompA pSetA   = (pfn_SetCompA)(void *)GetProcAddress(imm, "ImmSetCompositionStringA");

    /* Part A: Built-in IME ImmEnumRegisterWordW & ImmEnumRegisterWordA */
    HKL jp_hkl = (HKL)(ULONG_PTR)0xE0010411u;
    CHECK(pRegW(jp_hkl, L"yomi1440", 1, L"word1440"), "builtin ImmRegisterWordW");
    g_reg_cb_w_hits = 0; g_exp_w_rd = L"yomi1440"; g_exp_w_wd = L"word1440";
    pEnumW(jp_hkl, regword_cb_w, L"yomi1440", 1, L"word1440", NULL);
    CHECK(g_reg_cb_w_hits == 1, "builtin ImmEnumRegisterWordW hits=%d", g_reg_cb_w_hits);
    g_reg_cb_a_hits = 0; g_exp_a_rd = "yomi1440"; g_exp_a_wd = "word1440";
    pEnumA(jp_hkl, regword_cb_a, "yomi1440", 1, "word1440", NULL);
    CHECK(g_reg_cb_a_hits == 1, "builtin ImmEnumRegisterWordA hits=%d", g_reg_cb_a_hits);
    pUnregW(jp_hkl, L"yomi1440", 1, L"word1440");

    /* Part B: Custom IME DLL (self-exe exports) testing ANSI IME (W->A) and Unicode IME (A->W) */
    WCHAR exe_path[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, exe_path, MAX_PATH);
    HKL prev_kl = GetKeyboardLayout(0);
    HANDLE himc = pCrCtx();

    /* ANSI IME: W caller -> A IME */
    g_ime_want_unicode = 0;
    HKL hkl_a = pInst(exe_path, L"H16AnsiIme");
    CHECK(hkl_a != NULL, "ImmInstallIMEW ANSI");
    if (hkl_a) {
        CHECK(pRegW(hkl_a, L"rdW", 1, L"wdW"), "ANSI IME ImmRegisterWordW");
        CHECK(pUnregW(hkl_a, L"rdW", 1, L"wdW"), "ANSI IME ImmUnregisterWordW");
        g_reg_cb_w_hits = 0; g_exp_w_rd = L"cb_rd_a"; g_exp_w_wd = L"cb_wd_a";
        pEnumW(hkl_a, regword_cb_w, L"rdW", 1, L"wdW", NULL);
        CHECK(g_ime_enum_a_hits == 1 && g_reg_cb_w_hits == 1, "ANSI IME ImmEnumRegisterWordW + a2w_cb");
        STYLEBUFW_T sw[2]; memset(sw, 0, sizeof(sw));
        UINT sr = pStyleW(hkl_a, 2, sw);
        CHECK(sr == 1 && g_ime_style_a_hits == 1 && sw[0].dwStyle == 5 && wcscmp(sw[0].szDescription, L"StyleA") == 0,
              "ANSI IME ImmGetRegisterWordStyleW sr=%u", sr);
        ActivateKeyboardLayout(hkl_a, 0);
        if (himc && pSetW) {
            CHECK(pSetW(himc, 0x0009 /* SCS_SETSTR */, L"Comp", 8, L"Read", 8), "ANSI IME ImmSetCompositionStringW");
            CHECK(g_ime_setcomp_a_hits == 1, "ANSI IME ImeSetCompositionString hits=%d", g_ime_setcomp_a_hits);
        }
        CHECK(g_ime_reg_a_hits == 1 && g_ime_unreg_a_hits == 1, "ANSI IME reg/unreg hits");
    }

    /* Unicode IME: A caller -> W IME */
    g_ime_want_unicode = 1;
    HKL hkl_w = pInst(exe_path, L"H16UniIme");
    CHECK(hkl_w != NULL, "ImmInstallIMEW Unicode");
    if (hkl_w) {
        CHECK(pRegA(hkl_w, "rdA", 1, "wdA"), "Uni IME ImmRegisterWordA");
        CHECK(pUnregA(hkl_w, "rdA", 1, "wdA"), "Uni IME ImmUnregisterWordA");
        g_reg_cb_a_hits = 0; g_exp_a_rd = "cb_rd_w"; g_exp_a_wd = "cb_wd_w";
        pEnumA(hkl_w, regword_cb_a, "rdA", 1, "wdA", NULL);
        CHECK(g_ime_enum_w_hits == 1 && g_reg_cb_a_hits == 1, "Uni IME ImmEnumRegisterWordA + w2a_cb");
        STYLEBUFA_T sa[2]; memset(sa, 0, sizeof(sa));
        UINT sr = pStyleA(hkl_w, 2, sa);
        CHECK(sr == 1 && g_ime_style_w_hits == 1 && sa[0].dwStyle == 7 && strcmp(sa[0].szDescription, "StyleW") == 0,
              "Uni IME ImmGetRegisterWordStyleA sr=%u", sr);
        ActivateKeyboardLayout(hkl_w, 0);
        if (himc && pSetA) {
            CHECK(pSetA(himc, 0x0009 /* SCS_SETSTR */, "Comp", 4, "Read", 4), "Uni IME ImmSetCompositionStringA");
            CHECK(g_ime_setcomp_w_hits == 1, "Uni IME ImeSetCompositionString hits=%d", g_ime_setcomp_w_hits);
        }
        CHECK(g_ime_reg_w_hits == 1 && g_ime_unreg_w_hits == 1, "Uni IME reg/unreg hits");
    }

    if (prev_kl) ActivateKeyboardLayout(prev_kl, 0);
    if (himc) pDsCtx(himc);
    FreeLibrary(imm);
}

/* =========================================================================
 * 7. src/prntvpt.cpp (write_stream_consume -> guest IStream::Write)
 * ========================================================================= */

static void test_prntvpt(void)
{
    HMODULE hm = LoadLibraryA("prntvpt.dll");
    CHECK(hm != NULL, "LoadLibrary prntvpt.dll");
    if (!hm) return;

    typedef HRESULT (WINAPI *pfn_Open)(LPCWSTR, DWORD, HANDLE *);
    typedef HRESULT (WINAPI *pfn_Close)(HANDLE);
    typedef HRESULT (WINAPI *pfn_DM2PT)(HANDLE, ULONG, DEVMODEW *, DWORD, IStream *);

    pfn_Open pOpen = (pfn_Open)(void *)GetProcAddress(hm, "PTOpenProvider");
    pfn_Close pClose = (pfn_Close)(void *)GetProcAddress(hm, "PTCloseProvider");
    pfn_DM2PT pDM2PT = (pfn_DM2PT)(void *)GetProcAddress(hm, "PTConvertDevModeToPrintTicket");

    HANDLE hpt = NULL;
    HRESULT hr = pOpen ? pOpen(L"Microsoft Print to PDF", 1, &hpt) : E_FAIL;
    CHECK(hr == S_OK && hpt != NULL, "PTOpenProvider hr=0x%lx", (unsigned long)hr);
    if (hpt) {
        DEVMODEW dm;
        memset(&dm, 0, sizeof(dm));
        dm.dmSize = sizeof(dm);
        dm.dmFields = DM_PAPERSIZE | DM_COPIES;
        dm.dmPaperSize = DMPAPER_A4;
        dm.dmCopies = 2;

        CaptureStream dst;
        cap_init(&dst, "prntvpt write_stream_consume", TRUE);
        hr = pDM2PT(hpt, sizeof(dm), &dm, 2 /* kPTJobScope */, (IStream *)&dst);
        CHECK(hr == S_OK && dst.write_calls >= 1 && dst.cap_len > 50,
              "PTConvertDevModeToPrintTicket hr=0x%lx calls=%d len=%lu",
              (unsigned long)hr, dst.write_calls, (unsigned long)dst.cap_len);
        dst.captured[dst.cap_len < sizeof(dst.captured) ? dst.cap_len : sizeof(dst.captured) - 1] = 0;
        CHECK(strstr((const char *)dst.captured, "PrintTicket") != NULL, "prntvpt XML content");
        pClose(hpt);
    }
    FreeLibrary(hm);
}

/* =========================================================================
 * 8. src/xps.cpp (SeekableBufferStream::CopyTo + CreateStreamSenderOnIStream)
 * ========================================================================= */

typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    int qi_calls;
} ProbeUnk;

static HRESULT STDMETHODCALLTYPE punk_qi(IUnknown *iface, REFIID riid, void **ppv)
{
    ProbeUnk *u = (ProbeUnk *)iface;
    u->qi_calls++;
    check_guest_vm(riid, "xps CreateStreamSenderOnIStream QI riid");
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE punk_addref(IUnknown *iface) { return (ULONG)InterlockedIncrement(&((ProbeUnk *)iface)->refs); }
static ULONG STDMETHODCALLTYPE punk_release(IUnknown *iface) { return (ULONG)InterlockedDecrement(&((ProbeUnk *)iface)->refs); }
static const IUnknownVtbl g_punk_vtbl = { punk_qi, punk_addref, punk_release };

static void test_xps(void)
{
    HMODULE hm = LoadLibraryA("xpssvcs.dll");
    CHECK(hm != NULL, "LoadLibrary xpssvcs.dll");
    if (!hm) return;

    typedef HRESULT (WINAPI *pfn_CreateSeekableBuffer)(IUnknown *, void **);
    typedef HRESULT (WINAPI *pfn_CreateStreamSenderOnIStream)(IUnknown *, void **);

    pfn_CreateSeekableBuffer pBuf = (pfn_CreateSeekableBuffer)(void *)GetProcAddress(hm, "CreateSeekableBuffer");
    pfn_CreateStreamSenderOnIStream pSend = (pfn_CreateStreamSenderOnIStream)(void *)GetProcAddress(hm, "CreateStreamSenderOnIStream");

    IStream *sbs = NULL;
    HRESULT hr = pBuf ? pBuf(NULL, (void **)&sbs) : E_FAIL;
    CHECK(hr == S_OK && sbs != NULL, "CreateSeekableBuffer hr=0x%lx", (unsigned long)hr);
    if (sbs) {
        const char payload[] = "XPS_SEEKABLE_BUFFER_COPYTO_1440";
        ULONG wr = 0;
        hr = IStream_Write(sbs, payload, (ULONG)sizeof(payload), &wr);
        CHECK(hr == S_OK && wr == sizeof(payload), "SeekableBuffer::Write");
        LARGE_INTEGER z = { { 0, 0 } };
        IStream_Seek(sbs, z, STREAM_SEEK_SET, NULL);

        CaptureStream dst;
        cap_init(&dst, "xps SeekableBufferStream::CopyTo", TRUE);
        ULARGE_INTEGER cb; cb.QuadPart = sizeof(payload);
        hr = IStream_CopyTo(sbs, (IStream *)&dst, cb, NULL, NULL);
        CHECK(hr == S_OK && dst.write_calls == 1 && dst.cap_len == sizeof(payload) &&
              memcmp(dst.captured, payload, sizeof(payload)) == 0,
              "xps SeekableBufferStream::CopyTo hr=0x%lx calls=%d", (unsigned long)hr, dst.write_calls);
        IStream_Release(sbs);
    }

    if (pSend) {
        ProbeUnk u = { &g_punk_vtbl, 1, 0 };
        void *out = NULL;
        hr = pSend((IUnknown *)&u, &out);
        CHECK(hr == E_NOINTERFACE && u.qi_calls >= 2, "xps CreateStreamSenderOnIStream QI calls=%d", u.qi_calls);
    }
    FreeLibrary(hm);
}

/* =========================================================================
 * 9. src/ui_satellites.cpp (compstui cpsui_page_dlgproc view + PROPSHEETUI_INFO)
 * ========================================================================= */

struct psui_info_min {
    WORD cbSize;
    WORD Version;
    WORD Flags;
    WORD Reason;
    HANDLE hComPropSheet;
    LONG_PTR (WINAPI *pfnComPropSheet)(HANDLE, UINT, LPARAM, LPARAM);
    LPARAM lParamInit;
    ULONG_PTR UserData;
    ULONG_PTR Result;
};

#pragma pack(push, 2)
struct {
    DLGTEMPLATE dt;
    WORD menu, cls, title;
} static const g_cpsui_dlg_tmpl = {
    { WS_CHILD | WS_CAPTION, 0, 0, 0, 0, 100, 60 }, 0, 0, 0
};
#pragma pack(pop)

static int g_cpsui_dlg_hits = 0;
static int g_cpsui_root_hits = 0;
static int g_cpsui_child_hits = 0;

static INT_PTR CALLBACK cpsui_test_dlgproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp;
    if (msg == WM_INITDIALOG) {
        g_cpsui_dlg_hits++;
        check_guest_heap((const void *)lp, "ui_satellites cpsui_page_dlgproc view");
        const PROPSHEETPAGEW *psp = (const PROPSHEETPAGEW *)lp;
        CHECK(psp && psp->dwSize == sizeof(PROPSHEETPAGEW) && psp->pfnDlgProc == cpsui_test_dlgproc,
              "cpsui_page_dlgproc view PSP header mismatch");
        PostMessageW(GetParent(hwnd), PSM_PRESSBUTTON, PSBTN_OK, 0);
        return TRUE;
    }
    return FALSE;
}

static LONG WINAPI cpsui_child_cb(struct psui_info_min *info, LPARAM lp)
{
    (void)lp;
    g_cpsui_child_hits++;
    check_guest_heap(info, "ui_satellites child PROPSHEETUI_INFO");
    return 1;
}

static LONG WINAPI cpsui_root_cb(struct psui_info_min *info, LPARAM lp)
{
    (void)lp;
    g_cpsui_root_hits++;
    check_guest_heap(info, "ui_satellites root PROPSHEETUI_INFO");
    if (info->Reason == 0 /* PROPSHEETUI_REASON_INIT */ && info->pfnComPropSheet) {
        PROPSHEETPAGEW psp;
        memset(&psp, 0, sizeof(psp));
        psp.dwSize = sizeof(psp);
        psp.dwFlags = PSP_DLGINDIRECT;
        psp.pResource = &g_cpsui_dlg_tmpl.dt;
        psp.pfnDlgProc = cpsui_test_dlgproc;
        LONG_PTR pid = info->pfnComPropSheet(info->hComPropSheet, 1 /* CPSFUNC_ADD_PROPSHEETPAGEW */, (LPARAM)&psp, 0);
        CHECK(pid != 0, "CPSFUNC_ADD_PROPSHEETPAGEW returned 0");
        LONG_PTR cid = info->pfnComPropSheet(info->hComPropSheet, 5 /* CPSFUNC_ADD_PFNPROPSHEETUIW */, (LPARAM)cpsui_child_cb, 77);
        CHECK(cid != 0, "CPSFUNC_ADD_PFNPROPSHEETUIW returned 0");
        info->pfnComPropSheet(info->hComPropSheet, 9 /* CPSFUNC_SET_RESULT */, 0, 1 /* CPSUI_OK */);
    }
    return 1;
}

static void test_ui_satellites(void)
{
    HMODULE hcp = LoadLibraryA("compstui.dll");
    CHECK(hcp != NULL, "LoadLibrary compstui.dll");
    if (!hcp) return;
    typedef LONG (WINAPI *pfn_CPSUIW)(HWND, void *, LPARAM, DWORD *);
    pfn_CPSUIW pW = (pfn_CPSUIW)(void *)GetProcAddress(hcp, "CommonPropertySheetUIW");
    CHECK(pW != NULL, "GetProcAddress CommonPropertySheetUIW");
    if (pW) {
        DWORD res = 0;
        LONG r = pW(NULL, (void *)cpsui_root_cb, 123, &res);
        CHECK(r == 1 && res == 1, "CommonPropertySheetUIW r=%ld res=%lu", r, (unsigned long)res);
        CHECK(g_cpsui_root_hits >= 4, "cpsui_root_cb hits=%d", g_cpsui_root_hits);
        CHECK(g_cpsui_child_hits >= 2, "cpsui_child_cb hits=%d", g_cpsui_child_hits);
        CHECK(g_cpsui_dlg_hits == 1, "cpsui_test_dlgproc WM_INITDIALOG hits=%d", g_cpsui_dlg_hits);
    }
    FreeLibrary(hcp);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_ole32_storage();
    test_shlwapi_streams();
    test_shell32_menu();
    test_gdi_icm();
    test_imm();
    test_prntvpt();
    test_xps();
    test_ui_satellites();
    CoUninitialize();

    if (g_fails == 0) {
        printf("test_h16_rodui_1440: ALL OK\n");
        return 0;
    }
    fprintf(stderr, "test_h16_rodui_1440: %d FAILURES\n", g_fails);
    return 1;
}
