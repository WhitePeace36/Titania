#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

static void make_temp_path(WCHAR *out, size_t cch, const WCHAR *suffix)
{
    WCHAR dir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, dir);
    if (!n || n >= MAX_PATH) wcscpy(dir, L"C:\\");
    _snwprintf(out, cch, L"%sh51_abi1_uni2_%lu_%s", dir, (unsigned long)GetCurrentProcessId(), suffix);
    out[cch - 1] = 0;
}

/* 1. H51-ABI-01: non-LAA i386 host-IO modules (WriteConsoleW, D3DReadFileToBlob, GdipCreateMetafileFromFile, apphelp SDB) */
static void test_h51_abi01_host_io(void)
{
    /* WriteConsoleW >15B UTF-8 string (exercises write_console_w_host -> tt_file_write_host when attached to console/TTY) */
    HANDLE hCon = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                            NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    if (hCon && hCon != INVALID_HANDLE_VALUE) {
        const WCHAR msg[] = L"H51-ABI-01 WriteConsoleW non-LAA i386 >15B payload check OK!";
        DWORD written = 0;
        BOOL ok = WriteConsoleW(hCon, msg, (DWORD)(wcslen(msg)), &written, NULL);
        CHECK(ok && written == (DWORD)wcslen(msg), "WriteConsoleW failed: ok=%d written=%lu gle=%lu", ok, written, GetLastError());
        CloseHandle(hCon);
    }

    /* D3DReadFileToBlob (src/d3dcompiler.cpp:228) */
    HMODULE d3dc = LoadLibraryW(L"d3dcompiler_47.dll");
    CHECK(d3dc != NULL, "LoadLibraryW(d3dcompiler_47.dll) failed");
    if (d3dc) {
        typedef HRESULT (WINAPI *pfn_ReadFileToBlob)(LPCWSTR, void **);
        typedef struct ID3DBlobVtbl_T {
            HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
            ULONG (WINAPI *AddRef)(void *);
            ULONG (WINAPI *Release)(void *);
            void *(WINAPI *GetBufferPointer)(void *);
            SIZE_T (WINAPI *GetBufferSize)(void *);
        } ID3DBlobVtbl_T;
        typedef struct ID3DBlob_T { const ID3DBlobVtbl_T *lpVtbl; } ID3DBlob_T;
        pfn_ReadFileToBlob fnRead = (pfn_ReadFileToBlob)GetProcAddress(d3dc, "D3DReadFileToBlob");
        CHECK(fnRead != NULL, "D3DReadFileToBlob missing");
        if (fnRead) {
            WCHAR path[MAX_PATH];
            make_temp_path(path, MAX_PATH, L"blob.bin");
            HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(blob.bin) failed");
            if (hf != INVALID_HANDLE_VALUE) {
                char payload[256];
                for (int i = 0; i < 256; i++) payload[i] = (char)(i ^ 0x5A);
                DWORD wr = 0;
                CHECK(WriteFile(hf, payload, sizeof(payload), &wr, NULL) && wr == sizeof(payload), "WriteFile(blob.bin) failed");
                CloseHandle(hf);

                ID3DBlob_T *blob = NULL;
                HRESULT hr = fnRead(path, (void **)&blob);
                CHECK(SUCCEEDED(hr) && blob != NULL, "D3DReadFileToBlob failed: hr=0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && blob) {
                    SIZE_T sz = blob->lpVtbl->GetBufferSize(blob);
                    void *ptr = blob->lpVtbl->GetBufferPointer(blob);
                    CHECK(sz == sizeof(payload) && ptr && memcmp(ptr, payload, sizeof(payload)) == 0,
                          "D3DReadFileToBlob content mismatch (sz=%u)", (unsigned)sz);
                    blob->lpVtbl->Release(blob);
                }
                DeleteFileW(path);
            }
        }
        FreeLibrary(d3dc);
    }

    /* GdipCreateMetafileFromFile (src/gdiplus_metafile.cpp:982) */
    HMODULE gdip = LoadLibraryW(L"gdiplus.dll");
    CHECK(gdip != NULL, "LoadLibraryW(gdiplus.dll) failed");
    if (gdip) {
        typedef struct GdiplusStartupInput_T {
            UINT32 GdiplusVersion;
            void *DebugEventCallback;
            BOOL SuppressBackgroundThread;
            BOOL SuppressExternalCodecs;
        } GdiplusStartupInput_T;
        typedef int (WINAPI *pfn_Startup)(ULONG_PTR *, const GdiplusStartupInput_T *, void *);
        typedef void (WINAPI *pfn_Shutdown)(ULONG_PTR);
        typedef int (WINAPI *pfn_CreateMeta)(LPCWSTR, void **);
        typedef int (WINAPI *pfn_DisposeImg)(void *);
        pfn_Startup fnStart = (pfn_Startup)GetProcAddress(gdip, "GdiplusStartup");
        pfn_Shutdown fnStop = (pfn_Shutdown)GetProcAddress(gdip, "GdiplusShutdown");
        pfn_CreateMeta fnMeta = (pfn_CreateMeta)GetProcAddress(gdip, "GdipCreateMetafileFromFile");
        pfn_DisposeImg fnDisp = (pfn_DisposeImg)GetProcAddress(gdip, "GdipDisposeImage");
        CHECK(fnStart && fnStop && fnMeta && fnDisp, "gdiplus exports missing");
        if (fnStart && fnStop && fnMeta && fnDisp) {
            ULONG_PTR tok = 0;
            GdiplusStartupInput_T in = { 1, NULL, FALSE, FALSE };
            if (fnStart(&tok, &in, NULL) == 0) {
                /* Minimal valid standard WMF (type=1 memory, hdrSize=9 words, ver=0x0300, fileSize=12 words, EOF record) */
                static const uint16_t min_wmf[12] = {
                    1, 9, 0x0300, 12, 0, 0, 3, 0, 0,
                    3, 0, 0 /* META_EOF (size=3 words, func=0) */
                };
                WCHAR path[MAX_PATH];
                make_temp_path(path, MAX_PATH, L"test.wmf");
                HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hf != INVALID_HANDLE_VALUE) {
                    DWORD wr = 0;
                    WriteFile(hf, min_wmf, sizeof(min_wmf), &wr, NULL);
                    CloseHandle(hf);
                    void *mf = NULL;
                    int st = fnMeta(path, &mf);
                    CHECK(st == 0 && mf != NULL, "GdipCreateMetafileFromFile failed: st=%d", st);
                    if (mf) fnDisp(mf);
                    DeleteFileW(path);
                }
                fnStop(tok);
            }
        }
        FreeLibrary(gdip);
    }

    /* apphelp.dll SdbCreateDatabase + SdbOpenDatabase (src/apphelp.cpp:1002) */
    HMODULE ah = LoadLibraryW(L"apphelp.dll");
    if (ah) {
        typedef void *(WINAPI *pfn_CreateDb)(LPCWSTR, DWORD);
        typedef void (WINAPI *pfn_CloseW)(void *);
        typedef void *(WINAPI *pfn_OpenDb)(LPCWSTR, DWORD);
        typedef void (WINAPI *pfn_Close)(void *);
        pfn_CreateDb fnCr = (pfn_CreateDb)GetProcAddress(ah, "SdbCreateDatabase");
        pfn_CloseW fnCw = (pfn_CloseW)GetProcAddress(ah, "SdbCloseDatabaseWrite");
        pfn_OpenDb fnOp = (pfn_OpenDb)GetProcAddress(ah, "SdbOpenDatabase");
        pfn_Close fnCl = (pfn_Close)GetProcAddress(ah, "SdbCloseDatabase");
        if (fnCr && fnCw && fnOp && fnCl) {
            WCHAR path[MAX_PATH];
            make_temp_path(path, MAX_PATH, L"test.sdb");
            void *wdb = fnCr(path, 0 /* DOS_PATH */);
            CHECK(wdb != NULL, "SdbCreateDatabase failed");
            if (wdb) {
                fnCw(wdb);
                void *rdb = fnOp(path, 0 /* DOS_PATH */);
                CHECK(rdb != NULL, "SdbOpenDatabase failed: gle=%lu", GetLastError());
                if (rdb) fnCl(rdb);
                DeleteFileW(path);
            }
        }
        FreeLibrary(ah);
    }
}

/* Memory IStream helper for H51-AV-04 DoS resistance tests */
typedef struct MemStm {
    const IStreamVtbl *lpVtbl;
    LONG ref;
    const uint8_t *data;
    size_t len;
    size_t pos;
    uint64_t fake_stat_size;
} MemStm;

static HRESULT WINAPI ms_QI(IStream *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        *out = s;
        s->lpVtbl->AddRef(s);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_AddRef(IStream *s) { return (ULONG)InterlockedIncrement(&((MemStm *)s)->ref); }
static ULONG WINAPI ms_Release(IStream *s) { return (ULONG)InterlockedDecrement(&((MemStm *)s)->ref); }
static HRESULT WINAPI ms_Read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    MemStm *m = (MemStm *)s;
    size_t avail = m->pos < m->len ? m->len - m->pos : 0;
    ULONG take = cb < avail ? cb : (ULONG)avail;
    if (take) memcpy(pv, m->data + m->pos, take);
    m->pos += take;
    if (pcbRead) *pcbRead = take;
    return take == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI ms_Write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten) { (void)s; (void)pv; (void)cb; (void)pcbWritten; return E_NOTIMPL; }
static HRESULT WINAPI ms_Seek(IStream *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newPos)
{
    MemStm *m = (MemStm *)s;
    int64_t base = origin == 0 ? 0 : (origin == 1 ? (int64_t)m->pos : (int64_t)m->len);
    int64_t np = base + move.QuadPart;
    if (np < 0) return STG_E_INVALIDFUNCTION;
    m->pos = (size_t)np;
    if (newPos) newPos->QuadPart = (uint64_t)m->pos;
    return S_OK;
}
static HRESULT WINAPI ms_SetSize(IStream *s, ULARGE_INTEGER sz) { (void)s; (void)sz; return E_NOTIMPL; }
static HRESULT WINAPI ms_CopyTo(IStream *s, IStream *dst, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)dst; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ms_Commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI ms_Revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ms_Lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ms_Unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ms_Stat(IStream *s, STATSTG *st, DWORD flags)
{
    (void)flags;
    MemStm *m = (MemStm *)s;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = m->fake_stat_size ? m->fake_stat_size : (uint64_t)m->len;
    return S_OK;
}
static HRESULT WINAPI ms_Clone(IStream *s, IStream **out) { (void)s; (void)out; return E_NOTIMPL; }

static const IStreamVtbl g_ms_vtbl = {
    ms_QI, ms_AddRef, ms_Release, ms_Read, ms_Write, ms_Seek, ms_SetSize,
    ms_CopyTo, ms_Commit, ms_Revert, ms_Lock, ms_Unlock, ms_Stat, ms_Clone
};

/* 2. H51-AV-04: shelllink & comctl32 truncated-huge-header DoS resistance */
static void test_h51_av04_stream_dos(void)
{
    static const CLSID clsid_shelllink = { 0x00021401, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
    static const IID iid_persist_stm   = { 0x00000109, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
    IPersistStream *ps = NULL;
    HRESULT hr = CoCreateInstance(&clsid_shelllink, NULL, CLSCTX_INPROC_SERVER, &iid_persist_stm, (void **)&ps);
    CHECK(SUCCEEDED(hr) && ps != NULL, "CoCreateInstance(CLSID_ShellLink, IPersistStream) failed: 0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ps) {
        /* 84-byte LNK stream claiming LinkInfoSize = 0xFFFFFFFF (4 GiB) */
        uint8_t bad_lnk[84];
        memset(bad_lnk, 0, sizeof(bad_lnk));
        uint32_t hdr_sz = 0x4C, flags = 0x02 /* LNK_HAS_LINKINFO */, huge_sz = 0xFFFFFFFFu;
        memcpy(bad_lnk + 0, &hdr_sz, 4);
        memcpy(bad_lnk + 20, &flags, 4);
        memcpy(bad_lnk + 0x4C, &huge_sz, 4);
        MemStm stm = { &g_ms_vtbl, 1, bad_lnk, sizeof(bad_lnk), 0, 0 };
        hr = ps->lpVtbl->Load(ps, (IStream *)&stm);
        CHECK(hr == E_FAIL, "ShellLink Load huge LinkInfo expected E_FAIL (streaming EOF), got 0x%08lx", (unsigned long)hr);

        /* 84-byte LNK stream claiming ExtraData block size = 0xFFFFFFFF */
        memset(bad_lnk, 0, sizeof(bad_lnk));
        flags = 0;
        memcpy(bad_lnk + 0, &hdr_sz, 4);
        memcpy(bad_lnk + 20, &flags, 4);
        memcpy(bad_lnk + 0x4C, &huge_sz, 4);
        MemStm stm2 = { &g_ms_vtbl, 1, bad_lnk, sizeof(bad_lnk), 0, 0 };
        hr = ps->lpVtbl->Load(ps, (IStream *)&stm2);
        CHECK(hr == E_FAIL, "ShellLink Load huge ExtraData expected E_FAIL (streaming EOF), got 0x%08lx", (unsigned long)hr);
        ps->lpVtbl->Release(ps);
    }

    /* comctl32 ImageList_Read with truncated BMP claiming 65535x65535x32bpp (~16 GiB) */
    HMODULE cc = LoadLibraryW(L"comctl32.dll");
    CHECK(cc != NULL, "LoadLibraryW(comctl32.dll) failed");
    if (cc) {
        typedef void *(WINAPI *pfn_ILRead)(IStream *);
        pfn_ILRead fnRead = (pfn_ILRead)GetProcAddress(cc, "ImageList_Read");
        CHECK(fnRead != NULL, "ImageList_Read missing");
        if (fnRead) {
#pragma pack(push, 1)
            struct {
                uint16_t magic, ver, count, max_count, grow, cx, cy;
                uint32_t bk;
                uint16_t flags;
                int16_t ov[4];
                /* BITMAPFILEHEADER (14B) */
                uint16_t bfType;
                uint32_t bfSize;
                uint16_t r1, r2;
                uint32_t bfOffBits;
                /* BITMAPINFOHEADER (40B) */
                uint32_t biSize;
                int32_t biWidth, biHeight;
                uint16_t biPlanes, biBitCount;
                uint32_t biCompression, biSizeImage;
                int32_t biXPels, biYPels;
                uint32_t biClrUsed, biClrImportant;
                uint8_t tail[16];
            } bad_il;
#pragma pack(pop)
            memset(&bad_il, 0, sizeof(bad_il));
            bad_il.magic = 0x4C49;
            bad_il.ver = 0x0101;
            bad_il.count = 1;
            bad_il.max_count = 4;
            bad_il.grow = 4;
            bad_il.cx = 16;
            bad_il.cy = 16;
            bad_il.flags = 0x20 /* ILC_COLOR32 */;
            bad_il.bfType = 0x4D42;
            bad_il.bfOffBits = 54;
            bad_il.biSize = 40;
            bad_il.biWidth = 65535;
            bad_il.biHeight = 65535;
            bad_il.biPlanes = 1;
            bad_il.biBitCount = 32;
            MemStm stm = { &g_ms_vtbl, 1, (const uint8_t *)&bad_il, sizeof(bad_il), 0, 0 };
            void *himl = fnRead((IStream *)&stm);
            CHECK(himl == NULL, "ImageList_Read huge truncated DIB should fail cleanly without OOM");
        }
        FreeLibrary(cc);
    }
}

#ifdef __x86_64__
#define H51_MANIFEST_ARCH "amd64"
#else
#define H51_MANIFEST_ARCH "x86"
#endif

static const char g_cc6_manifest[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
    "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
    "  <assemblyIdentity type=\"win32\" name=\"Titania.H51.Test\" version=\"1.0.0.0\" processorArchitecture=\"" H51_MANIFEST_ARCH "\"/>\n"
    "  <dependency><dependentAssembly>\n"
    "    <assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" version=\"6.0.0.0\" "
    "processorArchitecture=\"" H51_MANIFEST_ARCH "\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>\n"
    "  </dependentAssembly></dependency>\n"
    "</assembly>\n";

static HMODULE load_comctl32_v6(HANDLE *act_out, ULONG_PTR *cookie_out, WCHAR *mpath, size_t mpath_cch)
{
    *act_out = INVALID_HANDLE_VALUE;
    *cookie_out = 0;
    make_temp_path(mpath, mpath_cch, L"cc6.manifest");
    HANDLE hf = CreateFileW(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, g_cc6_manifest, (DWORD)(sizeof(g_cc6_manifest) - 1), &wr, NULL);
        CloseHandle(hf);
        ACTCTXW act;
        memset(&act, 0, sizeof(act));
        act.cbSize = sizeof(act);
        act.lpSource = mpath;
        HANDLE h = CreateActCtxW(&act);
        if (h != INVALID_HANDLE_VALUE) {
            if (ActivateActCtx(h, cookie_out)) *act_out = h;
            else ReleaseActCtx(h);
        }
    }
    return LoadLibraryW(L"comctl32.dll");
}

static void unload_comctl32_v6(HMODULE cc, HANDLE act, ULONG_PTR cookie, const WCHAR *mpath)
{
    if (cc) FreeLibrary(cc);
    if (act != INVALID_HANDLE_VALUE) {
        DeactivateActCtx(0, cookie);
        ReleaseActCtx(act);
    }
    if (mpath && mpath[0]) DeleteFileW(mpath);
}

/* 3. H51-AV-05: DPA/DSA unprobed exports & negative item_size wrap */
static void test_h51_av05_dpa_dsa(void)
{
    HANDLE act = INVALID_HANDLE_VALUE;
    ULONG_PTR cookie = 0;
    WCHAR mpath[MAX_PATH] = { 0 };
    HMODULE cc = load_comctl32_v6(&act, &cookie, mpath, MAX_PATH);
    CHECK(cc != NULL, "LoadLibraryW(comctl32.dll v6) failed");
    if (!cc) { unload_comctl32_v6(NULL, act, cookie, mpath); return; }

    typedef void *(WINAPI *pfn_DPA_Create)(int);
    typedef int (WINAPI *pfn_DPA_InsertPtr)(void *, int, void *);
    typedef void *(WINAPI *pfn_DPA_GetPtr)(void *, INT_PTR);
    typedef int (WINAPI *pfn_DPA_GetPtrIndex)(void *, const void *);
    typedef BOOL (WINAPI *pfn_DPA_DeleteAllPtrs)(void *);
    typedef BOOL (WINAPI *pfn_DPA_Destroy)(void *);
    typedef void *(WINAPI *pfn_DSA_Create)(int, int);
    typedef int (WINAPI *pfn_DSA_InsertItem)(void *, int, const void *);
    typedef void *(WINAPI *pfn_DSA_GetItemPtr)(void *, int);
    typedef BOOL (WINAPI *pfn_DSA_DeleteAllItems)(void *);
    typedef ULONGLONG (WINAPI *pfn_DSA_GetSize)(void *);
    typedef BOOL (WINAPI *pfn_DSA_Destroy)(void *);

    pfn_DPA_Create fnDpaCreate = (pfn_DPA_Create)GetProcAddress(cc, "DPA_Create");
    if (!fnDpaCreate) fnDpaCreate = (pfn_DPA_Create)GetProcAddress(cc, MAKEINTRESOURCEA(328));
    pfn_DPA_InsertPtr fnDpaIns = (pfn_DPA_InsertPtr)GetProcAddress(cc, "DPA_InsertPtr");
    if (!fnDpaIns) fnDpaIns = (pfn_DPA_InsertPtr)GetProcAddress(cc, MAKEINTRESOURCEA(334));
    pfn_DPA_GetPtr fnDpaGet = (pfn_DPA_GetPtr)GetProcAddress(cc, "DPA_GetPtr");
    if (!fnDpaGet) fnDpaGet = (pfn_DPA_GetPtr)GetProcAddress(cc, MAKEINTRESOURCEA(332));
    pfn_DPA_GetPtrIndex fnDpaIdx = (pfn_DPA_GetPtrIndex)GetProcAddress(cc, "DPA_GetPtrIndex");
    if (!fnDpaIdx) fnDpaIdx = (pfn_DPA_GetPtrIndex)GetProcAddress(cc, MAKEINTRESOURCEA(333));
    pfn_DPA_DeleteAllPtrs fnDpaDelAll = (pfn_DPA_DeleteAllPtrs)GetProcAddress(cc, "DPA_DeleteAllPtrs");
    if (!fnDpaDelAll) fnDpaDelAll = (pfn_DPA_DeleteAllPtrs)GetProcAddress(cc, MAKEINTRESOURCEA(337));
    pfn_DPA_Destroy fnDpaDest = (pfn_DPA_Destroy)GetProcAddress(cc, "DPA_Destroy");
    if (!fnDpaDest) fnDpaDest = (pfn_DPA_Destroy)GetProcAddress(cc, MAKEINTRESOURCEA(329));
    pfn_DSA_Create fnDsaCreate = (pfn_DSA_Create)GetProcAddress(cc, "DSA_Create");
    if (!fnDsaCreate) fnDsaCreate = (pfn_DSA_Create)GetProcAddress(cc, MAKEINTRESOURCEA(320));
    pfn_DSA_InsertItem fnDsaIns = (pfn_DSA_InsertItem)GetProcAddress(cc, "DSA_InsertItem");
    if (!fnDsaIns) fnDsaIns = (pfn_DSA_InsertItem)GetProcAddress(cc, MAKEINTRESOURCEA(324));
    pfn_DSA_GetItemPtr fnDsaGet = (pfn_DSA_GetItemPtr)GetProcAddress(cc, "DSA_GetItemPtr");
    if (!fnDsaGet) fnDsaGet = (pfn_DSA_GetItemPtr)GetProcAddress(cc, MAKEINTRESOURCEA(323));
    pfn_DSA_DeleteAllItems fnDsaDelAll = (pfn_DSA_DeleteAllItems)GetProcAddress(cc, "DSA_DeleteAllItems");
    if (!fnDsaDelAll) fnDsaDelAll = (pfn_DSA_DeleteAllItems)GetProcAddress(cc, MAKEINTRESOURCEA(327));
    pfn_DSA_GetSize fnDsaSize = (pfn_DSA_GetSize)GetProcAddress(cc, "DSA_GetSize");
    pfn_DSA_Destroy fnDsaDest = (pfn_DSA_Destroy)GetProcAddress(cc, "DSA_Destroy");
    if (!fnDsaDest) fnDsaDest = (pfn_DSA_Destroy)GetProcAddress(cc, MAKEINTRESOURCEA(321));

    CHECK(fnDpaCreate && fnDpaIns && fnDpaGet && fnDpaIdx && fnDpaDelAll && fnDpaDest &&
          fnDsaCreate && fnDsaIns && fnDsaGet && fnDsaDelAll && fnDsaSize && fnDsaDest,
          "DPA/DSA exports missing (%p %p %p %p %p %p | %p %p %p %p %p %p)",
          (void *)fnDpaCreate, (void *)fnDpaIns, (void *)fnDpaGet, (void *)fnDpaIdx, (void *)fnDpaDelAll, (void *)fnDpaDest,
          (void *)fnDsaCreate, (void *)fnDsaIns, (void *)fnDsaGet, (void *)fnDsaDelAll, (void *)fnDsaSize, (void *)fnDsaDest);
    if (fnDpaCreate && fnDpaIns && fnDpaGet && fnDpaIdx && fnDpaDelAll && fnDpaDest) {
        void *dpa = fnDpaCreate(4);
        CHECK(dpa != NULL, "DPA_Create failed");
        if (dpa) {
            void *p1 = (void *)(uintptr_t)0x12340;
            void *p2 = (void *)(uintptr_t)0x56780;
            CHECK(fnDpaIns(dpa, 0, p1) == 0 && fnDpaIns(dpa, 1, p2) == 1, "DPA_InsertPtr failed");
            CHECK(fnDpaGet(dpa, 0) == p1 && fnDpaGet(dpa, 1) == p2, "DPA_GetPtr mismatch");
            CHECK(fnDpaIdx(dpa, p2) == 1 && fnDpaIdx(dpa, (void *)1) == -1, "DPA_GetPtrIndex mismatch");
            CHECK(fnDpaDelAll(dpa) == TRUE && fnDpaGet(dpa, 0) == NULL, "DPA_DeleteAllPtrs failed");
            fnDpaDest(dpa);
        }
        /* Unmapped pointer probes */
        void *bad = (void *)(uintptr_t)0x10000;
        CHECK(fnDpaGet(bad, 0) == NULL, "DPA_GetPtr(bad) did not return NULL");
        CHECK(fnDpaIdx(bad, NULL) == -1, "DPA_GetPtrIndex(bad) did not return -1");
        CHECK(fnDpaDelAll(bad) == FALSE, "DPA_DeleteAllPtrs(bad) did not return FALSE");

        /* Read-only page probe */
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (ro) {
            DWORD oldp = 0;
            VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
            CHECK(fnDpaDelAll(ro) == FALSE, "DPA_DeleteAllPtrs(RO) should return FALSE");
            CHECK(fnDsaDelAll(ro) == FALSE, "DSA_DeleteAllItems(RO) should return FALSE");
            VirtualFree(ro, 0, MEM_RELEASE);
        }
    }

    if (fnDsaCreate && fnDsaIns && fnDsaGet && fnDsaDelAll && fnDsaSize && fnDsaDest) {
        void *dsa = fnDsaCreate(sizeof(DWORD), 4);
        CHECK(dsa != NULL, "DSA_Create failed");
        if (dsa) {
            DWORD v = 0xDEADBEEFu;
            CHECK(fnDsaIns(dsa, 0, &v) == 0, "DSA_InsertItem failed");
            DWORD *got = (DWORD *)fnDsaGet(dsa, 0);
            CHECK(got && *got == v, "DSA_GetItemPtr mismatch");
            CHECK(fnDsaSize(dsa) >= sizeof(DWORD), "DSA_GetSize too small");
            CHECK(fnDsaDelAll(dsa) == TRUE && fnDsaGet(dsa, 0) == NULL, "DSA_DeleteAllItems failed");
            fnDsaDest(dsa);
        }
        /* Unmapped pointer probes */
        void *bad = (void *)(uintptr_t)0x10000;
        CHECK(fnDsaGet(bad, 0) == NULL, "DSA_GetItemPtr(bad) did not return NULL");
        CHECK(fnDsaDelAll(bad) == FALSE, "DSA_DeleteAllItems(bad) did not return FALSE");
        CHECK(fnDsaSize(bad) == 0, "DSA_GetSize(bad) did not return 0");

        /* Forged DSA with negative item_size must NOT wrap pointer backwards */
        struct { int count; void *data; int max; int item_size; int grow; } fake_dsa;
        char dummy[64];
        fake_dsa.count = 4;
        fake_dsa.data = dummy + 32;
        fake_dsa.max = 4;
        fake_dsa.item_size = -16;
        fake_dsa.grow = 4;
        CHECK(fnDsaGet(&fake_dsa, 1) == NULL, "DSA_GetItemPtr(neg item_size) must return NULL");
        CHECK(fnDsaSize(&fake_dsa) == 0, "DSA_GetSize(neg item_size) must return 0");
    }
    unload_comctl32_v6(cc, act, cookie, mpath);
}

/* 4. H51-UNI-02 / H51-DLK-01/03 / H51-COM-04 smoke: dwrite_layout, comctl32 IImageList2, qmgr, setupapi_inf */
typedef struct DummyUnk {
    const IUnknownVtbl *lpVtbl;
    LONG ref;
} DummyUnk;
static HRESULT WINAPI du_QI(IUnknown *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) { *out = s; s->lpVtbl->AddRef(s); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI du_AddRef(IUnknown *s) { return (ULONG)InterlockedIncrement(&((DummyUnk *)s)->ref); }
static ULONG WINAPI du_Release(IUnknown *s) { return (ULONG)InterlockedDecrement(&((DummyUnk *)s)->ref); }
static const IUnknownVtbl g_du_vtbl = { du_QI, du_AddRef, du_Release };

static void test_h51_uni02_dlk_smoke(void)
{
    /* comctl32 IImageList2 SetCallback/GetCallback via ComBoxNode/ComBoxPin */
    HANDLE act = INVALID_HANDLE_VALUE;
    ULONG_PTR cookie = 0;
    WCHAR mpath[MAX_PATH] = { 0 };
    HMODULE cc = load_comctl32_v6(&act, &cookie, mpath, MAX_PATH);
    if (cc) {
        typedef void *(WINAPI *pfn_Create)(int, int, UINT, int, int);
        typedef BOOL (WINAPI *pfn_Destroy)(void *);
        typedef HRESULT (WINAPI *pfn_ToIml)(void *, REFIID, void **);
        pfn_Create fnCr = (pfn_Create)GetProcAddress(cc, "ImageList_Create");
        pfn_Destroy fnDs = (pfn_Destroy)GetProcAddress(cc, "ImageList_Destroy");
        pfn_ToIml fnTo = (pfn_ToIml)GetProcAddress(cc, "HIMAGELIST_QueryInterface");
        static const IID iid_iml2 = { 0x192B9D83, 0x50FC, 0x457B, { 0x90,0xA0,0x2B,0x82,0xA8,0xB5,0xDA,0xE1 } };
        CHECK(fnCr && fnDs && fnTo, "comctl32 v6 ImageList exports missing");
        if (fnCr && fnDs && fnTo) {
            void *himl = fnCr(16, 16, 0x20, 1, 1);
            void **iml2 = NULL;
            if (himl && SUCCEEDED(fnTo(himl, &iid_iml2, (void **)&iml2)) && iml2) {
                /* IImageList2: slot 2=Release, slot 35=SetCallback, slot 36=GetCallback */
                typedef HRESULT (WINAPI *pfn_SetCb)(void *, void *);
                typedef HRESULT (WINAPI *pfn_GetCb)(void *, REFIID, void **);
                typedef ULONG (WINAPI *pfn_Rel)(void *);
                void **vt = (void **)*iml2;
                pfn_SetCb fnSetCb = (pfn_SetCb)vt[35];
                pfn_GetCb fnGetCb = (pfn_GetCb)vt[36];
                pfn_Rel fnRel = (pfn_Rel)vt[2];
                DummyUnk cb = { &g_du_vtbl, 1 };
                CHECK(SUCCEEDED(fnSetCb(iml2, &cb)) && cb.ref == 2, "IImageList2::SetCallback ref=%ld", cb.ref);
                IUnknown *got = NULL;
                CHECK(SUCCEEDED(fnGetCb(iml2, &IID_IUnknown, (void **)&got)) && got == (IUnknown *)&cb, "IImageList2::GetCallback failed");
                if (got) got->lpVtbl->Release(got);
                CHECK(SUCCEEDED(fnSetCb(iml2, NULL)) && cb.ref == 1, "IImageList2::SetCallback(NULL) ref=%ld", cb.ref);
                fnRel(iml2);
            }
            if (himl) fnDs(himl);
        }
    }
    unload_comctl32_v6(cc, act, cookie, mpath);

    /* DirectWrite TextFormat + TextLayout ComBoxNode/ComBoxPin getters */
    HMODULE dw = LoadLibraryW(L"dwrite.dll");
    if (dw) {
        typedef HRESULT (WINAPI *pfn_DWCreate)(int, REFIID, IUnknown **);
        static const IID iid_dwf = { 0xB859EE5A, 0xD838, 0x4B5B, { 0xA2,0xE8,0x1A,0xDC,0x7D,0x93,0xDB,0x48 } };
        pfn_DWCreate fnDw = (pfn_DWCreate)GetProcAddress(dw, "DWriteCreateFactory");
        IUnknown *fac = NULL;
        if (fnDw && SUCCEEDED(fnDw(0, &iid_dwf, &fac)) && fac) {
            void **fvt = *(void ***)fac;
            /* IDWriteFactory: slot 15=CreateTextFormat, slot 18=CreateTextLayout */
            typedef HRESULT (WINAPI *pfn_CTF)(void *, const WCHAR *, void *, int, int, int, float, const WCHAR *, void **);
            typedef HRESULT (WINAPI *pfn_CTL)(void *, const WCHAR *, UINT32, void *, float, float, void **);
            void *fmt = NULL;
            HRESULT hr = ((pfn_CTF)fvt[15])(fac, L"Arial", NULL, 400, 0, 5, 16.0f, L"en-US", &fmt);
            CHECK(SUCCEEDED(hr) && fmt != NULL, "DWrite CreateTextFormat failed: 0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && fmt) {
                void **fmtvt = *(void ***)fmt;
                /* IDWriteTextFormat: slot 19=GetFontCollection */
                IUnknown *coll = NULL;
                hr = ((HRESULT (WINAPI *)(void *, IUnknown **))fmtvt[19])(fmt, &coll);
                CHECK(SUCCEEDED(hr) && coll != NULL, "TextFormat::GetFontCollection failed: 0x%08lx", (unsigned long)hr);
                if (coll) coll->lpVtbl->Release(coll);

                void *lay = NULL;
                hr = ((pfn_CTL)fvt[18])(fac, L"Hello", 5, fmt, 200.0f, 50.0f, &lay);
                CHECK(SUCCEEDED(hr) && lay != NULL, "DWrite CreateTextLayout failed: 0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && lay) {
                    void **lvt = *(void ***)lay;
                    /* IDWriteTextLayout: slot 38=SetDrawingEffect, slot 53=GetDrawingEffect */
                    typedef struct DWRITE_TEXT_RANGE_T { UINT32 pos, len; } DWRITE_TEXT_RANGE_T;
                    DummyUnk eff = { &g_du_vtbl, 1 };
                    DWRITE_TEXT_RANGE_T rng = { 0, 5 }, out_rng = { 0, 0 };
                    hr = ((HRESULT (WINAPI *)(void *, IUnknown *, DWRITE_TEXT_RANGE_T))lvt[38])(lay, (IUnknown *)&eff, rng);
                    CHECK(SUCCEEDED(hr), "TextLayout::SetDrawingEffect failed: 0x%08lx", (unsigned long)hr);
                    IUnknown *geff = NULL;
                    hr = ((HRESULT (WINAPI *)(void *, UINT32, IUnknown **, DWRITE_TEXT_RANGE_T *))lvt[53])(lay, 0, &geff, &out_rng);
                    CHECK(SUCCEEDED(hr) && geff == (IUnknown *)&eff, "TextLayout::GetDrawingEffect failed: 0x%08lx", (unsigned long)hr);
                    if (geff) geff->lpVtbl->Release(geff);
                    ((ULONG (WINAPI *)(void *))lvt[2])(lay);
                    CHECK(eff.ref == 1, "TextLayout drawing effect ref leaked: %ld", eff.ref);
                }
                ((ULONG (WINAPI *)(void *))fmtvt[2])(fmt);
            }
            fac->lpVtbl->Release(fac);
        }
        FreeLibrary(dw);
    }

    /* qmgr BITS SetNotifyInterface/GetNotifyInterface (H51-UNI-02 SelfPin + H51-COM-04) */
    static const CLSID clsid_bcm = { 0x4991D34B, 0x80A1, 0x4291, { 0x83,0xB6,0x33,0x28,0x36,0x6B,0x90,0x97 } };
    static const IID iid_bcm     = { 0x5CE34C0D, 0x0DC9, 0x4C1F, { 0x89,0x7C,0xDA,0xA1,0xB7,0x8C,0xEE,0x7C } };
    IUnknown *bcm = NULL;
    if (SUCCEEDED(CoCreateInstance(&clsid_bcm, NULL, CLSCTX_LOCAL_SERVER | CLSCTX_INPROC_SERVER, &iid_bcm, (void **)&bcm)) && bcm) {
        void **bvt = *(void ***)bcm;
        /* IBackgroundCopyManager: slot 3=CreateJob(name, type, &id, &job) */
        GUID jid = { 0 };
        IUnknown *job = NULL;
        HRESULT hr = ((HRESULT (WINAPI *)(void *, LPCWSTR, DWORD, GUID *, IUnknown **))bvt[3])(bcm, L"h51_job", 0, &jid, &job);
        CHECK(SUCCEEDED(hr) && job != NULL, "BITS CreateJob failed: 0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && job) {
            void **jvt = *(void ***)job;
            /* IBackgroundCopyJob: slot 8=Cancel, slot 25=SetNotifyInterface, slot 26=GetNotifyInterface */
            DummyUnk cb = { &g_du_vtbl, 1 };
            hr = ((HRESULT (WINAPI *)(void *, IUnknown *))jvt[25])(job, (IUnknown *)&cb);
            CHECK(SUCCEEDED(hr) && cb.ref == 2, "BITS SetNotifyInterface hr=0x%08lx ref=%ld", (unsigned long)hr, cb.ref);
            IUnknown *got = NULL;
            hr = ((HRESULT (WINAPI *)(void *, IUnknown **))jvt[26])(job, &got);
            CHECK(SUCCEEDED(hr) && got == (IUnknown *)&cb, "BITS GetNotifyInterface failed: 0x%08lx", (unsigned long)hr);
            if (got) got->lpVtbl->Release(got);
            ((HRESULT (WINAPI *)(void *, IUnknown *))jvt[25])(job, NULL);
            CHECK(cb.ref == 1, "BITS SetNotifyInterface(NULL) ref=%ld", cb.ref);
            ((HRESULT (WINAPI *)(void *))jvt[8])(job);
            job->lpVtbl->Release(job);
        }
        bcm->lpVtbl->Release(bcm);
    }

    /* setupapi SetupIterateCabinetW error path (exercises finish_ret outside NoSuspend) */
    HMODULE sa = LoadLibraryW(L"setupapi.dll");
    if (sa) {
        typedef BOOL (WINAPI *pfn_IterCab)(LPCWSTR, DWORD, void *, void *);
        pfn_IterCab fnCab = (pfn_IterCab)GetProcAddress(sa, "SetupIterateCabinetW");
        if (fnCab) {
            WCHAR path[MAX_PATH];
            make_temp_path(path, MAX_PATH, L"notacab.cab");
            HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(hf, "NOTACAB!", 8, &wr, NULL);
                CloseHandle(hf);
                BOOL ok = fnCab(path, 0, NULL, NULL);
                CHECK(!ok && GetLastError() == ERROR_INVALID_DATA, "SetupIterateCabinetW invalid cab: ok=%d gle=%lu", ok, GetLastError());
                DeleteFileW(path);
            }
        }
        FreeLibrary(sa);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed: 0x%08lx", (unsigned long)hr);

    test_h51_abi01_host_io();
    test_h51_av04_stream_dos();
    test_h51_av05_dpa_dsa();
    test_h51_uni02_dlk_smoke();

    CoUninitialize();
    if (failures) {
        fprintf(stderr, "TEST_H51_P0_ABI1_UNI2_1440 FAILED (%d failures)\n", failures);
        return 1;
    }
    printf("TEST_H51_P0_ABI1_UNI2_1440 OK\n");
    return 0;
}
