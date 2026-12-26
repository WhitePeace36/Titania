/*
 * Regression tests for verified FIFO/ACP/TOCTOU/NX-callback/uncapped-vector sibling bugs:
 *   - SIB-IO-1/2/3/9: Non-blocking S_ISREG FIFO opens in avifil32, dmusic, esent, mscms, webauthn, wer
 *   - SIB-ACP-2: esent JetGetDatabaseInfoA / JetGetTableInfoA / JetGetCurrentIndexA ACP encoding
 *   - LT-C1-04: mscms EnumColorProfilesA/W & OpenColorProfileA snapshot + probed pDeviceName
 *   - LT-C2-04/07: esent & avifil32 tt_code_callable check on non-executable guest callbacks
 *   - SIB-OOM-3/4: directml Reset/BindInputs, dstorage SetRequestResults, avifil32 Read/RLE8/RLE4 OOM safety
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        g_fail++; \
    } \
} while (0)

/* ---- Minimal GUID helper ---- */
typedef struct { uint32_t d1; uint16_t d2, d3; uint8_t d4[8]; } G16;

static const G16 G_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const G16 G_IPersistFile = { 0x0000010b, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const G16 G_CLSID_DMLoader = { 0xd2ac2892, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const G16 G_CLSID_DMSegment = { 0xd2ac2882, 0xb39b, 0x11d1, { 0x87,0x04,0x00,0x60,0x08,0x93,0xb1,0xbd } };
static const G16 G_IID_IDMLoader8 = { 0x19e7c08c, 0x0a44, 0x4e6a, { 0xa1,0x16,0x59,0x5a,0x7c,0xd5,0xde,0x8c } };
static const G16 G_IID_ID3D12Device = { 0x189819f1, 0x1db6, 0x4b57, { 0xbe,0x54,0x18,0x21,0x33,0x9b,0x85,0xf7 } };
static const G16 G_IID_IDMLDevice = { 0x6dbd6437, 0x96fd, 0x423f, { 0xa9,0x8c,0xae,0x5e,0x7c,0x2a,0x57,0x3f } };
static const G16 G_IID_IDMLOpInit = { 0x427c1113, 0x435c, 0x469c, { 0x86,0x76,0x4d,0x5d,0xd0,0x72,0xf8,0x13 } };
static const G16 G_IID_IDMLBindTable = { 0x29c687dc, 0xde74, 0x4e3b, { 0xab,0x00,0x11,0x68,0xf2,0xfc,0x3c,0xfc } };
static const G16 G_IID_IDSDecompQ = { 0x97179b2f, 0x2c21, 0x49ca, { 0x82,0x91,0x4e,0x1b,0xf4,0xa1,0x60,0xdf } };

static void *vslot(void *obj, size_t idx)
{
    void **vt = *(void ***)obj;
    return vt[idx];
}

static ULONG com_release(void *obj)
{
    typedef ULONG (WINAPI *fn_t)(void *);
    return ((fn_t)vslot(obj, 2))(obj);
}

/* ---- 1. avifil32: FIFO open/save, NX callback, sparse >64MiB chunk OOM, RLE8/RLE4 decode ---- */
typedef struct {
    DWORD fccType, fccHandler, dwFlags, dwCaps;
    WORD wPriority, wLanguage;
    DWORD dwScale, dwRate, dwStart, dwLength, dwInitialFrames, dwSuggestedBufferSize, dwQuality, dwSampleSize;
    RECT rcFrame;
    DWORD dwEditCount, dwFormatChangeCount;
    WCHAR szName[64];
} AVISTREAMINFOW_T;

static void write_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}

static void write_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
}

static int make_sparse_huge_chunk_avi(const WCHAR *path, uint32_t chunk_sz)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;

    /* Minimal RIFF 'AVI ' with 1 video stream and 1 chunk of size chunk_sz in LIST 'movi' + 'idx1' */
    uint8_t hdr[256];
    memset(hdr, 0, sizeof(hdr));
    /* Build hdrl: avih (56) + LIST strl (strh 56 + strf 40) */
    uint32_t strl_sz = 4 + (8 + 56) + (8 + 40); /* 116 */
    uint32_t hdrl_sz = 4 + (8 + 56) + (8 + strl_sz); /* 192 */
    uint32_t padded_chunk = chunk_sz + (chunk_sz & 1u);
    uint32_t movi_sz = 4 + 8 + padded_chunk;
    uint32_t idx1_sz = 16;
    uint32_t riff_sz = 4 + (8 + hdrl_sz) + (8 + movi_sz) + (8 + idx1_sz);

    uint8_t *p = hdr;
    memcpy(p, "RIFF", 4); write_le32(p + 4, riff_sz); memcpy(p + 8, "AVI ", 4); p += 12;
    memcpy(p, "LIST", 4); write_le32(p + 4, hdrl_sz); memcpy(p + 8, "hdrl", 4); p += 12;
    memcpy(p, "avih", 4); write_le32(p + 4, 56); p += 8;
    write_le32(p + 0, 33333); /* dwMicroSecPerFrame */
    write_le32(p + 12, 0x10); /* AVIF_HASINDEX */
    write_le32(p + 16, 1);    /* dwTotalFrames */
    write_le32(p + 24, 1);    /* dwStreams */
    write_le32(p + 32, 4);    /* dwWidth */
    write_le32(p + 36, 4);    /* dwHeight */
    p += 56;
    memcpy(p, "LIST", 4); write_le32(p + 4, strl_sz); memcpy(p + 8, "strl", 4); p += 12;
    memcpy(p, "strh", 4); write_le32(p + 4, 56); p += 8;
    memcpy(p + 0, "vids", 4);
    memcpy(p + 4, "DIB ", 4);
    write_le32(p + 20, 1);    /* dwScale */
    write_le32(p + 24, 30);   /* dwRate */
    write_le32(p + 32, 1);    /* dwLength */
    p += 56;
    memcpy(p, "strf", 4); write_le32(p + 4, 40); p += 8;
    write_le32(p + 0, 40);    /* biSize */
    write_le32(p + 4, 4);     /* biWidth */
    write_le32(p + 8, 4);     /* biHeight */
    write_le16(p + 12, 1);    /* biPlanes */
    write_le16(p + 14, 24);   /* biBitCount */
    p += 40;
    /* LIST movi + 00db chunk header */
    memcpy(p, "LIST", 4); write_le32(p + 4, movi_sz); memcpy(p + 8, "movi", 4); p += 12;
    memcpy(p, "00db", 4); write_le32(p + 4, chunk_sz); p += 8;

    DWORD wr = 0;
    size_t hdr_len = (size_t)(p - hdr);
    if (!WriteFile(h, hdr, (DWORD)hdr_len, &wr, NULL) || wr != (DWORD)hdr_len) {
        CloseHandle(h);
        return 0;
    }
    /* Seek past sparse chunk payload and write idx1 */
    LARGE_INTEGER pos;
    pos.QuadPart = (LONGLONG)hdr_len + (LONGLONG)padded_chunk;
    if (!SetFilePointerEx(h, pos, NULL, FILE_BEGIN)) { CloseHandle(h); return 0; }
    uint8_t idx[24];
    memcpy(idx, "idx1", 4);
    write_le32(idx + 4, 16);
    memcpy(idx + 8, "00db", 4);
    write_le32(idx + 12, 0x10); /* AVIIF_KEYFRAME */
    write_le32(idx + 16, 4);    /* offset from 'movi' */
    write_le32(idx + 20, chunk_sz);
    if (!WriteFile(h, idx, 24, &wr, NULL) || wr != 24) { CloseHandle(h); return 0; }
    CloseHandle(h);
    return 1;
}

static void test_avifil32_fifo(const WCHAR *fifo_w, const WCHAR *tmp_dir_w)
{
    HMODULE hAvi = LoadLibraryW(L"avifil32.dll");
    CHECK(hAvi != NULL, "LoadLibrary avifil32 failed");
    if (!hAvi) return;

    typedef void (WINAPI *pAVIFileInit)(void);
    typedef void (WINAPI *pAVIFileExit)(void);
    typedef HRESULT (WINAPI *pAVIFileOpenW)(void **, const WCHAR *, UINT, const G16 *);
    typedef HRESULT (WINAPI *pQI)(void *, const G16 *, void **);
    typedef HRESULT (WINAPI *pPersistSave)(void *, const WCHAR *, BOOL);

    pAVIFileInit init_fn = (pAVIFileInit)GetProcAddress(hAvi, "AVIFileInit");
    pAVIFileExit exit_fn = (pAVIFileExit)GetProcAddress(hAvi, "AVIFileExit");
    pAVIFileOpenW open_fn = (pAVIFileOpenW)GetProcAddress(hAvi, "AVIFileOpenW");
    CHECK(init_fn && exit_fn && open_fn, "avifil32 exports missing");
    if (!init_fn || !exit_fn || !open_fn) return;
    init_fn();

    /* 1a. Read-only open on FIFO must fail immediately without hanging */
    void *pf = NULL;
    HRESULT hr = open_fn(&pf, fifo_w, 0 /* OF_READ */, NULL);
    CHECK(FAILED(hr) && pf == NULL, "AVIFileOpenW(OF_READ, FIFO) expected failure, got hr=0x%08lx", (unsigned long)hr);
    if (pf) com_release(pf);

    /* 1b. IPersistFile::Save to FIFO must fail immediately without hanging */
    WCHAR real_avi[512];
    swprintf(real_avi, 512, L"%ls\\save_src.avi", tmp_dir_w);
    pf = NULL;
    hr = open_fn(&pf, real_avi, 0x1001 /* OF_CREATE | OF_WRITE */, NULL);
    CHECK(hr == S_OK && pf != NULL, "AVIFileOpenW(OF_CREATE) failed hr=0x%08lx", (unsigned long)hr);
    if (pf) {
        void *ipf = NULL;
        hr = ((pQI)vslot(pf, 0))(pf, &G_IPersistFile, &ipf);
        CHECK(hr == S_OK && ipf != NULL, "QI IPersistFile failed hr=0x%08lx", (unsigned long)hr);
        if (ipf) {
            hr = ((pPersistSave)vslot(ipf, 6))(ipf, fifo_w, FALSE);
            CHECK(FAILED(hr), "IPersistFile::Save(FIFO) expected failure, got hr=0x%08lx", (unsigned long)hr);
            com_release(ipf);
        }
        com_release(pf);
    }

    exit_fn();
}

static void test_avifil32_nonfifo(const WCHAR *tmp_dir_w, void *rw_cb)
{
    HMODULE hAvi = LoadLibraryW(L"avifil32.dll");
    CHECK(hAvi != NULL, "LoadLibrary avifil32 failed");
    if (!hAvi) return;

    typedef void (WINAPI *pAVIFileInit)(void);
    typedef void (WINAPI *pAVIFileExit)(void);
    typedef HRESULT (WINAPI *pAVIFileOpenW)(void **, const WCHAR *, UINT, const G16 *);
    typedef HRESULT (WINAPI *pAVIFileGetStream)(void *, void **, DWORD, LONG);
    typedef HRESULT (WINAPI *pAVIFileCreateStreamW)(void *, void **, AVISTREAMINFOW_T *);
    typedef HRESULT (WINAPI *pAVIStreamSetFormat)(void *, LONG, void *, LONG);
    typedef HRESULT (WINAPI *pAVIStreamWrite)(void *, LONG, LONG, void *, LONG, DWORD, LONG *, LONG *);
    typedef HRESULT (WINAPI *pAVIStreamRead)(void *, LONG, LONG, void *, LONG, LONG *, LONG *);
    typedef void *(WINAPI *pAVIStreamGetFrameOpen)(void *, BITMAPINFOHEADER *);
    typedef void *(WINAPI *pAVIStreamGetFrame)(void *, LONG);
    typedef HRESULT (WINAPI *pAVIStreamGetFrameClose)(void *);
    typedef HRESULT (WINAPI *pAVISaveVW)(const WCHAR *, const G16 *, void *, int, void **, void **);

    pAVIFileInit init_fn = (pAVIFileInit)GetProcAddress(hAvi, "AVIFileInit");
    pAVIFileExit exit_fn = (pAVIFileExit)GetProcAddress(hAvi, "AVIFileExit");
    pAVIFileOpenW open_fn = (pAVIFileOpenW)GetProcAddress(hAvi, "AVIFileOpenW");
    pAVIFileGetStream get_st = (pAVIFileGetStream)GetProcAddress(hAvi, "AVIFileGetStream");
    pAVIFileCreateStreamW create_st = (pAVIFileCreateStreamW)GetProcAddress(hAvi, "AVIFileCreateStreamW");
    pAVIStreamSetFormat set_fmt = (pAVIStreamSetFormat)GetProcAddress(hAvi, "AVIStreamSetFormat");
    pAVIStreamWrite st_write = (pAVIStreamWrite)GetProcAddress(hAvi, "AVIStreamWrite");
    pAVIStreamRead st_read = (pAVIStreamRead)GetProcAddress(hAvi, "AVIStreamRead");
    pAVIStreamGetFrameOpen gf_open = (pAVIStreamGetFrameOpen)GetProcAddress(hAvi, "AVIStreamGetFrameOpen");
    pAVIStreamGetFrame gf_get = (pAVIStreamGetFrame)GetProcAddress(hAvi, "AVIStreamGetFrame");
    pAVIStreamGetFrameClose gf_close = (pAVIStreamGetFrameClose)GetProcAddress(hAvi, "AVIStreamGetFrameClose");
    pAVISaveVW save_vw = (pAVISaveVW)GetProcAddress(hAvi, "AVISaveVW");
    CHECK(init_fn && exit_fn && open_fn && get_st && create_st && set_fmt && st_write && st_read && gf_open && gf_get && gf_close && save_vw, "avifil32 exports missing");
    if (!init_fn || !save_vw) return;
    init_fn();

    /* 1c. Create small RLE8 AVI, verify RLE8 decode works AND AVISaveVW rejects non-executable callback */
    WCHAR rle_avi[512], save_out[512];
    swprintf(rle_avi, 512, L"%ls\\rle8_test.avi", tmp_dir_w);
    swprintf(save_out, 512, L"%ls\\save_nx_out.avi", tmp_dir_w);
    void *pf = NULL;
    HRESULT hr = open_fn(&pf, rle_avi, 0x1001 /* OF_CREATE | OF_WRITE */, NULL);
    CHECK(hr == S_OK && pf != NULL, "create rle8 avi failed 0x%08lx", (unsigned long)hr);
    if (pf) {
        AVISTREAMINFOW_T si;
        memset(&si, 0, sizeof(si));
        si.fccType = 0x73646976u; /* 'vids' */
        si.fccHandler = 0x20424944u; /* 'DIB ' */
        si.dwScale = 1;
        si.dwRate = 30;
        si.rcFrame.right = 4;
        si.rcFrame.bottom = 4;
        void *ps = NULL;
        hr = create_st(pf, &ps, &si);
        CHECK(hr == S_OK && ps != NULL, "CreateStreamW failed 0x%08lx", (unsigned long)hr);
        if (ps) {
            struct { BITMAPINFOHEADER bih; RGBQUAD pal[2]; } fmt;
            memset(&fmt, 0, sizeof(fmt));
            fmt.bih.biSize = sizeof(BITMAPINFOHEADER);
            fmt.bih.biWidth = 4;
            fmt.bih.biHeight = 4;
            fmt.bih.biPlanes = 1;
            fmt.bih.biBitCount = 8;
            fmt.bih.biCompression = BI_RLE8;
            fmt.bih.biClrUsed = 2;
            fmt.pal[1].rgbRed = 0xFF;
            hr = set_fmt(ps, 0, &fmt, sizeof(fmt));
            CHECK(hr == S_OK, "SetFormat RLE8 failed 0x%08lx", (unsigned long)hr);
            /* 4 rows of 4 pixels of color 1, then EOB */
            uint8_t rle_frame[] = { 4, 1, 0, 0,  4, 1, 0, 0,  4, 1, 0, 0,  4, 1, 0, 1 };
            hr = st_write(ps, 0, 1, rle_frame, sizeof(rle_frame), 0x10, NULL, NULL);
            CHECK(hr == S_OK, "AVIStreamWrite RLE8 failed 0x%08lx", (unsigned long)hr);

            /* Verify RLE8 decode succeeds */
            void *gf = gf_open(ps, NULL);
            CHECK(gf != NULL, "AVIStreamGetFrameOpen RLE8 failed");
            if (gf) {
                void *dib = gf_get(gf, 0);
                CHECK(dib != NULL, "AVIStreamGetFrame(0) RLE8 failed");
                gf_close(gf);
            }

            /* LT-C2-07: AVISaveVW with non-executable callback must return AVIERR_BADPARAM, not DEP SIGSEGV */
            void *streams[1] = { ps };
            hr = save_vw(save_out, NULL, rw_cb, 1, streams, NULL);
            CHECK(hr == (HRESULT)0x8004406au /* AVIERR_BADPARAM */,
                  "AVISaveVW(NX cb) expected AVIERR_BADPARAM (0x8004406a), got 0x%08lx", (unsigned long)hr);

            com_release(ps);
        }
        com_release(pf);
    }

    /* 1d. SIB-OOM-4 / GOLDEN-RED-SIBIO-300: Crafted sparse AVI with 100 MiB chunk ->
     * AVIStreamRead into tiny unwritable buffer must fail cleanly with AVIERR_BADPARAM (no 100 MiB bounce alloc or abort) */
    WCHAR huge_avi[512];
    swprintf(huge_avi, 512, L"%ls\\huge_chunk.avi", tmp_dir_w);
    uint32_t huge_sz = 100u * 1024u * 1024u;
    CHECK(make_sparse_huge_chunk_avi(huge_avi, huge_sz), "failed creating sparse huge AVI");
    pf = NULL;
    hr = open_fn(&pf, huge_avi, 0 /* OF_READ */, NULL);
    CHECK(hr == S_OK && pf != NULL, "open huge AVI failed hr=0x%08lx", (unsigned long)hr);
    if (pf) {
        void *ps = NULL;
        hr = get_st(pf, &ps, 0x73646976u, 0);
        CHECK(hr == S_OK && ps != NULL, "GetStream huge AVI failed hr=0x%08lx", (unsigned long)hr);
        if (ps) {
            uint8_t tiny[16];
            LONG got_b = 0, got_s = 0;
            hr = st_read(ps, 0, 1, tiny, (LONG)huge_sz, &got_b, &got_s);
            CHECK(hr == (HRESULT)0x8004406au /* AVIERR_BADPARAM */ && got_b == 0 && got_s == 0,
                  "AVIStreamRead(100MiB chunk, tiny buf) expected AVIERR_BADPARAM (0x8004406a), got 0x%08lx", (unsigned long)hr);
            com_release(ps);
        }
        com_release(pf);
    }

    exit_fn();
}

/* ---- 2. dmusic: FIFO open in IDirectMusicLoader8::GetObject ---- */
#pragma pack(push, 8)
typedef struct {
    DWORD dwSize;
    DWORD dwValidData;
    G16   guidObject;
    G16   guidClass;
    FILETIME ftDate;
    DWORD vVerMS, vVerLS;
    WCHAR wszName[64];
    WCHAR wszCategory[64];
    WCHAR wszFileName[260];
    int64_t llMemLength;
    BYTE *pbMemData;
    void *pStream;
} DMUS_OBJECTDESC_T;
#pragma pack(pop)

static void test_dmusic_fifo(const WCHAR *fifo_w)
{
    HMODULE hOle = LoadLibraryW(L"ole32.dll");
    CHECK(hOle != NULL, "LoadLibrary ole32 failed");
    if (!hOle) return;
    typedef HRESULT (WINAPI *pCoInit)(void *, DWORD);
    typedef void (WINAPI *pCoUninit)(void);
    typedef HRESULT (WINAPI *pCoCreate)(const G16 *, void *, DWORD, const G16 *, void **);
    pCoInit co_init = (pCoInit)GetProcAddress(hOle, "CoInitializeEx");
    pCoUninit co_uninit = (pCoUninit)GetProcAddress(hOle, "CoUninitialize");
    pCoCreate co_create = (pCoCreate)GetProcAddress(hOle, "CoCreateInstance");
    if (!co_init || !co_create) return;
    co_init(NULL, 0);

    void *loader = NULL;
    HRESULT hr = co_create(&G_CLSID_DMLoader, NULL, 1 /* CLSCTX_INPROC_SERVER */, &G_IID_IDMLoader8, &loader);
    CHECK(hr == S_OK && loader != NULL, "CoCreateInstance DirectMusicLoader failed hr=0x%08lx", (unsigned long)hr);
    if (loader) {
        DMUS_OBJECTDESC_T desc;
        memset(&desc, 0, sizeof(desc));
        desc.dwSize = sizeof(desc);
        desc.dwValidData = 0x2u /* DMUS_OBJ_CLASS */ | 0x40u /* DMUS_OBJ_FILENAME */ | 0x80u /* DMUS_OBJ_FULLPATH */;
        desc.guidClass = G_CLSID_DMSegment;
        wcsncpy(desc.wszFileName, fifo_w, 259);
        typedef HRESULT (WINAPI *pGetObj)(void *, DMUS_OBJECTDESC_T *, const G16 *, void **);
        void *seg = NULL;
        hr = ((pGetObj)vslot(loader, 3))(loader, &desc, &G_IUnknown, &seg);
        CHECK(FAILED(hr) && seg == NULL, "IDirectMusicLoader8::GetObject(FIFO) expected failure, got hr=0x%08lx", (unsigned long)hr);
        if (seg) com_release(seg);
        com_release(loader);
    }
    if (co_uninit) co_uninit();
}

/* ---- 3. esent: FIFO JetOpenFileW, ACP JetGetDatabaseInfoA/TableInfoA/CurrentIndexA, NX callback ---- */
static void test_esent_fifo(const WCHAR *fifo_w)
{
    HMODULE hEse = LoadLibraryW(L"esent.dll");
    CHECK(hEse != NULL, "LoadLibrary esent failed");
    if (!hEse) return;
    typedef LONG (WINAPI *pJetOpenFileW)(const WCHAR *, ULONG_PTR *, ULONG *, ULONG *);
    pJetOpenFileW open_f = (pJetOpenFileW)GetProcAddress(hEse, "JetOpenFileW");
    CHECK(open_f != NULL, "JetOpenFileW missing");
    if (!open_f) return;

    ULONG_PTR hf = 0;
    ULONG lo = 0, hi = 0;
    LONG err = open_f(fifo_w, &hf, &lo, &hi);
    CHECK(err < 0 && hf == 0, "JetOpenFileW(FIFO) expected error, got %ld", (long)err);
}

static void test_esent_nonfifo(const WCHAR *tmp_dir_w, void *rw_cb)
{
    HMODULE hEse = LoadLibraryW(L"esent.dll");
    CHECK(hEse != NULL, "LoadLibrary esent failed");
    if (!hEse) return;

    typedef LONG (WINAPI *pJetCreateInstanceW)(ULONG_PTR *, const WCHAR *);
    typedef LONG (WINAPI *pJetInit)(ULONG_PTR *);
    typedef LONG (WINAPI *pJetTerm)(ULONG_PTR);
    typedef LONG (WINAPI *pJetBeginSession)(ULONG_PTR, ULONG_PTR *, const char *, const char *);
    typedef LONG (WINAPI *pJetEndSession)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *pJetCreateDatabaseW)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
    typedef LONG (WINAPI *pJetCloseDatabase)(ULONG_PTR, ULONG, ULONG);
    typedef LONG (WINAPI *pJetCreateTableW)(ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *);
    typedef LONG (WINAPI *pJetCloseTable)(ULONG_PTR, ULONG_PTR);
    typedef LONG (WINAPI *pJetAddColumnW)(ULONG_PTR, ULONG_PTR, const WCHAR *, const void *, const void *, ULONG, ULONG *);
    typedef LONG (WINAPI *pJetCreateIndexW)(ULONG_PTR, ULONG_PTR, const WCHAR *, ULONG, const WCHAR *, ULONG, ULONG);
    typedef LONG (WINAPI *pJetSetCurrentIndexW)(ULONG_PTR, ULONG_PTR, const WCHAR *);
    typedef LONG (WINAPI *pJetGetDatabaseInfoW)(ULONG_PTR, ULONG, void *, ULONG, ULONG);
    typedef LONG (WINAPI *pJetGetDatabaseInfoA)(ULONG_PTR, ULONG, void *, ULONG, ULONG);
    typedef LONG (WINAPI *pJetGetTableInfoA)(ULONG_PTR, ULONG_PTR, void *, ULONG, ULONG);
    typedef LONG (WINAPI *pJetGetCurrentIndexA)(ULONG_PTR, ULONG_PTR, char *, ULONG);
    typedef LONG (WINAPI *pJetBackupInstanceW)(ULONG_PTR, const WCHAR *, ULONG, void *);
    typedef LONG (WINAPI *pJetRestoreInstanceW)(ULONG_PTR, const WCHAR *, const WCHAR *, void *);
    typedef LONG (WINAPI *pJetCompactW)(ULONG_PTR, const WCHAR *, const WCHAR *, void *, void *, ULONG);
    typedef LONG (WINAPI *pJetDefragment3W)(ULONG_PTR, ULONG, const WCHAR *, ULONG *, ULONG *, ULONG, void *, ULONG);
    typedef LONG (WINAPI *pJetDatabaseScan)(ULONG_PTR, ULONG, ULONG *, ULONG, void *, ULONG);

    pJetCreateInstanceW create_inst = (pJetCreateInstanceW)GetProcAddress(hEse, "JetCreateInstanceW");
    pJetInit jet_init = (pJetInit)GetProcAddress(hEse, "JetInit");
    pJetTerm jet_term = (pJetTerm)GetProcAddress(hEse, "JetTerm");
    pJetBeginSession begin_ses = (pJetBeginSession)GetProcAddress(hEse, "JetBeginSession");
    pJetEndSession end_ses = (pJetEndSession)GetProcAddress(hEse, "JetEndSession");
    pJetCreateDatabaseW create_db = (pJetCreateDatabaseW)GetProcAddress(hEse, "JetCreateDatabaseW");
    pJetCloseDatabase close_db = (pJetCloseDatabase)GetProcAddress(hEse, "JetCloseDatabase");
    pJetCreateTableW create_tbl = (pJetCreateTableW)GetProcAddress(hEse, "JetCreateTableW");
    pJetCloseTable close_tbl = (pJetCloseTable)GetProcAddress(hEse, "JetCloseTable");
    pJetAddColumnW add_col = (pJetAddColumnW)GetProcAddress(hEse, "JetAddColumnW");
    pJetCreateIndexW create_idx = (pJetCreateIndexW)GetProcAddress(hEse, "JetCreateIndexW");
    pJetSetCurrentIndexW set_idx = (pJetSetCurrentIndexW)GetProcAddress(hEse, "JetSetCurrentIndexW");
    pJetGetDatabaseInfoW get_db_w = (pJetGetDatabaseInfoW)GetProcAddress(hEse, "JetGetDatabaseInfoW");
    pJetGetDatabaseInfoA get_db_a = (pJetGetDatabaseInfoA)GetProcAddress(hEse, "JetGetDatabaseInfoA");
    pJetGetTableInfoA get_tbl_a = (pJetGetTableInfoA)GetProcAddress(hEse, "JetGetTableInfoA");
    pJetGetCurrentIndexA get_idx_a = (pJetGetCurrentIndexA)GetProcAddress(hEse, "JetGetCurrentIndexA");
    pJetBackupInstanceW backup_w = (pJetBackupInstanceW)GetProcAddress(hEse, "JetBackupInstanceW");
    pJetRestoreInstanceW restore_w = (pJetRestoreInstanceW)GetProcAddress(hEse, "JetRestoreInstanceW");
    pJetCompactW compact_w = (pJetCompactW)GetProcAddress(hEse, "JetCompactW");
    pJetDefragment3W defrag_w = (pJetDefragment3W)GetProcAddress(hEse, "JetDefragment3W");
    pJetDatabaseScan scan_fn = (pJetDatabaseScan)GetProcAddress(hEse, "JetDatabaseScan");

    CHECK(create_inst && jet_init && jet_term && begin_ses && create_db && create_tbl && add_col && create_idx &&
          set_idx && get_db_w && get_db_a && get_tbl_a && get_idx_a && backup_w && restore_w && compact_w && defrag_w && scan_fn,
          "esent exports missing");
    if (!create_inst || !get_db_a) return;

    ULONG_PTR inst = 0, ses = 0, tbl = 0;
    ULONG dbid = 0;
    LONG err = create_inst(&inst, L"sib_io_inst");
    CHECK(err == 0, "JetCreateInstanceW failed %ld", (long)err);
    err = jet_init(&inst);
    CHECK(err == 0, "JetInit failed %ld", (long)err);
    err = begin_ses(inst, &ses, NULL, NULL);
    CHECK(err == 0, "JetBeginSession failed %ld", (long)err);

    /* Non-ASCII Latin-1 U+00E9 ('e' acute): CP1252 = 0xE9 (1 byte), UTF-8 = 0xC3 0xA9 (2 bytes) */
    WCHAR db_w[512];
    swprintf(db_w, 512, L"%ls\\caf\x00E9_db.edb", tmp_dir_w);
    err = create_db(ses, db_w, NULL, &dbid, 0);
    CHECK(err == 0, "JetCreateDatabaseW failed %ld", (long)err);

    const WCHAR *tbl_w = L"caf\x00E9_tbl";
    const WCHAR *idx_w = L"caf\x00E9_idx";
    err = create_tbl(ses, dbid, tbl_w, 16, 100, &tbl);
    CHECK(err == 0, "JetCreateTableW failed %ld", (long)err);

    /* Add a column and create the non-ASCII index */
    struct { ULONG cbStruct, columnid, coltyp; WORD wCountry, langid, cp, wCollate; ULONG cbMax, grbit; } cd;
    memset(&cd, 0, sizeof(cd));
    cd.cbStruct = sizeof(cd);
    cd.coltyp = 4; /* JET_coltypLong */
    ULONG colid = 0;
    err = add_col(ses, tbl, L"id", &cd, NULL, 0, &colid);
    CHECK(err == 0, "JetAddColumnW failed %ld", (long)err);

    const WCHAR key_def[] = L"+id\0";
    err = create_idx(ses, tbl, idx_w, 0, key_def, sizeof(key_def), 100);
    CHECK(err == 0, "JetCreateIndexW failed %ld", (long)err);
    err = set_idx(ses, tbl, idx_w);
    CHECK(err == 0, "JetSetCurrentIndexW failed %ld", (long)err);

    /* Expected ACP bytes via WideCharToMultiByte(CP_ACP) matching JetGetDatabaseInfoW */
    WCHAR got_db_w[512];
    memset(got_db_w, 0, sizeof(got_db_w));
    err = get_db_w(ses, dbid, got_db_w, sizeof(got_db_w), 0 /* JET_DbInfoFilename */);
    CHECK(err == 0 && got_db_w[0] != 0, "JetGetDatabaseInfoW failed %ld", (long)err);

    char exp_db[512], exp_tbl[64], exp_idx[64];
    int n_db = WideCharToMultiByte(CP_ACP, 0, got_db_w, -1, exp_db, sizeof(exp_db), NULL, NULL);
    int n_tbl = WideCharToMultiByte(CP_ACP, 0, tbl_w, -1, exp_tbl, sizeof(exp_tbl), NULL, NULL);
    int n_idx = WideCharToMultiByte(CP_ACP, 0, idx_w, -1, exp_idx, sizeof(exp_idx), NULL, NULL);
    CHECK(n_db > 0 && n_tbl == 9 && n_idx == 9, "WideCharToMultiByte unexpected lens %d %d %d", n_db, n_tbl, n_idx);

    /* SIB-ACP-2: JetGetDatabaseInfoA / JetGetTableInfoA / JetGetCurrentIndexA must return ACP (0xE9), not UTF-8 (0xC3 0xA9) */
    char got_db[512], got_tbl[64], got_idx[64];
    memset(got_db, 0, sizeof(got_db));
    err = get_db_a(ses, dbid, got_db, (ULONG)n_db /* exact ACP size! */, 0 /* JET_DbInfoFilename */);
    CHECK(err == 0 && strcmp(got_db, exp_db) == 0 && strchr(got_db, (char)0xE9) != NULL && strstr(got_db, "\xC3\xA9") == NULL,
          "JetGetDatabaseInfoA ACP mismatch: err=%ld got='%s' exp='%s'", (long)err, got_db, exp_db);

    memset(got_tbl, 0, sizeof(got_tbl));
    err = get_tbl_a(ses, tbl, got_tbl, (ULONG)n_tbl /* exact ACP size! */, 1 /* JET_TblInfoName */);
    CHECK(err == 0 && strcmp(got_tbl, exp_tbl) == 0 && strchr(got_tbl, (char)0xE9) != NULL && strstr(got_tbl, "\xC3\xA9") == NULL,
          "JetGetTableInfoA ACP mismatch: err=%ld got='%s' exp='%s'", (long)err, got_tbl, exp_tbl);

    memset(got_idx, 0, sizeof(got_idx));
    err = get_idx_a(ses, tbl, got_idx, (ULONG)n_idx /* exact ACP size! */);
    CHECK(err == 0 && strcmp(got_idx, exp_idx) == 0 && strchr(got_idx, (char)0xE9) != NULL && strstr(got_idx, "\xC3\xA9") == NULL,
          "JetGetCurrentIndexA ACP mismatch: err=%ld got='%s' exp='%s'", (long)err, got_idx, exp_idx);

    /* LT-C2-04: Non-executable callback (PAGE_READWRITE) must be rejected with JET_errInvalidParameter (-1003) */
    WCHAR bdir[512], dst_db[512];
    swprintf(bdir, 512, L"%ls\\ese_bak", tmp_dir_w);
    swprintf(dst_db, 512, L"%ls\\ese_cmp.edb", tmp_dir_w);
    CreateDirectoryW(bdir, NULL);

    CHECK(backup_w(inst, bdir, 0, rw_cb) == -1003, "JetBackupInstanceW(NX cb) expected -1003");
    CHECK(restore_w(inst, bdir, bdir, rw_cb) == -1003, "JetRestoreInstanceW(NX cb) expected -1003");
    CHECK(compact_w(ses, db_w, dst_db, rw_cb, NULL, 0) == -1003, "JetCompactW(NX cb) expected -1003");
    CHECK(defrag_w(ses, dbid, NULL, NULL, NULL, 0, rw_cb, 0) == -1003, "JetDefragment3W(NX cb) expected -1003");
    CHECK(scan_fn(ses, dbid, NULL, 0, rw_cb, 0) == -1003, "JetDatabaseScan(NX cb) expected -1003");

    if (close_tbl) close_tbl(ses, tbl);
    if (close_db) close_db(ses, dbid, 0);
    if (end_ses) end_ses(ses, 0);
    jet_term(inst);
}

/* ---- 4. mscms: FIFO InstallColorProfileW/EnumColorProfilesW, unprobed pDeviceName / OpenColorProfileA ---- */
typedef struct {
    DWORD dwSize, dwVersion, dwFields;
    const char *pDeviceName;
    DWORD dwMediaType, dwDitheringMode, dwResolution[2], dwCMMType, dwClass;
    DWORD dwDataColorSpace, dwConnectionSpace, dwSignature, dwPlatform, dwProfileFlags;
    DWORD dwManufacturer, dwModel, dwAttributes[2], dwRenderingIntent, dwCreator, dwDeviceClass;
} ENUMTYPEA_T;

typedef struct {
    DWORD dwSize, dwVersion, dwFields;
    const WCHAR *pDeviceName;
    DWORD dwMediaType, dwDitheringMode, dwResolution[2], dwCMMType, dwClass;
    DWORD dwDataColorSpace, dwConnectionSpace, dwSignature, dwPlatform, dwProfileFlags;
    DWORD dwManufacturer, dwModel, dwAttributes[2], dwRenderingIntent, dwCreator, dwDeviceClass;
} ENUMTYPEW_T;

typedef struct {
    DWORD dwType;
    void *pProfileData;
    DWORD cbDataSize;
} PROFILE_T;

static void test_mscms_fifo(const WCHAR *fifo_w)
{
    HMODULE hCms = LoadLibraryW(L"mscms.dll");
    CHECK(hCms != NULL, "LoadLibrary mscms failed");
    if (!hCms) return;
    typedef BOOL (WINAPI *pInstallW)(const WCHAR *, const WCHAR *);
    typedef BOOL (WINAPI *pEnumW)(const WCHAR *, ENUMTYPEW_T *, BYTE *, DWORD *, DWORD *);
    pInstallW inst_w = (pInstallW)GetProcAddress(hCms, "InstallColorProfileW");
    pEnumW enum_w = (pEnumW)GetProcAddress(hCms, "EnumColorProfilesW");
    CHECK(inst_w && enum_w, "mscms exports missing");
    if (!inst_w || !enum_w) return;

    /* InstallColorProfileW on FIFO must fail immediately without hanging */
    BOOL ok = inst_w(NULL, fifo_w);
    CHECK(!ok, "InstallColorProfileW(FIFO) expected FALSE");

    /* EnumColorProfilesW with a FIFO .icm inside prefix color dir must not hang */
    ENUMTYPEW_T et;
    memset(&et, 0, sizeof(et));
    et.dwSize = sizeof(et);
    et.dwVersion = 0x0300;
    DWORD sz = 0, num = 0;
    (void)enum_w(NULL, &et, NULL, &sz, &num);
    CHECK(sz > 0, "EnumColorProfilesW returned sz=0");
}

static void test_mscms_nonfifo(void)
{
    HMODULE hCms = LoadLibraryW(L"mscms.dll");
    CHECK(hCms != NULL, "LoadLibrary mscms failed");
    if (!hCms) return;
    typedef BOOL (WINAPI *pEnumA)(const char *, ENUMTYPEA_T *, BYTE *, DWORD *, DWORD *);
    typedef BOOL (WINAPI *pEnumW)(const WCHAR *, ENUMTYPEW_T *, BYTE *, DWORD *, DWORD *);
    typedef HANDLE (WINAPI *pOpenA)(const PROFILE_T *, DWORD, DWORD, DWORD);
    pEnumA enum_a = (pEnumA)GetProcAddress(hCms, "EnumColorProfilesA");
    pEnumW enum_w = (pEnumW)GetProcAddress(hCms, "EnumColorProfilesW");
    pOpenA open_a = (pOpenA)GetProcAddress(hCms, "OpenColorProfileA");
    CHECK(enum_a && enum_w && open_a, "mscms exports missing");
    if (!enum_a || !enum_w || !open_a) return;

    /* LT-C1-04: EnumColorProfilesA with unmapped pDeviceName must return FALSE/ERROR_INVALID_PARAMETER, not SIGSEGV */
    ENUMTYPEA_T eta;
    memset(&eta, 0, sizeof(eta));
    eta.dwSize = sizeof(eta);
    eta.dwVersion = 0x0300;
    eta.dwFields = 0x00000001u /* ET_DEVICENAME */;
    eta.pDeviceName = (const char *)(uintptr_t)0x1234;
    DWORD sz = 0, num = 0;
    SetLastError(0);
    BOOL ok = enum_a(NULL, &eta, NULL, &sz, &num);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
          "EnumColorProfilesA(bad pDeviceName) expected FALSE/87, got %d/%lu", ok, (unsigned long)GetLastError());

    ENUMTYPEW_T etw;
    memset(&etw, 0, sizeof(etw));
    etw.dwSize = sizeof(etw);
    etw.dwVersion = 0x0300;
    etw.dwFields = 0x00000001u /* ET_DEVICENAME */;
    etw.pDeviceName = (const WCHAR *)(uintptr_t)0x1234;
    SetLastError(0);
    ok = enum_w(NULL, &etw, NULL, &sz, &num);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
          "EnumColorProfilesW(bad pDeviceName) expected FALSE/87, got %d/%lu", ok, (unsigned long)GetLastError());

    PROFILE_T pr;
    pr.dwType = 1 /* PROFILE_FILENAME */;
    pr.pProfileData = (void *)(uintptr_t)0x1234;
    pr.cbDataSize = 16;
    SetLastError(0);
    HANDLE hp = open_a(&pr, 1, 1, 3);
    CHECK(hp == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "OpenColorProfileA(bad pProfileData) expected NULL/87, got %p/%lu", hp, (unsigned long)GetLastError());
}

/* ---- 5. webauthn: FIFO webauthn.dat in prefix ---- */
static void test_webauthn_fifo(void)
{
    HMODULE hWa = LoadLibraryW(L"webauthn.dll");
    CHECK(hWa != NULL, "LoadLibrary webauthn failed");
    if (!hWa) return;
    typedef HRESULT (WINAPI *pGetCreds)(const void *, void **);
    typedef void (WINAPI *pFreeCreds)(void *);
    pGetCreds get_c = (pGetCreds)GetProcAddress(hWa, "WebAuthNGetPlatformCredentialList");
    pFreeCreds free_c = (pFreeCreds)GetProcAddress(hWa, "WebAuthNFreePlatformCredentialList");
    CHECK(get_c && free_c, "webauthn exports missing");
    if (!get_c) return;

    void *list = NULL;
    HRESULT hr = get_c(NULL, &list);
    /* Must NOT hang on FIFO webauthn.dat; returns NTE_NOT_FOUND / failure */
    CHECK(FAILED(hr) && list == NULL, "WebAuthNGetPlatformCredentialList(FIFO vault) expected failure, got hr=0x%08lx", (unsigned long)hr);
    if (list && free_c) free_c(list);
}

/* ---- 6. wer: FIFO Report.wer in WER store ---- */
static void test_wer_fifo(void)
{
    HMODULE hWer = LoadLibraryW(L"wer.dll");
    CHECK(hWer != NULL, "LoadLibrary wer failed");
    if (!hWer) return;
    typedef HRESULT (WINAPI *pStoreOpen)(DWORD, HANDLE *);
    typedef void (WINAPI *pStoreClose)(HANDLE);
    typedef HRESULT (WINAPI *pQueryMeta)(HANDLE, const WCHAR *, void *);
    pStoreOpen open_fn = (pStoreOpen)GetProcAddress(hWer, "WerStoreOpen");
    pStoreClose close_fn = (pStoreClose)GetProcAddress(hWer, "WerStoreClose");
    pQueryMeta query_fn = (pQueryMeta)GetProcAddress(hWer, "WerStoreQueryReportMetadataV2");
    CHECK(open_fn && close_fn && query_fn, "wer exports missing");
    if (!open_fn || !close_fn || !query_fn) return;

    HANDLE hs = NULL;
    HRESULT hr = open_fn(2 /* E_STORE_MACHINE_ARCHIVE */, &hs);
    CHECK(hr == S_OK && hs != NULL, "WerStoreOpen failed hr=0x%08lx", (unsigned long)hr);
    if (hs) {
        /* Large enough buffer for WER_REPORT_METADATA_V2 (~16 KiB) */
        void *meta = VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(meta != NULL, "VirtualAlloc meta failed");
        if (meta) {
            hr = query_fn(hs, L"AppCrash_fifo_1", meta);
            CHECK(FAILED(hr), "WerStoreQueryReportMetadataV2(FIFO Report.wer) expected failure, got hr=0x%08lx", (unsigned long)hr);
            VirtualFree(meta, 0, MEM_RELEASE);
        }
        close_fn(hs);
    }
}

/* ---- 7. directml: uncapped Reset / BindInputs ---- */
typedef struct MockD3D12 {
    void **vtbl;
    LONG refs;
} MockD3D12;

static HRESULT WINAPI mock_d3d12_qi(void *self, const G16 *riid, void **ppv)
{
    MockD3D12 *m = (MockD3D12 *)self;
    if (memcmp(riid, &G_IUnknown, 16) == 0 || memcmp(riid, &G_IID_ID3D12Device, 16) == 0) {
        InterlockedIncrement(&m->refs);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_d3d12_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockD3D12 *)self)->refs); }
static ULONG WINAPI mock_d3d12_release(void *self) { return (ULONG)InterlockedDecrement(&((MockD3D12 *)self)->refs); }

static void test_directml_nonfifo(void)
{
    HMODULE hDml = LoadLibraryW(L"DirectML.dll");
    CHECK(hDml != NULL, "LoadLibrary DirectML failed");
    if (!hDml) return;
    typedef HRESULT (WINAPI *pDMLCreateDevice)(void *, uint32_t, const G16 *, void **);
    pDMLCreateDevice create_dev = (pDMLCreateDevice)GetProcAddress(hDml, "DMLCreateDevice");
    CHECK(create_dev != NULL, "DMLCreateDevice missing");
    if (!create_dev) return;

    void *vtbl[3] = { (void *)mock_d3d12_qi, (void *)mock_d3d12_addref, (void *)mock_d3d12_release };
    MockD3D12 mock = { vtbl, 1 };
    void *dev = NULL;
    HRESULT hr = create_dev(&mock, 0, &G_IID_IDMLDevice, &dev);
    CHECK(hr == S_OK && dev != NULL, "DMLCreateDevice failed hr=0x%08lx", (unsigned long)hr);
    if (!dev) return;

    /* CreateOperatorInitializer(0, NULL) */
    typedef HRESULT (WINAPI *pCreateInit)(void *, uint32_t, void *const *, const G16 *, void **);
    typedef HRESULT (WINAPI *pReset)(void *, uint32_t, void *const *);
    void *init = NULL;
    hr = ((pCreateInit)vslot(dev, 10))(dev, 0, NULL, &G_IID_IDMLOpInit, &init);
    CHECK(hr == S_OK && init != NULL, "CreateOperatorInitializer(0) failed hr=0x%08lx", (unsigned long)hr);
    if (init) {
        /* Uncapped Reset (past old 65536 cap): 70000 NULL entries fail cleanly with E_INVALIDARG (no OOM abort);
         * huge unreadable count fails cleanly with E_INVALIDARG without reserving unboundedly. */
        uint32_t big_n = 70000u;
        void *arr = VirtualAlloc(NULL, (size_t)big_n * sizeof(void *), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(arr != NULL, "VirtualAlloc dml ops failed");
        if (arr) {
            hr = ((pReset)vslot(init, 9))(init, big_n, (void *const *)arr);
            CHECK(hr == E_INVALIDARG, "IDMLOperatorInitializer::Reset(70000, nulls) expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);
            hr = ((pReset)vslot(init, 9))(init, 0xFFFFFFFFu, (void *const *)arr);
            CHECK(hr == E_INVALIDARG, "IDMLOperatorInitializer::Reset(UINT_MAX) expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);
            VirtualFree(arr, 0, MEM_RELEASE);
        }
        com_release(init);
    }

    /* CreateBindingTable + BindInputs with huge count */
    typedef HRESULT (WINAPI *pCreateBT)(void *, const void *, const G16 *, void **);
    typedef void (WINAPI *pBindInputs)(void *, uint32_t, const void *);
    void *bt = NULL;
    hr = ((pCreateBT)vslot(dev, 12))(dev, NULL, &G_IID_IDMLBindTable, &bt);
    CHECK(hr == S_OK && bt != NULL, "CreateBindingTable failed hr=0x%08lx", (unsigned long)hr);
    if (bt) {
        uint32_t big_n = 70000u;
        void *descs = VirtualAlloc(NULL, (size_t)big_n * (sizeof(void *) * 2), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(descs != NULL, "VirtualAlloc dml descs failed");
        if (descs) {
            ((pBindInputs)vslot(bt, 8))(bt, big_n, descs);
            VirtualFree(descs, 0, MEM_RELEASE);
        }
        com_release(bt);
    }

    com_release(dev);
}

/* ---- 8. dstorage: chunked O(1)-heap SetRequestResults ---- */
typedef struct {
    uint64_t Id;
    HRESULT Result;
    uint32_t Pad;
} DS_DECOMP_RES_T;

static void test_dstorage_nonfifo(void)
{
    HMODULE hDs = LoadLibraryW(L"dstorage.dll");
    CHECK(hDs != NULL, "LoadLibrary dstorage failed");
    if (!hDs) return;
    typedef HRESULT (WINAPI *pGetFactory)(const G16 *, void **);
    pGetFactory get_f = (pGetFactory)GetProcAddress(hDs, "DStorageGetFactory");
    CHECK(get_f != NULL, "DStorageGetFactory missing");
    if (!get_f) return;

    void *q = NULL;
    HRESULT hr = get_f(&G_IID_IDSDecompQ, &q);
    CHECK(hr == S_OK && q != NULL, "DStorageGetFactory(CustomDecompQueue) failed hr=0x%08lx", (unsigned long)hr);
    if (!q) return;

    typedef HRESULT (WINAPI *pSetResults)(void *, uint32_t, const DS_DECOMP_RES_T *);
    /* 1M entries (16 MiB) — exercises multi-chunk loop with zero heap allocation */
    uint32_t cnt = 1024u * 1024u;
    DS_DECOMP_RES_T *buf = (DS_DECOMP_RES_T *)VirtualAlloc(NULL, (size_t)cnt * sizeof(DS_DECOMP_RES_T),
                                                          MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(buf != NULL, "VirtualAlloc dstorage results failed");
    if (buf) {
        hr = ((pSetResults)vslot(q, 5))(q, cnt, buf);
        CHECK(hr == S_OK, "SetRequestResults(1M) failed hr=0x%08lx", (unsigned long)hr);
        /* Invalid pointer must still fail with E_POINTER */
        hr = ((pSetResults)vslot(q, 5))(q, 4, (const DS_DECOMP_RES_T *)(uintptr_t)0x1234);
        CHECK(hr == E_POINTER, "SetRequestResults(bad ptr) expected E_POINTER, got 0x%08lx", (unsigned long)hr);
        VirtualFree(buf, 0, MEM_RELEASE);
    }
    com_release(q);
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        printf("Usage: test_sib_io_fifo_1440.exe <mode> <Z:tmpdir>\n");
        return 2;
    }
    const char *mode = argv[1];
    WCHAR tmp_w[512], fifo_w[512];
    MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, tmp_w, 512);
    swprintf(fifo_w, 512, L"%ls\\test.fifo", tmp_w);

    /* Non-executable readable callback page for LT-C2-04 / LT-C2-07 */
    uint8_t *rw_cb = (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(rw_cb != NULL, "VirtualAlloc rw_cb failed");
    if (rw_cb) rw_cb[0] = 0xC3; /* ret */

    int all = (strcmp(mode, "all") == 0);
    if (all || strcmp(mode, "fifo_avi") == 0)      test_avifil32_fifo(fifo_w, tmp_w);
    if (all || strcmp(mode, "fifo_dmusic") == 0)   test_dmusic_fifo(fifo_w);
    if (all || strcmp(mode, "fifo_esent") == 0)    test_esent_fifo(fifo_w);
    if (all || strcmp(mode, "fifo_mscms") == 0)    test_mscms_fifo(fifo_w);
    if (all || strcmp(mode, "fifo_webauthn") == 0) test_webauthn_fifo();
    if (all || strcmp(mode, "fifo_wer") == 0)      test_wer_fifo();
    if (all || strcmp(mode, "nonfifo") == 0) {
        test_avifil32_nonfifo(tmp_w, rw_cb);
        test_esent_nonfifo(tmp_w, rw_cb);
        test_mscms_nonfifo();
        test_directml_nonfifo();
        test_dstorage_nonfifo();
    }

    if (rw_cb) VirtualFree(rw_cb, 0, MEM_RELEASE);
    if (g_fail == 0) {
        printf("TEST_SIB_IO_FIFO_1440 OK\n");
        return 0;
    }
    printf("TEST_SIB_IO_FIFO_1440 FAILED (%d)\n", g_fail);
    return 1;
}
