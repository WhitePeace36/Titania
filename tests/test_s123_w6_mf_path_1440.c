/* Regression test for Sweep 123 Wave 6 (Win11 26100 parity):
 *   S123-CMS-07 (P1): src/shlwapi_path.cpp - PathMatchSpecExW/A(name, "", ...) -> S_FALSE (while PathMatchSpecW/A -> TRUE)
 *   S123-CMS-39 (P1): src/mfplat.cpp       - IMFMediaType::IsEqual without MF_MT_MAJOR_TYPE -> E_INVALIDARG + *flags = 0
 *   S123-CMS-40 (P2): src/mfplat.cpp       - IMFSample::GetSampleFlags(NULL) -> E_INVALIDARG
 *   S123-CMS-52 (P2): src/metafile.cpp     - PlayEnhMetaFile(NULL, hemf, &rc) -> FALSE + ERROR_INVALID_PARAMETER (87)
 *   S123-CMS-53 (P1): src/metafile.cpp     - GetEnhMetaFileBits & GetEnhMetaFileHeader short/zero buffers -> 0 + ERROR_INSUFFICIENT_BUFFER (122)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <olectl.h>
#include <shlwapi.h>
#include <mfapi.h>
#include <mfobjects.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s | ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf(" (gle=%lu)\n", (unsigned long)GetLastError()); \
        fails++; \
    } \
} while (0)

#ifndef PMSF_NORMAL
#define PMSF_NORMAL 0x00000000
#endif
#ifndef PMSF_MULTIPLE
#define PMSF_MULTIPLE 0x00000001
#endif
#ifndef PMSF_DONT_STRIP_SPACES
#define PMSF_DONT_STRIP_SPACES 0x00010000
#endif

static const GUID k_MF_MT_MAJOR_TYPE = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
static const GUID k_MF_MT_SUBTYPE    = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5 } };
static const GUID k_MFMediaType_Video = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID k_MFMediaType_Audio = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID k_MFVideoFormat_NV12 = { 0x3231564e, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID k_MFAudioFormat_PCM = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };

typedef HRESULT (WINAPI *PFN_MFStartup)(ULONG, DWORD);
typedef HRESULT (WINAPI *PFN_MFShutdown)(void);
typedef HRESULT (WINAPI *PFN_MFCreateMediaType)(IMFMediaType **);
typedef HRESULT (WINAPI *PFN_MFCreateSample)(IMFSample **);
typedef HRESULT (WINAPI *PFN_MFCreateMemoryBuffer)(DWORD, IMFMediaBuffer **);

/* 1. S123-CMS-07: PathMatchSpecExW/A empty spec -> S_FALSE while PathMatchSpecW/A -> TRUE */
static void test_cms07_path_match_spec(void)
{
    CHECK(PathMatchSpecExW(L"a.txt", L"", PMSF_NORMAL) == S_FALSE, "ExW normal empty spec");
    CHECK(PathMatchSpecExW(L"a.txt", L"", PMSF_MULTIPLE) == S_FALSE, "ExW multiple empty spec");
    CHECK(PathMatchSpecExW(L"a.txt", L"", PMSF_DONT_STRIP_SPACES) == S_FALSE, "ExW dont-strip empty spec");
    CHECK(PathMatchSpecExW(L".hidden", L"", PMSF_NORMAL) == S_FALSE, "ExW .hidden empty spec");
    CHECK(PathMatchSpecExW(L"", L"", PMSF_NORMAL) == S_FALSE, "ExW empty name + empty spec");
    CHECK(PathMatchSpecExA("a.txt", "", PMSF_NORMAL) == S_FALSE, "ExA normal empty spec");
    CHECK(PathMatchSpecExA("a.txt", "", PMSF_MULTIPLE) == S_FALSE, "ExA multiple empty spec");
    CHECK(PathMatchSpecExA("", "", PMSF_NORMAL) == S_FALSE, "ExA empty name + empty spec");
    CHECK(PathMatchSpecExA("a\xE4.txt", "", PMSF_NORMAL) == S_FALSE, "ExA non-ASCII empty spec");

    CHECK(PathMatchSpecW(L"a.txt", L"") == TRUE, "SpecW empty spec matches");
    CHECK(PathMatchSpecW(L"", L"") == TRUE, "SpecW empty name + empty spec matches");
    CHECK(PathMatchSpecA("a.txt", "") == TRUE, "SpecA empty spec matches");
    CHECK(PathMatchSpecA("", "") == TRUE, "SpecA empty name + empty spec matches");
    CHECK(PathMatchSpecA("a\xE4.txt", "") == TRUE, "SpecA non-ASCII empty spec matches");

    CHECK(PathMatchSpecW(NULL, L"") == FALSE, "SpecW NULL name");
    CHECK(PathMatchSpecW(L"a.txt", NULL) == FALSE, "SpecW NULL spec");
    CHECK(PathMatchSpecA(NULL, "") == FALSE, "SpecA NULL name");
    CHECK(PathMatchSpecA("a.txt", NULL) == FALSE, "SpecA NULL spec");

    CHECK(PathMatchSpecExW(NULL, NULL, 0) == S_FALSE, "ExW NULL,NULL");
    CHECK(PathMatchSpecExW(NULL, L"", 0) == E_INVALIDARG, "ExW NULL,empty");
    CHECK(PathMatchSpecExW(L"a.txt", NULL, 0) == E_INVALIDARG, "ExW name,NULL");
    CHECK(PathMatchSpecExA(NULL, NULL, 0) == S_FALSE, "ExA NULL,NULL");
    CHECK(PathMatchSpecExA(NULL, "", 0) == E_INVALIDARG, "ExA NULL,empty");
    CHECK(PathMatchSpecExA("a.txt", NULL, 0) == E_INVALIDARG, "ExA name,NULL");

    /* Win11 26100 does not strip trailing spaces before ';' or end of spec */
    CHECK(PathMatchSpecW(L"a.txt", L"*.c;*.txt") == TRUE, "SpecW normal multi");
    CHECK(PathMatchSpecW(L"a.txt", L"*.txt ;*.c") == FALSE, "SpecW trailing space before ';'");
    CHECK(PathMatchSpecW(L"foo", L"*.* ;*.c") == FALSE, "SpecW trailing space after *.*");
    CHECK(PathMatchSpecW(L"a.txt", L"*.txt ") == FALSE, "SpecW trailing space at end");
}

/* 2 & 3. S123-CMS-39 & S123-CMS-40: IMFMediaType::IsEqual & IMFSample::GetSampleFlags */
static void test_cms39_40_mfplat(void)
{
    HMODULE mf = LoadLibraryW(L"mfplat.dll");
    CHECK(mf != NULL, "LoadLibraryW(mfplat.dll)");
    if (!mf) return;

    PFN_MFStartup pStartup = (PFN_MFStartup)(void *)GetProcAddress(mf, "MFStartup");
    PFN_MFShutdown pShutdown = (PFN_MFShutdown)(void *)GetProcAddress(mf, "MFShutdown");
    PFN_MFCreateMediaType pCreateMT = (PFN_MFCreateMediaType)(void *)GetProcAddress(mf, "MFCreateMediaType");
    PFN_MFCreateSample pCreateSample = (PFN_MFCreateSample)(void *)GetProcAddress(mf, "MFCreateSample");
    PFN_MFCreateMemoryBuffer pCreateBuf = (PFN_MFCreateMemoryBuffer)(void *)GetProcAddress(mf, "MFCreateMemoryBuffer");
    CHECK(pStartup && pShutdown && pCreateMT && pCreateSample && pCreateBuf, "resolve mfplat exports");
    if (!pStartup || !pShutdown || !pCreateMT || !pCreateSample || !pCreateBuf) {
        FreeLibrary(mf);
        return;
    }

    CHECK(pStartup(MF_VERSION, MFSTARTUP_NOSOCKET) == S_OK, "MFStartup");

    /* S123-CMS-39: IMFMediaType::IsEqual without MF_MT_MAJOR_TYPE */
    IMFMediaType *mt1 = NULL, *mt2 = NULL, *mt3 = NULL;
    CHECK(pCreateMT(&mt1) == S_OK && mt1, "create mt1");
    CHECK(pCreateMT(&mt2) == S_OK && mt2, "create mt2");
    CHECK(pCreateMT(&mt3) == S_OK && mt3, "create mt3");
    if (mt1 && mt2 && mt3) {
        DWORD fl = 0xDEADu;
        HRESULT hr = IMFMediaType_IsEqual(mt1, mt2, &fl);
        CHECK(hr == E_INVALIDARG && fl == 0, "empty vs empty: hr=%08lx fl=%lx", (unsigned long)hr, (unsigned long)fl);

        fl = 0xDEADu;
        hr = IMFMediaType_IsEqual(mt1, NULL, &fl);
        CHECK(hr == E_INVALIDARG && fl == 0, "empty vs NULL: hr=%08lx fl=%lx", (unsigned long)hr, (unsigned long)fl);

        IMFMediaType_SetGUID(mt1, &k_MF_MT_SUBTYPE, &k_MFAudioFormat_PCM);
        IMFMediaType_SetGUID(mt3, &k_MF_MT_MAJOR_TYPE, &k_MFMediaType_Audio);

        fl = 0xDEADu;
        hr = IMFMediaType_IsEqual(mt1, mt3, &fl);
        CHECK(hr == E_INVALIDARG && fl == 0, "no major vs major: hr=%08lx fl=%lx", (unsigned long)hr, (unsigned long)fl);

        fl = 0xDEADu;
        hr = IMFMediaType_IsEqual(mt3, mt1, &fl);
        CHECK(hr == E_INVALIDARG && fl == 0, "major vs no major: hr=%08lx fl=%lx", (unsigned long)hr, (unsigned long)fl);

        CHECK(IMFMediaType_IsEqual(mt3, NULL, &fl) == E_POINTER, "major vs NULL -> E_POINTER (AV hardening)");
        CHECK(IMFMediaType_IsEqual(mt1, mt3, NULL) == E_POINTER, "NULL flags -> E_POINTER (AV hardening)");

        IMFMediaType_SetGUID(mt1, &k_MF_MT_MAJOR_TYPE, &k_MFMediaType_Video);
        IMFMediaType_SetGUID(mt1, &k_MF_MT_SUBTYPE, &k_MFVideoFormat_NV12);
        IMFMediaType_SetGUID(mt2, &k_MF_MT_MAJOR_TYPE, &k_MFMediaType_Video);
        IMFMediaType_SetGUID(mt2, &k_MF_MT_SUBTYPE, &k_MFVideoFormat_NV12);
        fl = 0;
        hr = IMFMediaType_IsEqual(mt1, mt2, &fl);
        CHECK(hr == S_OK && fl == 0xFu, "equal types: hr=%08lx fl=%lx", (unsigned long)hr, (unsigned long)fl);
    }
    if (mt3) IMFMediaType_Release(mt3);
    if (mt2) IMFMediaType_Release(mt2);
    if (mt1) IMFMediaType_Release(mt1);

    /* S123-CMS-40: IMFSample::GetSampleFlags(NULL) == E_INVALIDARG */
    IMFSample *smp = NULL;
    IMFMediaBuffer *buf = NULL;
    CHECK(pCreateSample(&smp) == S_OK && smp, "MFCreateSample");
    CHECK(pCreateBuf(16, &buf) == S_OK && buf, "MFCreateMemoryBuffer");
    if (smp && buf) {
        HRESULT hr = IMFSample_GetSampleFlags(smp, NULL);
        CHECK(hr == E_INVALIDARG, "GetSampleFlags(NULL) hr=%08lx", (unsigned long)hr);
        CHECK(IMFSample_GetSampleTime(smp, NULL) == E_INVALIDARG, "GetSampleTime(NULL)");
        CHECK(IMFSample_GetSampleDuration(smp, NULL) == E_INVALIDARG, "GetSampleDuration(NULL)");

        DWORD sf = 0;
        CHECK(IMFSample_SetSampleFlags(smp, 0x5Au) == S_OK, "SetSampleFlags");
        CHECK(IMFSample_GetSampleFlags(smp, &sf) == S_OK && sf == 0x5Au, "GetSampleFlags roundtrip %lx", (unsigned long)sf);

        /* Preserved Win11 26100 behaviors verified in S123-CMS-40 */
        CHECK(IMFMediaBuffer_Unlock(buf) == S_OK, "Unlock when unlocked -> S_OK");
        CHECK(IMFSample_AddBuffer(smp, buf) == S_OK, "AddBuffer");
        CHECK(IMFSample_ConvertToContiguousBuffer(smp, NULL) == S_OK, "ConvertToContiguousBuffer(NULL) on 1-buffer sample -> S_OK");
    }
    if (buf) IMFMediaBuffer_Release(buf);
    if (smp) IMFSample_Release(smp);

    pShutdown();
    FreeLibrary(mf);
}

/* 4 & 5. S123-CMS-52 & S123-CMS-53: PlayEnhMetaFile(NULL) & GetEnhMetaFileBits/Header short buffers */
static void test_cms52_53_metafile(void)
{
    RECT frame = { 0, 0, 1000, 1000 };
    HDC rec = CreateEnhMetaFileW(NULL, NULL, &frame, L"App\0Title\0");
    CHECK(rec != NULL, "CreateEnhMetaFileW");
    if (!rec) return;

    HBRUSH red = CreateSolidBrush(RGB(255, 0, 0));
    RECT r32 = { 0, 0, 32, 32 };
    FillRect(rec, &r32, red);
    DeleteObject(red);
    HENHMETAFILE hemf = CloseEnhMetaFile(rec);
    CHECK(hemf != NULL, "CloseEnhMetaFile");
    if (!hemf) return;

    /* S123-CMS-52: PlayEnhMetaFile NULL hdc -> ERROR_INVALID_PARAMETER (87) */
    HDC memdc = CreateCompatibleDC(NULL);
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = 32;
    bi.bmiHeader.biHeight = -32;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void *px_bits = NULL;
    HBITMAP dib = CreateDIBSection(memdc, &bi, DIB_RGB_COLORS, &px_bits, NULL, 0);
    HGDIOBJ old_bmp = SelectObject(memdc, dib);

    SetLastError(0xdeadbeef);
    CHECK(!PlayEnhMetaFile(NULL, hemf, &r32) && GetLastError() == ERROR_INVALID_PARAMETER, "PlayEnhMetaFile(NULL hdc)");

    SetLastError(0xdeadbeef);
    CHECK(!PlayEnhMetaFile(memdc, hemf, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "PlayEnhMetaFile(NULL rect)");

    SetLastError(0xdeadbeef);
    CHECK(!PlayEnhMetaFile(memdc, NULL, &r32) && GetLastError() == ERROR_INVALID_HANDLE, "PlayEnhMetaFile(NULL hemf)");

    SetLastError(0xdeadbeef);
    CHECK(!PlayEnhMetaFile(memdc, NULL, NULL) && GetLastError() == ERROR_INVALID_HANDLE, "PlayEnhMetaFile(NULL hemf, NULL rect)");

    SetLastError(0xdeadbeef);
    CHECK(!PlayEnhMetaFile((HDC)(ULONG_PTR)0x12345678u, hemf, &r32) && GetLastError() == ERROR_INVALID_HANDLE,
          "PlayEnhMetaFile(bogus hdc)");

    CHECK(PlayEnhMetaFile(memdc, hemf, &r32) == TRUE, "PlayEnhMetaFile valid");
    COLORREF c = GetPixel(memdc, 16, 16);
    CHECK(GetRValue(c) > 240 && GetGValue(c) < 15 && GetBValue(c) < 15, "played red pixel rgb=%06lx", (unsigned long)c);

    SelectObject(memdc, old_bmp);
    DeleteObject(dib);
    DeleteDC(memdc);

    /* S123-CMS-53: GetEnhMetaFileBits & GetEnhMetaFileHeader short/zero buffers -> 0 + 122 */
    UINT sz = GetEnhMetaFileBits(hemf, 0, NULL);
    UINT hsz = GetEnhMetaFileHeader(hemf, 0, NULL);
    CHECK(sz > 100, "GetEnhMetaFileBits query size=%u", sz);
    /* Win11 26100 (S145-OPEN-14 / S145-WO-49): GetEnhMetaFileHeader(hemf, 0, NULL) returns full EMR_HEADER::nSize
     * including the 11-WCHAR description L"App\0Title\0" (108 + ((11*2 + 3) & ~3) = 132). */
    CHECK(hsz == sizeof(ENHMETAHEADER) + 24, "GetEnhMetaFileHeader query size=%u want=%u", hsz, (unsigned)(sizeof(ENHMETAHEADER) + 24));

    BYTE *buf = (BYTE *)malloc(sz + 64);
    CHECK(buf != NULL, "malloc bits buf");
    if (buf) {
        memset(buf, 0xCC, sz + 64);
        SetLastError(0xdeadbeef);
        CHECK(GetEnhMetaFileBits(hemf, 0, buf) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && buf[0] == 0xCC,
              "GetEnhMetaFileBits(0, buf)");

        SetLastError(0xdeadbeef);
        CHECK(GetEnhMetaFileBits(hemf, 16, buf) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && buf[0] == 0xCC,
              "GetEnhMetaFileBits(16, buf)");

        SetLastError(0xdeadbeef);
        CHECK(GetEnhMetaFileBits(hemf, sz - 1, buf) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && buf[0] == 0xCC,
              "GetEnhMetaFileBits(sz-1, buf)");

        CHECK(GetEnhMetaFileBits(hemf, sz, buf) == sz, "GetEnhMetaFileBits(sz, buf)");
        CHECK(GetEnhMetaFileBits(hemf, sz + 64, buf) == sz, "GetEnhMetaFileBits(sz+64, buf)");

        /* Roundtrip via SetEnhMetaFileBits */
        HENHMETAFILE h2 = SetEnhMetaFileBits(sz, buf);
        CHECK(h2 != NULL && GetEnhMetaFileBits(h2, 0, NULL) == sz, "SetEnhMetaFileBits roundtrip");
        if (h2) DeleteEnhMetaFile(h2);
        free(buf);
    }

    BYTE hdr_raw[sizeof(ENHMETAHEADER) + 64];
    memset(hdr_raw, 0xCC, sizeof hdr_raw);

    SetLastError(0xdeadbeef);
    CHECK(GetEnhMetaFileHeader(hemf, 0, (ENHMETAHEADER *)hdr_raw) == 0 &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && hdr_raw[0] == 0xCC,
          "GetEnhMetaFileHeader(0, buf)");

    SetLastError(0xdeadbeef);
    CHECK(GetEnhMetaFileHeader(hemf, 16, (ENHMETAHEADER *)hdr_raw) == 0 &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && hdr_raw[0] == 0xCC,
          "GetEnhMetaFileHeader(16, buf)");

    SetLastError(0xdeadbeef);
    CHECK(GetEnhMetaFileHeader(hemf, 40, (ENHMETAHEADER *)hdr_raw) == 0 &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && hdr_raw[0] == 0xCC,
          "GetEnhMetaFileHeader(40, buf)");

    SetLastError(0xdeadbeef);
    CHECK(GetEnhMetaFileHeader(hemf, 87, (ENHMETAHEADER *)hdr_raw) == 0 &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && hdr_raw[0] == 0xCC,
          "GetEnhMetaFileHeader(87, buf)");

    /* NT 3.1 (88B) and NT 4 (100B) ENHMETAHEADER sizes must succeed with partial struct copy */
    memset(hdr_raw, 0xCC, sizeof hdr_raw);
    CHECK(GetEnhMetaFileHeader(hemf, 88, (ENHMETAHEADER *)hdr_raw) == 88 && hdr_raw[88] == 0xCC,
          "GetEnhMetaFileHeader(88, buf) v1 compat");
    memset(hdr_raw, 0xCC, sizeof hdr_raw);
    CHECK(GetEnhMetaFileHeader(hemf, 100, (ENHMETAHEADER *)hdr_raw) == 100 && hdr_raw[100] == 0xCC,
          "GetEnhMetaFileHeader(100, buf) v2 compat");

    /* Must succeed with exact sizeof(ENHMETAHEADER) even though EMF has a description (nSize > 108) */
    ENHMETAHEADER eh;
    memset(&eh, 0, sizeof eh);
    CHECK(GetEnhMetaFileHeader(hemf, sizeof eh, &eh) == sizeof eh &&
          eh.iType == EMR_HEADER && eh.dSignature == ENHMETA_SIGNATURE && eh.nDescription == 11,
          "GetEnhMetaFileHeader(sizeof, &eh) with description");

    CHECK(GetEnhMetaFileHeader(hemf, sizeof hdr_raw, (ENHMETAHEADER *)hdr_raw) == sizeof(ENHMETAHEADER),
          "GetEnhMetaFileHeader(oversized) returns sizeof(ENHMETAHEADER)");

    /* Legacy 88-byte ENHMETAHEADER EMF */
    BYTE emf88[108];
    memset(emf88, 0, sizeof emf88);
    DWORD d;
    d = 1; memcpy(emf88 + 0, &d, 4);           /* EMR_HEADER */
    d = 88; memcpy(emf88 + 4, &d, 4);          /* nSize = 88 (NT 3.1 header) */
    d = ENHMETA_SIGNATURE; memcpy(emf88 + 40, &d, 4);
    d = 0x10000; memcpy(emf88 + 44, &d, 4);    /* nVersion */
    d = 108; memcpy(emf88 + 48, &d, 4);        /* nBytes */
    d = 2; memcpy(emf88 + 52, &d, 4);          /* nRecords */
    { WORD sh = 1; memcpy(emf88 + 56, &sh, 2); } /* sHandles >= 1 (Win11 26100) */
    d = 14; memcpy(emf88 + 88, &d, 4);         /* EMR_EOF */
    d = 20; memcpy(emf88 + 92, &d, 4);         /* nSize */
    d = 20; memcpy(emf88 + 104, &d, 4);        /* nSizeLast */
    HENHMETAFILE h88 = SetEnhMetaFileBits(sizeof emf88, emf88);
    CHECK(h88 != NULL, "SetEnhMetaFileBits 88-byte header");
    if (h88) {
        CHECK(GetEnhMetaFileHeader(h88, 0, NULL) == 88, "88B header query");
        SetLastError(0xdeadbeef);
        CHECK(GetEnhMetaFileHeader(h88, 87, &eh) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "88B header short");
        CHECK(GetEnhMetaFileHeader(h88, 88, &eh) == 88, "88B header exact");
        CHECK(GetEnhMetaFileHeader(h88, sizeof eh, &eh) == 88, "88B header oversized");
        DeleteEnhMetaFile(h88);
    }

    /* Description still partial-copies and leaves LastError untouched */
    WCHAR wdesc[4] = { 0, 0, 0, 0 };
    SetLastError(0x12345678u);
    CHECK(GetEnhMetaFileDescriptionW(hemf, 3, wdesc) == 3 && GetLastError() == 0x12345678u &&
          wdesc[0] == L'A' && wdesc[1] == L'p' && wdesc[2] == L'p',
          "GetEnhMetaFileDescriptionW partial copy");

    /* Invalid handle checks */
    SetLastError(0);
    CHECK(GetEnhMetaFileBits(NULL, 0, NULL) == 0 && GetLastError() == ERROR_INVALID_HANDLE, "Bits(NULL)");
    SetLastError(0);
    CHECK(GetEnhMetaFileHeader(NULL, 0, NULL) == 0 && GetLastError() == ERROR_INVALID_HANDLE, "Header(NULL)");
    SetLastError(0);
    CHECK(GetEnhMetaFileDescriptionW(NULL, 0, NULL) == GDI_ERROR && GetLastError() == ERROR_INVALID_HANDLE, "Desc(NULL)");

    /* Review follow-up #1..#5: internal 108-byte GetEnhMetaFileHeader callers */
    /* #2: GetEnhMetaFilePixelFormat returns 0 (not GDI_ERROR) on a standard 108B EMF */
    CHECK(GetEnhMetaFilePixelFormat(hemf, 0, NULL) == 0, "GetEnhMetaFilePixelFormat on 108B EMF");

    /* #3: OleCreatePictureIndirect(PICTYPE_ENHMETAFILE) reports non-zero frame width/height */
    {
        PICTDESC pd;
        memset(&pd, 0, sizeof pd);
        pd.cbSizeofstruct = sizeof pd;
        pd.picType = PICTYPE_ENHMETAFILE;
        pd.emf.hemf = hemf;
        IPicture *pic = NULL;
        HRESULT hr = OleCreatePictureIndirect(&pd, &IID_IPicture, FALSE, (void **)&pic);
        CHECK(hr == S_OK && pic != NULL, "OleCreatePictureIndirect(PICTYPE_ENHMETAFILE) hr=%08lx", (unsigned long)hr);
        if (pic) {
            OLE_XSIZE_HIMETRIC pw = 0;
            OLE_YSIZE_HIMETRIC ph = 0;
            CHECK(IPicture_get_Width(pic, &pw) == S_OK && pw == 1000, "IPicture width=%ld want=1000", (long)pw);
            CHECK(IPicture_get_Height(pic, &ph) == S_OK && ph == 1000, "IPicture height=%ld want=1000", (long)ph);
            IPicture_Release(pic);
        }
    }

    /* #4: Clipboard CF_ENHMETAFILE -> CF_METAFILEPICT preserves non-zero frame extents */
    {
        HENHMETAFILE copy = CopyEnhMetaFileW(hemf, NULL);
        CHECK(copy != NULL, "CopyEnhMetaFileW for clipboard");
        if (copy) {
            if (OpenClipboard(NULL)) {
                EmptyClipboard();
                HANDLE set_h = SetClipboardData(CF_ENHMETAFILE, copy);
                CHECK(set_h != NULL, "SetClipboardData(CF_ENHMETAFILE)");
                if (!set_h) DeleteEnhMetaFile(copy);
                CloseClipboard();
                if (OpenClipboard(NULL)) {
                    HANDLE hmp = GetClipboardData(CF_METAFILEPICT);
                    CHECK(hmp != NULL, "GetClipboardData(CF_METAFILEPICT)");
                    if (hmp) {
                        const METAFILEPICT *mp = (const METAFILEPICT *)GlobalLock(hmp);
                        CHECK(mp != NULL && mp->xExt == 1000 && mp->yExt == 1000,
                              "CF_METAFILEPICT extents x=%ld y=%ld want=1000",
                              mp ? (long)mp->xExt : -1L, mp ? (long)mp->yExt : -1L);
                        if (mp) GlobalUnlock(hmp);
                    }
                    EmptyClipboard();
                    CloseClipboard();
                } else {
                    CHECK(0, "re-OpenClipboard failed");
                }
            } else {
                DeleteEnhMetaFile(copy);
                CHECK(0, "OpenClipboard failed");
            }
        }
    }

    /* #5: GdiPlayJournal honors EMF rclBounds > 100x100 (does not clip/scale to 100x100 fallback) */
    {
        typedef BOOL (WINAPI *PFN_GdiPlayJournal)(HDC, LPCWSTR, DWORD, DWORD, DWORD);
        HMODULE hgdi = GetModuleHandleW(L"gdi32.dll");
        PFN_GdiPlayJournal pPlayJournal = hgdi ? (PFN_GdiPlayJournal)(void *)GetProcAddress(hgdi, "GdiPlayJournal") : NULL;
        CHECK(pPlayJournal != NULL, "resolve GdiPlayJournal");
        if (pPlayJournal) {
            WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
            DWORD dn = GetTempPathW(MAX_PATH, tdir);
            CHECK(dn > 0 && GetTempFileNameW(tdir, L"emf", 0, tfile) != 0, "temp emf file");
            if (dn > 0 && tfile[0]) {
                HDC jrec = CreateEnhMetaFileW(NULL, tfile, NULL, NULL);
                CHECK(jrec != NULL, "CreateEnhMetaFileW file");
                if (jrec) {
                    HBRUSH grn = CreateSolidBrush(RGB(0, 255, 0));
                    RECT r200 = { 0, 0, 200, 200 };
                    FillRect(jrec, &r200, grn);
                    DeleteObject(grn);
                    HENHMETAFILE jemf = CloseEnhMetaFile(jrec);
                    if (jemf) DeleteEnhMetaFile(jemf);

                    HDC jdc = CreateCompatibleDC(NULL);
                    BITMAPINFO jbi;
                    memset(&jbi, 0, sizeof jbi);
                    jbi.bmiHeader.biSize = sizeof jbi.bmiHeader;
                    jbi.bmiHeader.biWidth = 200;
                    jbi.bmiHeader.biHeight = -200;
                    jbi.bmiHeader.biPlanes = 1;
                    jbi.bmiHeader.biBitCount = 32;
                    jbi.bmiHeader.biCompression = BI_RGB;
                    void *jbits = NULL;
                    HBITMAP jdib = CreateDIBSection(jdc, &jbi, DIB_RGB_COLORS, &jbits, NULL, 0);
                    HGDIOBJ jold = SelectObject(jdc, jdib);
                    CHECK(pPlayJournal(jdc, tfile, 0, 0, 0) == TRUE, "GdiPlayJournal 200x200");
                    COLORREF jpx = GetPixel(jdc, 150, 150);
                    CHECK(GetGValue(jpx) > 240 && GetRValue(jpx) < 15 && GetBValue(jpx) < 15,
                          "GdiPlayJournal pixel(150,150) rgb=%06lx (expected green)", (unsigned long)jpx);
                    SelectObject(jdc, jold);
                    DeleteObject(jdib);
                    DeleteDC(jdc);
                }
                DeleteFileW(tfile);
            }
        }
    }

    DeleteEnhMetaFile(hemf);
}

int main(void)
{
    test_cms07_path_match_spec();
    test_cms39_40_mfplat();
    test_cms52_53_metafile();
    if (fails) {
        printf("TEST_S123_W6_MF_PATH_1440 FAIL (%d)\n", fails);
        return 1;
    }
    printf("TEST_S123_W6_MF_PATH_1440 OK\n");
    return 0;
}
