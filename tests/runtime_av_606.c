/*
 * Regression tests for topic 606 (runtime AV / RIP=0 / FP & integer arithmetic crash sweep):
 *   1. gdiplus: LineBrush wrap modes & zero-length guard, PixelFormat16bppGrayScale,
 *               GdipRecordMetafile ref HDC lifetime & EMF header metrics
 *   2. d2d1:    fault-safe COM vtable probe on bogus D2D1 object pointers (0xdeadbeef)
 *   3. opengl32: invalid HDC rejection and GL 3.1 compatibility profile (glGetString(GL_EXTENSIONS))
 *   4. avifil32: oversized RIFF/movi AVI open, AVIFileGetStream NULL out-param, bogus handle probe
 *   5. mf/wasapi: CLSID_MSAACDecMFT RAW_AAC1/ADTS subtypes, SessionControl QI(IChannelAudioVolume)
 *   6. oleacc:  GetStateTextW / GetRoleTextW cch==0 static pointer return
 *   7. oledb32: IDataConvert -> DBTYPE_BSTR (EMPTY, NULL, I2, BSTR deep copy, VARIANT, DBTIMESTAMP)
 *   8. ninput:  ordinal #2502 export & HINTERACTIONCONTEXT validation
 *   9. inetcomm: IMimeInternational, IMimeBody, IMimeAllocator complete vtables & INETCSETINFO layout
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: %s\n", __LINE__, (msg)); \
        g_fails++; \
    } \
} while (0)

/* ================================================================== 1. GDI+ */
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GP_STARTUP_IN;
typedef struct { float X, Y, Width, Height; } GP_RECTF;
typedef struct {
    UINT Type, Size, Version, EmfPlusFlags;
    float DpiX, DpiY;
    int X, Y, Width, Height;
    BYTE Emf[88];
    int EmfPlusHeaderSize, LogicalDpiX, LogicalDpiY;
} GP_METAHEADER;

static void test_gdiplus(void)
{
    HMODULE h = LoadLibraryA("gdiplus.dll");
    CHECK(h != NULL, "LoadLibrary(gdiplus.dll)");
    if (!h) return;

    int (WINAPI *pStartup)(ULONG_PTR *, const GP_STARTUP_IN *, void *) = (void *)GetProcAddress(h, "GdiplusStartup");
    void (WINAPI *pShutdown)(ULONG_PTR) = (void *)GetProcAddress(h, "GdiplusShutdown");
    int (WINAPI *pCreateLineAngle)(const GP_RECTF *, DWORD, DWORD, float, BOOL, int, void **) =
        (void *)GetProcAddress(h, "GdipCreateLineBrushFromRectWithAngle");
    int (WINAPI *pDeleteBrush)(void *) = (void *)GetProcAddress(h, "GdipDeleteBrush");
    int (WINAPI *pCreateBmpScan0)(int, int, int, int, BYTE *, void **) =
        (void *)GetProcAddress(h, "GdipCreateBitmapFromScan0");
    int (WINAPI *pGetImgGfx)(void *, void **) = (void *)GetProcAddress(h, "GdipGetImageGraphicsContext");
    int (WINAPI *pDeleteGfx)(void *) = (void *)GetProcAddress(h, "GdipDeleteGraphics");
    int (WINAPI *pDisposeImg)(void *) = (void *)GetProcAddress(h, "GdipDisposeImage");
    int (WINAPI *pRecordMeta)(HDC, int, const GP_RECTF *, int, const WCHAR *, void **) =
        (void *)GetProcAddress(h, "GdipRecordMetafile");
    int (WINAPI *pGetMetaHdr)(void *, GP_METAHEADER *) =
        (void *)GetProcAddress(h, "GdipGetMetafileHeaderFromMetafile");

    CHECK(pStartup && pShutdown && pCreateLineAngle && pDeleteBrush &&
          pCreateBmpScan0 && pGetImgGfx && pDeleteGfx && pDisposeImg &&
          pRecordMeta && pGetMetaHdr, "gdiplus exports");
    if (!pStartup) return;

    ULONG_PTR tok = 0;
    GP_STARTUP_IN si = { 1, NULL, FALSE, FALSE };
    CHECK(pStartup(&tok, &si, NULL) == 0, "GdiplusStartup");

    /* 1a. LineBrush wrap modes (-1 and WrapModeClamp+1 succeed, WrapModeClamp -> InvalidParameter=2) */
    GP_RECTF neg_r = { 1.0f, 3.0f, -1.0f, -2.0f };
    GP_RECTF pos_r = { 1.0f, 3.0f, 1.0f, 2.0f };
    void *brush = NULL;
    CHECK(pCreateLineAngle(&neg_r, 10, 11, 135.0f, TRUE, -1, &brush) == 0 && brush != NULL, "LineBrush wrap=-1");
    if (brush) CHECK(pDeleteBrush(brush) == 0, "DeleteBrush wrap=-1");
    brush = NULL;
    CHECK(pCreateLineAngle(&pos_r, 10, 11, 405.0f, TRUE, 5, &brush) == 0 && brush != NULL, "LineBrush wrap=5");
    if (brush) CHECK(pDeleteBrush(brush) == 0, "DeleteBrush wrap=5");
    CHECK(pCreateLineAngle(&pos_r, 10, 11, 90.0f, TRUE, 4 /* WrapModeClamp */, &brush) == 2, "LineBrush WrapModeClamp -> InvalidParameter");
    CHECK(pCreateLineAngle(NULL, 10, 11, 90.0f, TRUE, 0, &brush) == 2, "LineBrush NULL rect -> InvalidParameter");

    /* 1b. PixelFormat16bppGrayScale (0x101004): bitmap creation Ok, Graphics context OutOfMemory (3) */
    void *bmp = NULL, *gfx = NULL;
    CHECK(pCreateBmpScan0(10, 10, 0, 0x101004, NULL, &bmp) == 0 && bmp != NULL, "CreateBitmapFromScan0 16bppGrayScale");
    if (bmp) {
        CHECK(pGetImgGfx(bmp, &gfx) == 3 /* OutOfMemory */, "GetImageGraphicsContext 16bppGrayScale -> OutOfMemory");
        CHECK(pDisposeImg(bmp) == 0, "DisposeImage 16bppGrayScale");
    }

    /* 1c. RecordMetafile: caller deletes ref HDC immediately before recording ends; szlMillimeters > 0 */
    HDC ref = CreateCompatibleDC(NULL);
    CHECK(ref != NULL, "CreateCompatibleDC");
    GP_RECTF frame = { 0.0f, 0.0f, 100.0f, 100.0f };
    void *mf = NULL;
    CHECK(pRecordMeta(ref, 4 /* EmfTypeEmfPlusOnly */, &frame, 2 /* FrameUnitPixel */, NULL, &mf) == 0 && mf != NULL, "GdipRecordMetafile");
    DeleteDC(ref);
    if (mf) {
        void *mg = NULL;
        CHECK(pGetImgGfx(mf, &mg) == 0 && mg != NULL, "GdipGetImageGraphicsContext(metafile)");
        if (mg) CHECK(pDeleteGfx(mg) == 0, "GdipDeleteGraphics(metafile)");
        GP_METAHEADER hdr;
        memset(&hdr, 0xAA, sizeof(hdr));
        CHECK(pGetMetaHdr(mf, &hdr) == 0, "GdipGetMetafileHeaderFromMetafile");
        LONG dev_cx = 0, dev_cy = 0, mm_cx = 0, mm_cy = 0;
        memcpy(&dev_cx, hdr.Emf + 72, 4);
        memcpy(&dev_cy, hdr.Emf + 76, 4);
        memcpy(&mm_cx,  hdr.Emf + 80, 4);
        memcpy(&mm_cy,  hdr.Emf + 84, 4);
        CHECK(dev_cx > 0 && dev_cy > 0 && mm_cx > 0 && mm_cy > 0, "Metafile EMF szlDevice/szlMillimeters non-zero");
        CHECK(pDisposeImg(mf) == 0, "DisposeImage(metafile)");
    }

    pShutdown(tok);
}

/* ================================================================== 2. D2D1 */
static const GUID IID_ID2D1Factory_ = { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };

typedef struct D2D1FactoryVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *ReloadSystemMetrics;
    void *GetDesktopDpi;
    void *CreateRectangleGeometry;
    void *CreateRoundedRectangleGeometry;
    void *CreateEllipseGeometry;
    void *CreateGeometryGroup;
    HRESULT (WINAPI *CreateTransformedGeometry)(void *, void *, const void *, void **);
    void *CreatePathGeometry;
    void *CreateStrokeStyle;
    HRESULT (WINAPI *CreateDrawingStateBlock)(void *, const void *, void *, void **);
} D2D1FactoryVtbl_;
typedef struct { const D2D1FactoryVtbl_ *lpVtbl; } D2D1Factory_;

static void test_d2d1(void)
{
    HMODULE h = LoadLibraryA("d2d1.dll");
    CHECK(h != NULL, "LoadLibrary(d2d1.dll)");
    if (!h) return;
    HRESULT (WINAPI *pCreate)(UINT32, REFIID, const void *, void **) =
        (void *)GetProcAddress(h, "D2D1CreateFactory");
    CHECK(pCreate != NULL, "D2D1CreateFactory export");
    if (!pCreate) return;

    D2D1Factory_ *fac = NULL;
    CHECK(pCreate(0, &IID_ID2D1Factory_, NULL, (void **)&fac) == S_OK && fac != NULL, "D2D1CreateFactory");
    if (!fac) return;

    /* Pointer to bogus vtable (0xdeadbeef) must fail with E_INVALIDARG instead of crashing */
    void *bad_vptr = (void *)(uintptr_t)0xdeadbeef;
    float id_mat[6] = { 1, 0, 0, 1, 0, 0 };
    void *tg = (void *)1;
    HRESULT hr = fac->lpVtbl->CreateTransformedGeometry(fac, &bad_vptr, id_mat, &tg);
    CHECK(hr == E_INVALIDARG, "D2D1 CreateTransformedGeometry rejects bogus vptr safely");

    IUnknown *sb = NULL;
    CHECK(fac->lpVtbl->CreateDrawingStateBlock(fac, NULL, NULL, (void **)&sb) == S_OK && sb != NULL, "CreateDrawingStateBlock");
    if (sb) IUnknown_Release(sb);
    fac->lpVtbl->Release(fac);
}

/* ================================================================== 3. OpenGL32 */
static void test_opengl32(void)
{
    HMODULE h = LoadLibraryA("opengl32.dll");
    CHECK(h != NULL, "LoadLibrary(opengl32.dll)");
    if (!h) return;
    HGLRC (WINAPI *pCreateCtx)(HDC) = (void *)GetProcAddress(h, "wglCreateContext");
    BOOL (WINAPI *pDeleteCtx)(HGLRC) = (void *)GetProcAddress(h, "wglDeleteContext");
    BOOL (WINAPI *pMakeCurrent)(HDC, HGLRC) = (void *)GetProcAddress(h, "wglMakeCurrent");
    void *(WINAPI *pGetProc)(LPCSTR) = (void *)GetProcAddress(h, "wglGetProcAddress");
    const unsigned char *(WINAPI *pGlGetString)(unsigned int) = (void *)GetProcAddress(h, "glGetString");
    unsigned int (WINAPI *pGlGetError)(void) = (void *)GetProcAddress(h, "glGetError");
    CHECK(pCreateCtx && pDeleteCtx && pMakeCurrent && pGetProc && pGlGetString && pGlGetError, "opengl32 exports");
    if (!pCreateCtx) return;

    SetLastError(0);
    CHECK(pCreateCtx(NULL) == NULL && GetLastError() == ERROR_INVALID_HANDLE, "wglCreateContext(NULL) -> ERROR_INVALID_HANDLE");
    SetLastError(0);
    CHECK(pCreateCtx((HDC)(uintptr_t)0xdeadbeef) == NULL && GetLastError() == ERROR_INVALID_HANDLE, "wglCreateContext(0xdeadbeef) -> ERROR_INVALID_HANDLE");

    HDC dc = CreateCompatibleDC(NULL);
    HGLRC rc = pCreateCtx(dc);
    if (rc && pMakeCurrent(dc, rc)) {
        HGLRC (WINAPI *pCreateAttribs)(HDC, HGLRC, const int *) = (void *)pGetProc("wglCreateContextAttribsARB");
        if (pCreateAttribs) {
            SetLastError(0);
            CHECK(pCreateAttribs((HDC)(uintptr_t)0xdeadbeef, NULL, NULL) == NULL &&
                  GetLastError() == ERROR_INVALID_HANDLE, "wglCreateContextAttribsARB(0xdeadbeef) -> ERROR_INVALID_HANDLE");

            static const int gl31[] = { 0x2091, 3, 0x2092, 1, 0 };
            HGLRC rc31 = pCreateAttribs(dc, NULL, gl31);
            CHECK(rc31 != NULL, "wglCreateContextAttribsARB(3.1)");
            if (rc31) {
                CHECK(pMakeCurrent(dc, rc31), "wglMakeCurrent(3.1)");
                const char *exts = (const char *)pGlGetString(0x1F03 /* GL_EXTENSIONS */);
                CHECK(exts != NULL && pGlGetError() == 0, "GL 3.1 glGetString(GL_EXTENSIONS) non-NULL");
                pMakeCurrent(NULL, NULL);
                pDeleteCtx(rc31);
            }
        }
        pMakeCurrent(NULL, NULL);
        pDeleteCtx(rc);
    }
    DeleteDC(dc);
}

/* ================================================================== 4. AVIFIL32 */
static void test_avifil32(void)
{
    HMODULE h = LoadLibraryA("avifil32.dll");
    CHECK(h != NULL, "LoadLibrary(avifil32.dll)");
    if (!h) return;
    void (WINAPI *pInit)(void) = (void *)GetProcAddress(h, "AVIFileInit");
    void (WINAPI *pExit)(void) = (void *)GetProcAddress(h, "AVIFileExit");
    HRESULT (WINAPI *pOpenA)(void **, LPCSTR, UINT, void *) = (void *)GetProcAddress(h, "AVIFileOpenA");
    ULONG (WINAPI *pRel)(void *) = (void *)GetProcAddress(h, "AVIFileRelease");
    HRESULT (WINAPI *pGetStream)(void *, void **, DWORD, LONG) = (void *)GetProcAddress(h, "AVIFileGetStream");
    HRESULT (WINAPI *pStInfoA)(void *, void *, LONG) = (void *)GetProcAddress(h, "AVIStreamInfoA");
    ULONG (WINAPI *pStRel)(void *) = (void *)GetProcAddress(h, "AVIStreamRelease");
    CHECK(pInit && pExit && pOpenA && pRel && pGetStream && pStInfoA && pStRel, "avifil32 exports");
    if (!pInit) return;

    pInit();

    /* Bogus handles & NULL pfile zeroing */
    void *st = (void *)(uintptr_t)0xdeadbeef;
    CHECK(pGetStream(NULL, &st, 0, 0) == (HRESULT)0x8004406C /* AVIERR_BADHANDLE */ && st == NULL,
          "AVIFileGetStream(NULL) returns AVIERR_BADHANDLE and zeros *ppavi");
    BYTE si_buf[140];
    CHECK(pStInfoA((void *)(uintptr_t)0xdeadbeef, si_buf, sizeof(si_buf)) == (HRESULT)0x8004406C,
          "AVIStreamInfoA(0xdeadbeef) -> AVIERR_BADHANDLE without crashing");

    /* M4: sibling exports reject bogus non-NULL handles without crashing */
    void *bogus = (void *)(uintptr_t)0xdeadbeef;
    void *(WINAPI *pGfOpen)(void *, void *) = (void *)GetProcAddress(h, "AVIStreamGetFrameOpen");
    void *(WINAPI *pGfGet)(void *, LONG) = (void *)GetProcAddress(h, "AVIStreamGetFrame");
    HRESULT (WINAPI *pGfClose)(void *) = (void *)GetProcAddress(h, "AVIStreamGetFrameClose");
    HRESULT (WINAPI *pPutClip)(void *) = (void *)GetProcAddress(h, "AVIPutFileOnClipboard");
    HRESULT (WINAPI *pMakeFile)(void **, int, void **) = (void *)GetProcAddress(h, "AVIMakeFileFromStreams");
    HRESULT (WINAPI *pMakeComp)(void **, void *, void *, void *) = (void *)GetProcAddress(h, "AVIMakeCompressedStream");
    HRESULT (WINAPI *pCreateEd)(void **, void *) = (void *)GetProcAddress(h, "CreateEditableStream");
    HRESULT (WINAPI *pEdClone)(void *, void **) = (void *)GetProcAddress(h, "EditStreamClone");
    HRESULT (WINAPI *pEdSetNameA)(void *, LPCSTR) = (void *)GetProcAddress(h, "EditStreamSetNameA");
    CHECK(pGfOpen && pGfGet && pGfClose && pPutClip && pMakeFile && pMakeComp && pCreateEd && pEdClone && pEdSetNameA,
          "avifil32 sibling exports");
    if (pGfOpen) CHECK(pGfOpen(bogus, NULL) == NULL, "AVIStreamGetFrameOpen(bogus) -> NULL");
    if (pGfGet) CHECK(pGfGet(bogus, 0) == NULL, "AVIStreamGetFrame(bogus) -> NULL");
    if (pGfClose) {
        CHECK(pGfClose(NULL) == 0, "AVIStreamGetFrameClose(NULL) -> AVIERR_OK");
        CHECK(pGfClose(bogus) == (HRESULT)0x8004406C, "AVIStreamGetFrameClose(bogus) -> AVIERR_BADHANDLE");
    }
    if (pPutClip) CHECK(pPutClip(bogus) == (HRESULT)0x8004406C, "AVIPutFileOnClipboard(bogus) -> AVIERR_BADHANDLE");
    if (pMakeFile) {
        void *af_out = NULL;
        void *streams[1] = { bogus };
        CHECK(pMakeFile(&af_out, 1, streams) == (HRESULT)0x8004406C && af_out == NULL,
              "AVIMakeFileFromStreams(bogus) -> AVIERR_BADHANDLE");
    }
    if (pMakeComp) {
        void *cs_out = NULL;
        CHECK(pMakeComp(&cs_out, bogus, NULL, NULL) == (HRESULT)0x8004406C && cs_out == NULL,
              "AVIMakeCompressedStream(bogus) -> AVIERR_BADHANDLE");
    }
    if (pCreateEd) {
        void *ed_out = NULL;
        CHECK(pCreateEd(&ed_out, bogus) == (HRESULT)0x8004406C && ed_out == NULL,
              "CreateEditableStream(bogus) -> AVIERR_BADHANDLE");
    }
    if (pEdClone) {
        void *ed_out = NULL;
        CHECK(pEdClone(bogus, &ed_out) == (HRESULT)0x8004406C, "EditStreamClone(bogus) -> AVIERR_BADHANDLE");
    }
    if (pEdSetNameA) CHECK(pEdSetNameA(bogus, "x") == (HRESULT)0x8004406C, "EditStreamSetNameA(bogus) -> AVIERR_BADHANDLE");

    /* Minimal AVI with oversized RIFF & movi lengths (matching Wine avifil32:api) */
    BYTE avi[256];
    memset(avi, 0, sizeof(avi));
    BYTE *p = avi;
    memcpy(p, "RIFF", 4); p += 4;
    *(DWORD *)p = 0x34C6; p += 4; /* oversized RIFF length */
    memcpy(p, "AVI ", 4); p += 4;
    memcpy(p, "LIST", 4); p += 4;
    BYTE *hdrl_sz = p; p += 4;
    memcpy(p, "hdrl", 4); p += 4;
    memcpy(p, "avih", 4); p += 4;
    *(DWORD *)p = 56; p += 4;
    *(DWORD *)(p + 24) = 1; /* dwStreams */
    p += 56;
    memcpy(p, "LIST", 4); p += 4;
    BYTE *strl_sz = p; p += 4;
    memcpy(p, "strl", 4); p += 4;
    memcpy(p, "strh", 4); p += 4;
    *(DWORD *)p = 56; p += 4;
    memcpy(p, "vids", 4);
    *(DWORD *)(p + 20) = 1; *(DWORD *)(p + 24) = 30; *(DWORD *)(p + 32) = 1;
    p += 56;
    memcpy(p, "strf", 4); p += 4;
    *(DWORD *)p = 40; p += 4;
    *(DWORD *)p = 40; *(LONG *)(p + 4) = 8; *(LONG *)(p + 8) = 6;
    *(WORD *)(p + 12) = 1; *(WORD *)(p + 14) = 24;
    p += 40;
    *(DWORD *)strl_sz = (DWORD)(p - (strl_sz + 4));
    *(DWORD *)hdrl_sz = (DWORD)(p - (hdrl_sz + 4));
    memcpy(p, "LIST", 4); p += 4;
    *(DWORD *)p = 0x0D1B; p += 4; /* oversized movi length */
    memcpy(p, "movi", 4); p += 4;

    char path[MAX_PATH];
    GetTempPathA(sizeof(path), path);
    strcat(path, "runtime_av_606_test.avi");
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "create temp avi");
    if (f != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(f, avi, (DWORD)(p - avi), &wr, NULL);
        CloseHandle(f);

        void *af = NULL;
        CHECK(pOpenA(&af, path, 0x20 /* OF_SHARE_DENY_WRITE */, NULL) == 0 && af != NULL,
              "AVIFileOpenA succeeds on oversized RIFF/movi AVI");
        if (af) {
            st = (void *)(uintptr_t)0xdeadbeef;
            CHECK(pGetStream(af, &st, ~0u, 0) == (HRESULT)0x80044073 /* AVIERR_NODATA */ && st == NULL,
                  "AVIFileGetStream unknown type -> AVIERR_NODATA + NULL");
            CHECK(pGetStream(af, &st, 0, 0) == 0 && st != NULL, "AVIFileGetStream(0, 0)");
            if (st) {
                memset(si_buf, 0, sizeof(si_buf));
                CHECK(pStInfoA(st, si_buf, sizeof(si_buf)) == 0, "AVIStreamInfoA");
                CHECK(memcmp(si_buf, "vids", 4) == 0, "AVIStreamInfoA fccType == vids");
                pStRel(st);
            }
            pRel(af);
        }
        DeleteFileA(path);
    }

    pExit();
}

/* ================================================================== 5. MF & WASAPI */
static const GUID CLSID_MSAACDecMFT_ = { 0x32d186a7, 0x218f, 0x4c75, { 0x88, 0x76, 0xdd, 0x77, 0x27, 0x3a, 0x89, 0x99 } };
static const GUID IID_IMFTransform_  = { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d } };
static const GUID MF_MT_MAJOR_TYPE_  = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
static const GUID MF_MT_SUBTYPE_     = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5 } };
static const GUID MFMediaType_Audio_ = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID MFAudioFormat_AAC_ = { 0x00001610, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID MFAudioFormat_RAW_AAC1_ = { 0x000000ff, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID MFAudioFormat_ADTS_     = { 0x00001600, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID MF_MT_AUDIO_NUM_CHANNELS_       = { 0x37e48bf5, 0x645e, 0x4c5b, { 0x89, 0xde, 0xad, 0xa9, 0xe2, 0x9b, 0x69, 0x6a } };
static const GUID MF_MT_AUDIO_SAMPLES_PER_SECOND_ = { 0x5faeeae7, 0x0290, 0x4c31, { 0x9e, 0x8a, 0xc5, 0x34, 0xf6, 0x8d, 0x9d, 0xba } };
static const GUID MF_MT_USER_DATA_                = { 0xb6bc765f, 0x4c3b, 0x40a4, { 0xbd, 0x51, 0x25, 0x35, 0xb6, 0x6f, 0xe0, 0x9d } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *m[18]; /* IMFAttributes GetItem..DeleteAllItems */
    HRESULT (WINAPI *SetUINT32)(void *, REFGUID, UINT32);
    void *m2[2]; /* SetUINT64, SetDouble */
    HRESULT (WINAPI *SetGUID)(void *, REFGUID, REFGUID);
    void *SetString;
    HRESULT (WINAPI *SetBlob)(void *, REFGUID, const BYTE *, UINT32);
} MFMediaTypeVtbl_;
typedef struct { const MFMediaTypeVtbl_ *lpVtbl; } MFMediaType_;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *m[10]; /* GetStreamLimits..AddInputStreams */
    HRESULT (WINAPI *GetInputAvailableType)(void *, DWORD, DWORD, void **);
    void *GetOutputAvailableType;
    HRESULT (WINAPI *SetInputType)(void *, DWORD, void *, DWORD);
} MFTVtbl_;
typedef struct { const MFTVtbl_ *lpVtbl; } MFT_;

static const GUID CLSID_MMDeviceEnumerator_ = { 0xBCDE0395, 0xE52F, 0x467C, { 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E } };
static const GUID IID_IMMDeviceEnumerator_  = { 0xA95664D2, 0x9614, 0x4F35, { 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6 } };
static const GUID IID_IAudioClient_         = { 0x1CB9AD4C, 0xDBFA, 0x4C32, { 0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2 } };
static const GUID IID_IAudioSessionManager2_= { 0x77AA99A0, 0x1BD6, 0x484F, { 0x8B, 0xC7, 0x2C, 0x65, 0x4C, 0x9A, 0x9B, 0x6F } };
static const GUID IID_IAudioSessionControl2_= { 0xBFB7FF88, 0x7239, 0x4FC9, { 0x8F, 0xA2, 0x07, 0xC9, 0x50, 0xBE, 0x9C, 0x6D } };
static const GUID IID_IChannelAudioVolume_  = { 0x1C158861, 0xB533, 0x4B30, { 0xB1, 0xCF, 0xE8, 0x53, 0xE5, 0x1C, 0x59, 0xB8 } };

typedef struct { HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *);
    void *EnumAudioEndpoints; HRESULT (WINAPI *GetDefaultAudioEndpoint)(void *, int, int, void **); } MMDevEnumVtbl_;
typedef struct { HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Activate)(void *, REFIID, DWORD, void *, void **); } MMDevVtbl_;
typedef struct { HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, int, DWORD, LONGLONG, LONGLONG, const void *, const GUID *);
    void *m[4]; HRESULT (WINAPI *GetMixFormat)(void *, void **); } AudioClientVtbl_;
typedef struct { HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *);
    void *GetAudioSessionControl; void *GetSimpleAudioVolume;
    HRESULT (WINAPI *GetSessionEnumerator)(void *, void **); } ASM2Vtbl_;
typedef struct { HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCount)(void *, int *); HRESULT (WINAPI *GetSession)(void *, int, void **); } ASEVtbl_;
typedef struct { HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetChannelCount)(void *, UINT32 *);
    void *SetChannelVolume; HRESULT (WINAPI *GetChannelVolume)(void *, UINT32, float *); } CAVVtbl_;

static void test_mf_and_wasapi(void)
{
    /* 5a. AAC decoder RAW_AAC1 & ADTS input subtypes */
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    if (hmf) {
        HRESULT (WINAPI *pStartup)(ULONG, DWORD) = (void *)GetProcAddress(hmf, "MFStartup");
        HRESULT (WINAPI *pShutdown)(void) = (void *)GetProcAddress(hmf, "MFShutdown");
        HRESULT (WINAPI *pCreateMT)(void **) = (void *)GetProcAddress(hmf, "MFCreateMediaType");
        if (pStartup && pShutdown && pCreateMT && SUCCEEDED(pStartup(0x00020070, 0))) {
            MFT_ *mft = NULL;
            HRESULT hr = CoCreateInstance(&CLSID_MSAACDecMFT_, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform_, (void **)&mft);
            if (hr == (HRESULT)0x80040154 /* REGDB_E_CLASSNOTREG */ || hr == E_FAIL) {
                /* FFmpeg (libavcodec) absent for this arch (e.g. 32-bit host without 32-bit FFmpeg) */
            } else {
                CHECK(hr == S_OK && mft != NULL, "CoCreateInstance(CLSID_MSAACDecMFT)");
            }
            if (mft) {
                DWORD avail = 0;
                void *mt_tmp = NULL;
                while (mft->lpVtbl->GetInputAvailableType(mft, 0, avail, &mt_tmp) == S_OK) {
                    IUnknown_Release((IUnknown *)mt_tmp);
                    avail++;
                }
                CHECK(avail >= 3, "MSAACDecMFT exposes >= 3 input subtypes (AAC, RAW_AAC1, ADTS)");

                const GUID *subs[3] = { &MFAudioFormat_AAC_, &MFAudioFormat_RAW_AAC1_, &MFAudioFormat_ADTS_ };
                const BYTE asc_44100_2ch[2] = { 0x12, 0x10 }; /* AAC-LC, 44100 Hz (idx 4), 2ch */
                for (int i = 0; i < 3; i++) {
                    MFMediaType_ *mt = NULL;
                    CHECK(pCreateMT((void **)&mt) == S_OK && mt != NULL, "MFCreateMediaType");
                    if (mt) {
                        mt->lpVtbl->SetGUID(mt, &MF_MT_MAJOR_TYPE_, &MFMediaType_Audio_);
                        mt->lpVtbl->SetGUID(mt, &MF_MT_SUBTYPE_, subs[i]);
                        /* Win11 26100 (mf:transform, commit 9964d07cf): bare AAC type without sample rate is rejected */
                        hr = mft->lpVtbl->SetInputType(mft, 0, mt, 1 /* MFT_SET_TYPE_TEST_ONLY */);
                        CHECK(hr == (HRESULT)0xC00D36B4u, "MSAACDecMFT rejects AAC/RAW_AAC1/ADTS without sample rate");
                        mt->lpVtbl->SetUINT32(mt, &MF_MT_AUDIO_SAMPLES_PER_SECOND_, 44100);
                        mt->lpVtbl->SetUINT32(mt, &MF_MT_AUDIO_NUM_CHANNELS_, 2);
                        if (i == 1) mt->lpVtbl->SetBlob(mt, &MF_MT_USER_DATA_, asc_44100_2ch, sizeof(asc_44100_2ch));
                        hr = mft->lpVtbl->SetInputType(mft, 0, mt, 1 /* MFT_SET_TYPE_TEST_ONLY */);
                        CHECK(hr == S_OK, "MSAACDecMFT accepts complete AAC/RAW_AAC1/ADTS input subtype");
                        mt->lpVtbl->Release(mt);
                    }
                }
                mft->lpVtbl->Release(mft);
            }
            pShutdown();
        }
    }

    /* 5b. WASAPI enumerated SessionControl QI(IID_IChannelAudioVolume) */
    struct { const MMDevEnumVtbl_ *lpVtbl; } *mme = NULL;
    if (CoCreateInstance(&CLSID_MMDeviceEnumerator_, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator_, (void **)&mme) == S_OK && mme) {
        struct { const MMDevVtbl_ *lpVtbl; } *dev = NULL;
        if (mme->lpVtbl->GetDefaultAudioEndpoint(mme, 0 /* eRender */, 0 /* eConsole */, (void **)&dev) == S_OK && dev) {
            struct { const AudioClientVtbl_ *lpVtbl; } *ac = NULL;
            if (dev->lpVtbl->Activate(dev, &IID_IAudioClient_, CLSCTX_ALL, NULL, (void **)&ac) == S_OK && ac) {
                void *wf = NULL;
                if (ac->lpVtbl->GetMixFormat(ac, &wf) == S_OK && wf) {
                    ac->lpVtbl->Initialize(ac, 0 /* SHARED */, 0, 1000000, 0, wf, NULL);
                    CoTaskMemFree(wf);
                }
                struct { const ASM2Vtbl_ *lpVtbl; } *asm2 = NULL;
                if (dev->lpVtbl->Activate(dev, &IID_IAudioSessionManager2_, CLSCTX_ALL, NULL, (void **)&asm2) == S_OK && asm2) {
                    struct { const ASEVtbl_ *lpVtbl; } *ase = NULL;
                    if (asm2->lpVtbl->GetSessionEnumerator(asm2, (void **)&ase) == S_OK && ase) {
                        int count = 0;
                        CHECK(ase->lpVtbl->GetCount(ase, &count) == S_OK && count >= 1, "AudioSessionEnumerator count >= 1");
                        if (count >= 1) {
                            IUnknown *asc = NULL, *asc2 = NULL;
                            CHECK(ase->lpVtbl->GetSession(ase, 0, (void **)&asc) == S_OK && asc != NULL, "GetSession(0)");
                            if (asc) {
                                CHECK(IUnknown_QueryInterface(asc, &IID_IAudioSessionControl2_, (void **)&asc2) == S_OK && asc2, "QI(IAudioSessionControl2)");
                                if (asc2) {
                                    struct { const CAVVtbl_ *lpVtbl; } *cav = NULL;
                                    CHECK(IUnknown_QueryInterface(asc2, &IID_IChannelAudioVolume_, (void **)&cav) == S_OK && cav != NULL,
                                          "Enumerated SessionControl QI(IChannelAudioVolume) succeeds");
                                    if (cav) {
                                        UINT32 ch = 0;
                                        float vol = -1.0f;
                                        CHECK(cav->lpVtbl->GetChannelCount(cav, &ch) == S_OK && ch >= 1, "IChannelAudioVolume::GetChannelCount");
                                        CHECK(cav->lpVtbl->GetChannelVolume(cav, 0, &vol) == S_OK && vol == 1.0f, "IChannelAudioVolume::GetChannelVolume(0)");
                                        cav->lpVtbl->Release(cav);
                                    }
                                    IUnknown_Release(asc2);
                                }
                                IUnknown_Release(asc);
                            }
                        }
                        ase->lpVtbl->Release(ase);
                    }
                    asm2->lpVtbl->Release(asm2);
                }
                ac->lpVtbl->Release(ac);
            }
            dev->lpVtbl->Release(dev);
        }
        mme->lpVtbl->Release(mme);
    }
}

/* ================================================================== 6. OLEACC */
static void test_oleacc(void)
{
    HMODULE h = LoadLibraryA("oleacc.dll");
    CHECK(h != NULL, "LoadLibrary(oleacc.dll)");
    if (!h) return;
    UINT (WINAPI *pStateW)(DWORD, LPWSTR, UINT) = (void *)GetProcAddress(h, "GetStateTextW");
    UINT (WINAPI *pRoleW)(DWORD, LPWSTR, UINT) = (void *)GetProcAddress(h, "GetRoleTextW");
    CHECK(pStateW && pRoleW, "oleacc exports");
    if (!pStateW || !pRoleW) return;

    const WCHAR *ptr = NULL;
    UINT len = pStateW(0, (LPWSTR)&ptr, 0);
    CHECK(len == 6 && ptr != NULL && wcsncmp(ptr, L"normal", 6) == 0, "GetStateTextW(0, &ptr, 0) stores static pointer");

    ptr = NULL;
    len = pRoleW(1 /* ROLE_SYSTEM_TITLEBAR */, (LPWSTR)&ptr, 0);
    CHECK(len == 9 && ptr != NULL && wcsncmp(ptr, L"title bar", 9) == 0, "GetRoleTextW(TITLEBAR, &ptr, 0) stores static pointer");

    CHECK(pStateW(0x80000000u, NULL, 0) == 0, "GetStateTextW(0x80000000) == 0");
    CHECK(pRoleW(65, NULL, 0) == 0, "GetRoleTextW(65) == 0");
}

/* ================================================================== 7. OLEDB32 */
static const GUID CLSID_OLEDB_CONVERSIONLIBRARY_ = { 0xC8B522D1, 0x5CF3, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };
static const GUID IID_IDataConvert_              = { 0x0C733A8D, 0x2A1C, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *DataConvert)(void *, WORD, WORD, SIZE_T, SIZE_T *, void *, void *, SIZE_T, DWORD, DWORD *, BYTE, BYTE, DWORD);
    HRESULT (WINAPI *CanConvert)(void *, WORD, WORD);
    HRESULT (WINAPI *GetConversionSize)(void *, WORD, WORD, SIZE_T *, SIZE_T *, void *);
} DataConvertVtbl_;
typedef struct { const DataConvertVtbl_ *lpVtbl; } DataConvert_;

typedef struct { SHORT year; USHORT month, day, hour, minute, second; ULONG fraction; } DBTS_;

static void test_oledb32(void)
{
    DataConvert_ *dc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_OLEDB_CONVERSIONLIBRARY_, NULL, CLSCTX_INPROC_SERVER, &IID_IDataConvert_, (void **)&dc);
    CHECK(hr == S_OK && dc != NULL, "CoCreateInstance(IDataConvert)");
    if (!dc) return;

    BSTR dst = NULL;
    SIZE_T dlen = 0x1234;
    DWORD dstat = 0xCCCC;
    BYTE src[32] = { 0 };

    /* DBTYPE_EMPTY (0) -> DBTYPE_BSTR (8) */
    hr = dc->lpVtbl->DataConvert(dc, 0, 8, 0, &dlen, src, &dst, sizeof(dst), 0, &dstat, 0, 0, 0);
    CHECK(hr == S_OK && dstat == 0 && dlen == sizeof(BSTR) && dst != NULL && SysStringLen(dst) == 0,
          "DataConvert(EMPTY -> BSTR)");
    if (dst) SysFreeString(dst);

    /* DBTYPE_NULL (1) -> DBTYPE_BSTR (8) */
    dst = (BSTR)(uintptr_t)0x1234;
    hr = dc->lpVtbl->DataConvert(dc, 1, 8, 0, &dlen, src, &dst, sizeof(dst), 0, &dstat, 0, 0, 0);
    CHECK(hr == (HRESULT)0x80040E1D && dstat == 1 && dst == (BSTR)(uintptr_t)0x1234,
          "DataConvert(NULL -> BSTR) -> DB_E_UNSUPPORTEDCONVERSION + DBSTATUS_E_BADACCESSOR");

    /* DBTYPE_I2 (2) -> DBTYPE_BSTR (8) */
    *(SHORT *)src = 4321;
    dst = NULL;
    hr = dc->lpVtbl->DataConvert(dc, 2, 8, 0, &dlen, src, &dst, sizeof(dst), 0, &dstat, 0, 0, 0);
    CHECK(hr == S_OK && dst != NULL && wcscmp(dst, L"4321") == 0, "DataConvert(I2 -> BSTR)");
    if (dst) SysFreeString(dst);

    /* DBTYPE_BSTR -> DBTYPE_BSTR deep copy (must not alias) */
    BSTR sb = SysAllocString(L"10");
    *(BSTR *)src = sb;
    dst = NULL;
    hr = dc->lpVtbl->DataConvert(dc, 8, 8, 0, &dlen, src, &dst, sizeof(dst), 0, &dstat, 0, 0, 0);
    CHECK(hr == S_OK && dst != NULL && dst != sb && wcscmp(dst, L"10") == 0, "DataConvert(BSTR -> BSTR) deep copy");
    if (dst) SysFreeString(dst);
    SysFreeString(sb);

    /* DBTYPE_VARIANT(VT_NULL) -> DBTYPE_BSTR (M2: zeros dst and pcbDstLength) */
    VARIANT v;
    VariantInit(&v);
    V_VT(&v) = VT_NULL;
    dst = (BSTR)(uintptr_t)0x1234;
    dlen = 33;
    hr = dc->lpVtbl->DataConvert(dc, 12, 8, 0, &dlen, &v, &dst, sizeof(dst), 0, &dstat, 0, 0, 0);
    /* Windows leaves dst and the length alone (Wine oledb32 convert.c test_converttobstr: 0x1234 / 33 kept) */
    CHECK(hr == S_OK && dstat == 3 && dlen == 33 && dst == (BSTR)(uintptr_t)0x1234,
          "DataConvert(VARIANT VT_NULL -> BSTR) -> DBSTATUS_S_ISNULL, dst/len untouched");

    /* M2: VT_I1 -> BSTR, fixed-length cbDstMaxLength ignored, GetConversionSize -> BSTR */
    VariantInit(&v);
    V_VT(&v) = VT_I1;
    V_I1(&v) = -42;
    dst = NULL;
    hr = dc->lpVtbl->DataConvert(dc, 12, 8, 0, &dlen, &v, &dst, 1 /* ignored for fixed-length BSTR */, 0, &dstat, 0, 0, 0);
    CHECK(hr == S_OK && dst != NULL && wcscmp(dst, L"-42") == 0,
          "DataConvert(VARIANT VT_I1 -> BSTR, cbDstMaxLength=1)");
    if (dst) SysFreeString(dst);

    dlen = 0;
    hr = dc->lpVtbl->GetConversionSize(dc, 3 /* DBTYPE_I4 */, 8 /* DBTYPE_BSTR */, NULL, &dlen, NULL);
    CHECK(hr == S_OK && dlen == sizeof(BSTR), "GetConversionSize(I4 -> BSTR) == sizeof(BSTR)");

    /* M1: DBTYPE_STR embedded NUL preservation + oversized length rejection */
    const char emb[5] = { 'a', 'b', '\0', 'c', 'd' };
    dst = NULL;
    hr = dc->lpVtbl->DataConvert(dc, 129, 8, 5, &dlen, (void *)emb, &dst, sizeof(dst), 0, &dstat, 0, 0, 0);
    CHECK(hr == S_OK && dst != NULL && SysStringLen(dst) == 5 &&
          dst[0] == L'a' && dst[1] == L'b' && dst[2] == 0 && dst[3] == L'c' && dst[4] == L'd',
          "DataConvert(DBTYPE_STR -> BSTR) preserves embedded NUL");
    if (dst) SysFreeString(dst);

    dst = NULL;
    hr = dc->lpVtbl->DataConvert(dc, 129, 8, (SIZE_T)0x80000001u, &dlen, (void *)emb, &dst, sizeof(dst), 0, &dstat, 0, 0, 0);
    CHECK(hr == E_INVALIDARG, "DataConvert(DBTYPE_STR oversized len) -> E_INVALIDARG");
    hr = dc->lpVtbl->DataConvert(dc, 130, 8, ~(SIZE_T)0, &dlen, (void *)L"x", &dst, sizeof(dst), 0, &dstat, 0, 0, 0);
    CHECK(hr == E_INVALIDARG, "DataConvert(DBTYPE_WSTR oversized len) -> E_INVALIDARG");

    /* H5: unprobed sb - 4 at page boundary and oversized BSTR length prefix */
    BYTE *guard = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(guard != NULL, "VirtualAlloc guard pages for BSTR probe test");
    if (guard) {
        DWORD old_prot = 0;
        if (VirtualProtect(guard, 4096, PAGE_NOACCESS, &old_prot)) {
            BSTR edge_bstr = (BSTR)(guard + 4096);
            *(BSTR *)src = edge_bstr;
            dst = NULL;
            CHECK(dc->lpVtbl->DataConvert(dc, 8, 8, 0, &dlen, src, &dst, sizeof(dst), 0, &dstat, 0, 0, 0) == E_INVALIDARG,
                  "DataConvert(DBTYPE_BSTR at guard page start) -> E_INVALIDARG");
            VariantInit(&v);
            V_VT(&v) = VT_BSTR;
            V_BSTR(&v) = edge_bstr;
            CHECK(dc->lpVtbl->DataConvert(dc, 12, 8, 0, &dlen, &v, &dst, sizeof(dst), 0, &dstat, 0, 0, 0) == E_INVALIDARG,
                  "DataConvert(VARIANT VT_BSTR at guard page start) -> E_INVALIDARG");
        }
        /* Readable prefix claiming huge length past mapped page */
        *(DWORD *)(guard + 4096) = 0x40000000u;
        BSTR huge_bstr = (BSTR)(guard + 4100);
        *(BSTR *)src = huge_bstr;
        dst = NULL;
        CHECK(dc->lpVtbl->DataConvert(dc, 8, 8, 0, &dlen, src, &dst, sizeof(dst), 0, &dstat, 0, 0, 0) == E_INVALIDARG,
              "DataConvert(DBTYPE_BSTR with unreadable length) -> E_INVALIDARG");
        VirtualFree(guard, 0, MEM_RELEASE);
    }

    /* DBTYPE_DBTIMESTAMP -> DBTYPE_BSTR */
    DBTS_ ts = { 2013, 5, 14, 2, 4, 12, 3 };
    dst = NULL;
    hr = dc->lpVtbl->DataConvert(dc, 135, 8, 0, &dlen, &ts, &dst, sizeof(dst), 0, &dstat, 0, 0, 0);
    CHECK(hr == S_OK && dst != NULL && wcscmp(dst, L"2013-05-14 02:04:12.000000003") == 0,
          "DataConvert(DBTIMESTAMP -> BSTR)");
    if (dst) SysFreeString(dst);

    dc->lpVtbl->Release(dc);
}

/* ================================================================== 8. NINPUT */
static void test_ninput(void)
{
    HMODULE h = LoadLibraryA("ninput.dll");
    CHECK(h != NULL, "LoadLibrary(ninput.dll)");
    if (!h) return;
    HRESULT (WINAPI *pCreate)(void **) = (void *)GetProcAddress(h, "CreateInteractionContext");
    HRESULT (WINAPI *pDestroy)(void *) = (void *)GetProcAddress(h, "DestroyInteractionContext");
    HRESULT (WINAPI *pOrd2502)(void *, void *, void *) = (void *)GetProcAddress(h, (LPCSTR)(uintptr_t)2502);
    CHECK(pCreate && pDestroy && pOrd2502, "ninput ordinal 2502 exported");
    if (!pCreate || !pDestroy || !pOrd2502) return;

    CHECK(pOrd2502(NULL, NULL, NULL) == E_HANDLE, "ninput#2502(NULL) -> E_HANDLE");
    void *ctx = NULL;
    CHECK(pCreate(&ctx) == S_OK && ctx != NULL, "CreateInteractionContext");
    if (ctx) {
        CHECK(pOrd2502(ctx, NULL, NULL) == S_OK, "ninput#2502(valid) -> S_OK");
        CHECK(pDestroy(ctx) == S_OK, "DestroyInteractionContext");
    }
}

/* ================================================================== 9. INETCOMM */
static const GUID CLSID_IMimeAllocator_  = { 0xfd853cdd, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID IID_IMimeAllocator_    = { 0xc5588351, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID CLSID_IMimeBody_       = { 0xfd853cdb, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID IID_IMimeBody_         = { 0xc558834c, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID IID_IMimePropertySet_  = { 0xfd853cd3, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID CLSID_IMimeMessage_    = { 0xfd853ce3, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID IID_IMimeMessage_      = { 0xfd853cd5, 0x7f86, 0x11d0, { 0x82, 0x52, 0x00, 0xc0, 0x4f, 0xd8, 0x5a, 0xb4 } };
static const GUID IID_IPersist_T         = { 0x0000010c, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_IPersistStreamInit_T = { 0x7fd52380, 0x4e07, 0x101b, { 0xae, 0x2d, 0x08, 0x00, 0x2b, 0x2e, 0xc7, 0x13 } };

typedef struct { char szName[128]; HANDLE hCharset; UINT cpiWindows; UINT cpiInternet; DWORD dwReserved1; } INETCSETINFO_T;
typedef struct { DWORD cbBoundaryStart, cbHeaderStart, cbBodyStart, cbBodyEnd; } BODYOFFSETS_T;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetDefaultCharset)(void *, HANDLE);
    HRESULT (WINAPI *GetDefaultCharset)(void *, HANDLE *);
    HRESULT (WINAPI *GetCodePageCharset)(void *, UINT, DWORD, HANDLE *);
    HRESULT (WINAPI *FindCharset)(void *, LPCSTR, HANDLE *);
    HRESULT (WINAPI *GetCharsetInfo)(void *, HANDLE, INETCSETINFO_T *);
} MimeIntlVtbl_;
typedef struct { const MimeIntlVtbl_ *lpVtbl; } MimeIntl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, GUID *);
    HRESULT (WINAPI *IsDirty)(void *);
    HRESULT (WINAPI *Load)(void *, void *);
    HRESULT (WINAPI *Save)(void *, void *, BOOL);
    HRESULT (WINAPI *GetSizeMax)(void *, ULARGE_INTEGER *);
    HRESULT (WINAPI *InitNew)(void *);
    void *ps1[10]; /* GetPropInfo..QueryProp */
    HRESULT (WINAPI *GetCharset)(void *, HANDLE *);
    HRESULT (WINAPI *SetCharset)(void *, HANDLE, DWORD);
    void *GetParameters;
    HRESULT (WINAPI *IsContentType)(void *, LPCSTR, LPCSTR);
    HRESULT (WINAPI *BindToObject)(void *, REFIID, void **);
    void *ps2[4]; /* Clone..EnumProps */
    HRESULT (WINAPI *IsType)(void *, DWORD);
    void *b1[2]; /* SetDisplayName, GetDisplayName */
    HRESULT (WINAPI *GetOffsets)(void *, BODYOFFSETS_T *);
    HRESULT (WINAPI *GetCurrentEncoding)(void *, DWORD *);
    void *b2[9]; /* SetCurrentEncoding..SaveToFile */
    HRESULT (WINAPI *GetHandle)(void *, HANDLE *);
} MimeBodyVtbl_;
typedef struct { const MimeBodyVtbl_ *lpVtbl; } MimeBody_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClassID)(void *, GUID *);
    HRESULT (WINAPI *IsDirty)(void *);
    HRESULT (WINAPI *Load)(void *, void *);
    HRESULT (WINAPI *Save)(void *, void *, BOOL);
    HRESULT (WINAPI *GetSizeMax)(void *, ULARGE_INTEGER *);
    HRESULT (WINAPI *InitNew)(void *);
    void *mt1[7]; /* GetMessageSource..HandsOffStorage */
    HRESULT (WINAPI *BindToObject)(void *, HANDLE, REFIID, void **);
} MimeMsgVtbl_;
typedef struct { const MimeMsgVtbl_ *lpVtbl; } MimeMsg_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *m[6]; /* IMalloc */
    HRESULT (WINAPI *FreeParamInfoArray)(void *, ULONG, void *, BYTE);
} MimeAllocVtbl_;
typedef struct { const MimeAllocVtbl_ *lpVtbl; } MimeAlloc_;

static void test_inetcomm(void)
{
    HMODULE h = LoadLibraryA("inetcomm.dll");
    CHECK(h != NULL, "LoadLibrary(inetcomm.dll)");
    if (!h) return;
    HRESULT (WINAPI *pGetIntl)(void **) = (void *)GetProcAddress(h, "MimeOleGetInternat");
    HRESULT (WINAPI *pGetAlloc)(void **) = (void *)GetProcAddress(h, "MimeOleGetAllocator");
    CHECK(pGetIntl && pGetAlloc, "inetcomm exports");

    /* 9a. IMimeInternational full vtable + INETCSETINFO layout */
    MimeIntl_ *intl = NULL;
    if (pGetIntl && pGetIntl((void **)&intl) == S_OK && intl) {
        HANDLE h1252 = NULL, h1252b = NULL, h1251 = NULL, hdef = NULL, hcur = NULL;
        CHECK(intl->lpVtbl->FindCharset(intl, "nonexistent", &h1252) == (HRESULT)0x800CCE05, "FindCharset nonexistent -> MIME_E_NOT_FOUND");
        CHECK(intl->lpVtbl->FindCharset(intl, "windows-1252", &h1252) == S_OK && h1252 != NULL, "FindCharset windows-1252");
        CHECK(intl->lpVtbl->FindCharset(intl, "WiNdoWs-1252", &h1252b) == S_OK && h1252b == h1252, "FindCharset case-insensitive match");
        CHECK(intl->lpVtbl->FindCharset(intl, "windows-1251", &h1251) == S_OK && h1251 != NULL && h1251 != h1252, "FindCharset windows-1251");

        INETCSETINFO_T info;
        memset(&info, 0xAA, sizeof(info));
        CHECK(intl->lpVtbl->GetCharsetInfo(intl, h1252, &info) == S_OK, "GetCharsetInfo");
        CHECK(info.hCharset == h1252 && info.cpiWindows == 1252 && info.cpiInternet == 1252 &&
              strcmp(info.szName, "windows-1252") == 0, "INETCSETINFO layout matches Windows");

        CHECK(intl->lpVtbl->GetDefaultCharset(intl, &hdef) == S_OK && hdef != NULL, "GetDefaultCharset");
        CHECK(intl->lpVtbl->SetDefaultCharset(intl, h1251) == S_OK, "SetDefaultCharset(1251)");
        CHECK(intl->lpVtbl->GetDefaultCharset(intl, &hcur) == S_OK && hcur == h1251, "GetDefaultCharset returns updated value");
        CHECK(intl->lpVtbl->SetDefaultCharset(intl, hdef) == S_OK, "restore default charset");
#ifdef _WIN64
        /* L2: bogus upper-32-bit handle must not truncate to match valid charset handle */
        HANDLE bad_hi = (HANDLE)((uintptr_t)h1252 | ((uintptr_t)1 << 32));
        CHECK(intl->lpVtbl->GetCharsetInfo(intl, bad_hi, &info) == E_INVALIDARG,
              "GetCharsetInfo rejects upper-32-bit bogus handle");
#endif
        void *qi_out = (void *)(uintptr_t)0x1234;
        CHECK(intl->lpVtbl->QI(intl, NULL, &qi_out) == E_POINTER && qi_out == NULL,
              "IMimeInternational::QI(NULL) -> E_POINTER");
        intl->lpVtbl->Release(intl);
    }

    /* 9b. IMimeBody full vtable + H2/H3/H4/M3 */
    MimeBody_ *body = NULL;
    CHECK(CoCreateInstance(&CLSID_IMimeBody_, NULL, CLSCTX_INPROC_SERVER, &IID_IMimeBody_, (void **)&body) == S_OK && body != NULL,
          "CoCreateInstance(CLSID_IMimeBody)");
    if (body) {
        GUID clsid;
        CHECK(body->lpVtbl->GetClassID(body, NULL) == E_INVALIDARG, "IMimeBody::GetClassID(NULL) -> E_INVALIDARG");
        /* Win11 26100 (inetcomm:mimeole ok 446, commit cf3d7d735): IMimeBody::GetClassID returns IID_IMimeBody */
        CHECK(body->lpVtbl->GetClassID(body, &clsid) == S_OK && IsEqualGUID(&clsid, &IID_IMimeBody_), "IMimeBody::GetClassID == IID_IMimeBody");
        /* H3: base-interface QI */
        void *qi_ps = NULL, *qi_psi = NULL, *qi_p = NULL;
        CHECK(body->lpVtbl->QI(body, &IID_IMimePropertySet_, &qi_ps) == S_OK && qi_ps != NULL, "IMimeBody::QI(IMimePropertySet)");
        CHECK(body->lpVtbl->QI(body, &IID_IPersistStreamInit_T, &qi_psi) == S_OK && qi_psi != NULL, "IMimeBody::QI(IPersistStreamInit)");
        CHECK(body->lpVtbl->QI(body, &IID_IPersist_T, &qi_p) == S_OK && qi_p != NULL, "IMimeBody::QI(IPersist)");
        if (qi_ps) ((IUnknown *)qi_ps)->lpVtbl->Release((IUnknown *)qi_ps);
        if (qi_psi) ((IUnknown *)qi_psi)->lpVtbl->Release((IUnknown *)qi_psi);
        if (qi_p) ((IUnknown *)qi_p)->lpVtbl->Release((IUnknown *)qi_p);
        /* H2: NULL/bad REFIID */
        void *qi_bad = (void *)(uintptr_t)0x1234;
        CHECK(body->lpVtbl->QI(body, NULL, &qi_bad) == E_POINTER && qi_bad == NULL, "IMimeBody::QI(NULL) -> E_POINTER");
        /* H4: GetCharset/SetCharset */
        /* a body starts with the default charset (3b91b75d; Wine's mimeole.c expects S_OK and a charset on Windows) */
        HANDLE cs = NULL;
        CHECK(body->lpVtbl->GetCharset(body, &cs) == S_OK && cs != NULL, "IMimeBody::GetCharset initial -> default charset");
        CHECK(body->lpVtbl->SetCharset(body, (HANDLE)(uintptr_t)0x1001, 0) == S_OK, "IMimeBody::SetCharset");
        CHECK(body->lpVtbl->GetCharset(body, &cs) == S_OK && cs == (HANDLE)(uintptr_t)0x1001, "IMimeBody::GetCharset after SetCharset");
        /* M3: unprobed string in IsContentType + truncated stream vtable in Load */
        CHECK(body->lpVtbl->IsContentType(body, (LPCSTR)(uintptr_t)0xdeadbeef, NULL) == E_INVALIDARG,
              "IMimeBody::IsContentType(bogus) -> E_INVALIDARG");
        BYTE *vt_guard = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (vt_guard) {
            DWORD old_prot = 0;
            if (VirtualProtect(vt_guard + 4096, 4096, PAGE_NOACCESS, &old_prot)) {
                /* Place vtable at end of readable page: slot 0 readable, slot 3/4 unmapped */
                void **trunc_vtbl = (void **)(vt_guard + 4096 - sizeof(void *));
                trunc_vtbl[0] = (void *)vt_guard;
                void *fake_stm = (void *)&trunc_vtbl;
                CHECK(body->lpVtbl->Load(body, fake_stm) == E_INVALIDARG, "IMimeBody::Load(truncated vtable) -> E_INVALIDARG");
                CHECK(body->lpVtbl->Save(body, fake_stm, FALSE) == E_INVALIDARG, "IMimeBody::Save(truncated vtable) -> E_INVALIDARG");
            }
            VirtualFree(vt_guard, 0, MEM_RELEASE);
        }
        HANDLE hb = (HANDLE)(uintptr_t)0xdeadbeef;
        CHECK(body->lpVtbl->GetHandle(body, &hb) == (HRESULT)0x800CCE05 && hb == NULL, "IMimeBody::GetHandle -> MIME_E_NO_DATA + NULL");
        CHECK(body->lpVtbl->InitNew(body) == S_OK, "IMimeBody::InitNew");
        /* Win11 26100 (mimeole.idl / inetcomm:mimeole ok 446, commit cf3d7d735): IBT_ATTACHMENT=1, IBT_EMPTY=2 */
        CHECK(body->lpVtbl->IsType(body, 2 /* IBT_EMPTY */) == S_OK, "IMimeBody::IsType(IBT_EMPTY)");
        CHECK(body->lpVtbl->IsType(body, 1 /* IBT_ATTACHMENT */) == S_FALSE, "IMimeBody::IsType(IBT_ATTACHMENT)");
        BODYOFFSETS_T off;
        memset(&off, 0xCC, sizeof(off));
        CHECK(body->lpVtbl->GetOffsets(body, &off) == (HRESULT)0x800CCE05 && off.cbBodyEnd == 0, "IMimeBody::GetOffsets zeros struct");
        body->lpVtbl->Release(body);
    }

    /* 9c. IMimeMessage H2/H3/M3 */
    MimeMsg_ *msg = NULL;
    CHECK(CoCreateInstance(&CLSID_IMimeMessage_, NULL, CLSCTX_INPROC_SERVER, &IID_IMimeMessage_, (void **)&msg) == S_OK && msg != NULL,
          "CoCreateInstance(CLSID_IMimeMessage)");
    if (msg) {
        void *qi_psi = NULL, *qi_p = NULL, *bnd_ps = NULL, *qi_bad = (void *)(uintptr_t)0x1234;
        CHECK(msg->lpVtbl->QI(msg, &IID_IPersistStreamInit_T, &qi_psi) == S_OK && qi_psi != NULL, "IMimeMessage::QI(IPersistStreamInit)");
        CHECK(msg->lpVtbl->QI(msg, &IID_IPersist_T, &qi_p) == S_OK && qi_p != NULL, "IMimeMessage::QI(IPersist)");
        /* the root body is HBODY_ROOT; NULL is no body handle (3b91b75d; Wine's mimeole.c on Windows) */
        CHECK(msg->lpVtbl->BindToObject(msg, (HANDLE)(intptr_t)-1 /* HBODY_ROOT */, &IID_IMimePropertySet_, &bnd_ps) == S_OK &&
              bnd_ps != NULL, "IMimeMessage::BindToObject(HBODY_ROOT, IMimePropertySet)");
        void *bnd_null = (void *)(uintptr_t)0x1234;
        CHECK(FAILED(msg->lpVtbl->BindToObject(msg, NULL, &IID_IMimePropertySet_, &bnd_null)) && bnd_null == NULL,
              "IMimeMessage::BindToObject(NULL hBody) fails");
        CHECK(msg->lpVtbl->BindToObject(msg, NULL, NULL, &qi_bad) == E_POINTER && qi_bad == NULL,
              "IMimeMessage::BindToObject(NULL IID) -> E_POINTER");
        if (qi_psi) ((IUnknown *)qi_psi)->lpVtbl->Release((IUnknown *)qi_psi);
        if (qi_p) ((IUnknown *)qi_p)->lpVtbl->Release((IUnknown *)qi_p);
        if (bnd_ps) ((IUnknown *)bnd_ps)->lpVtbl->Release((IUnknown *)bnd_ps);
        /* M3: truncated stream vtable in Load/Save */
        BYTE *vt_guard = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (vt_guard) {
            DWORD old_prot = 0;
            if (VirtualProtect(vt_guard + 4096, 4096, PAGE_NOACCESS, &old_prot)) {
                void **trunc_vtbl = (void **)(vt_guard + 4096 - sizeof(void *));
                trunc_vtbl[0] = (void *)vt_guard;
                void *fake_stm = (void *)&trunc_vtbl;
                CHECK(msg->lpVtbl->Load(msg, fake_stm) == E_INVALIDARG, "IMimeMessage::Load(truncated vtable) -> E_INVALIDARG");
                CHECK(msg->lpVtbl->Save(msg, fake_stm, FALSE) == E_INVALIDARG, "IMimeMessage::Save(truncated vtable) -> E_INVALIDARG");
            }
            VirtualFree(vt_guard, 0, MEM_RELEASE);
        }
        msg->lpVtbl->Release(msg);
    }

    /* 9d. IMimeAllocator H1 (exact IID 0xc5588351) + H2 (NULL/unwritable QI) */
    MimeAlloc_ *alloc = NULL;
    CHECK(CoCreateInstance(&CLSID_IMimeAllocator_, NULL, CLSCTX_INPROC_SERVER, &IID_IMimeAllocator_, (void **)&alloc) == S_OK && alloc != NULL,
          "CoCreateInstance(CLSID_IMimeAllocator, IID_IMimeAllocator 0xc5588351)");
    if (alloc) {
        void *alloc2 = NULL, *bad_out = (void *)(uintptr_t)0x1234;
        CHECK(alloc->lpVtbl->QI(alloc, &IID_IMimeAllocator_, &alloc2) == S_OK && alloc2 != NULL,
              "IMimeAllocator::QI(IID_IMimeAllocator)");
        if (alloc2) ((IUnknown *)alloc2)->lpVtbl->Release((IUnknown *)alloc2);
        CHECK(alloc->lpVtbl->QI(alloc, NULL, &bad_out) == E_POINTER && bad_out == NULL,
              "IMimeAllocator::QI(NULL IID) -> E_POINTER");
        CHECK(alloc->lpVtbl->QI(alloc, &IID_IMimeAllocator_, (void **)(uintptr_t)0xdeadbeef) == E_POINTER,
              "IMimeAllocator::QI(unwritable ppv) -> E_POINTER");
        CHECK(alloc->lpVtbl->FreeParamInfoArray(alloc, 0, NULL, FALSE) == S_OK, "IMimeAllocator::FreeParamInfoArray");
        alloc->lpVtbl->Release(alloc);
    }
    alloc = NULL;
    if (pGetAlloc && pGetAlloc((void **)&alloc) == S_OK && alloc) {
        CHECK(alloc->lpVtbl->FreeParamInfoArray(alloc, 0, NULL, FALSE) == S_OK, "MimeOleGetAllocator::FreeParamInfoArray");
        alloc->lpVtbl->Release(alloc);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_gdiplus();
    test_d2d1();
    test_opengl32();
    test_avifil32();
    test_mf_and_wasapi();
    test_oleacc();
    test_oledb32();
    test_ninput();
    test_inetcomm();

    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "RUNTIME_AV_606 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("RUNTIME_AV_606 OK\n");
    return 0;
}
