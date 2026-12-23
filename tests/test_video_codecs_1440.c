/* The old video codecs and the Video Processor. The pictures are made here: 16 x 16, blocks of 4 x 4 with one colour each, as
 * Microsoft Video 1 (CRAM) and Cinepak with 8 bits per pixel, whose colours stand behind the BITMAPINFOHEADER.
 *   vfw: ICDecompress, the format and colours of an 8-bit output, DrawDibDraw    drivers: msvidc32.dll and iccvid.dll themselves
 *   avifile: AVIStreamGetFrame    dshow: the splitter, from the start and after a seek (bug: all of them gave black pictures)
 *   pin: the splitter lets go of a pin that is disconnected while its reference is taken
 *   gone, gonedraw: the pages of a picture go away while a codec driver or DrawDibDraw works (bug: the process ended)
 *   held: an access violation in a codec under DrawDib, and a codec that calls DrawDib back (bug: the lock stayed held, headers were freed)
 *   msvproc: msvproc.dll and the transform it makes (no entry in run_tests.sh yet: the DLL waits in branch w1440-parked-msvproc) */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <dshow.h>
#include <qedit.h>
#include <vfw.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <mferror.h>
#include <stdio.h>
#include <setjmp.h>
#include <stddef.h>

static int fails, no_codec;
#define CHECK(c) do { if (!(c)) { printf("FAIL %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define CHECK_IN(c, ...) do { if (!(c)) { printf("FAIL %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

DEFINE_GUID(CLSID_NullRenderer, 0xc1f400a4, 0x3f08, 0x11d3, 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37);
DEFINE_GUID(CLSID_TtFFmpegSplitter, 0x7d1d4b62, 0x3c6e, 0x4f0a, 0x9b, 0x51, 0x0e, 0x2f, 0x6a, 0x77, 0x42, 0x01);
DEFINE_GUID(CLSID_VideoProcessorMFT_, 0x88753b26, 0x5b24, 0x49bd, 0xb2, 0xe7, 0x0c, 0x44, 0x5c, 0x78, 0xc9, 0x82);

/* ------------------------------------------------------------------ the pictures */
#define CRAM mmioFOURCC('C', 'R', 'A', 'M')
#define CVID mmioFOURCC('c', 'v', 'i', 'd')
typedef struct { BITMAPINFOHEADER h; RGBQUAD c[256]; } Dib;
static const struct { DWORD codec; int table; const char *name; } kinds[] = {   /* table: the colours in the file (biClrUsed; 256: 0) */
    { CRAM, 256, "CRAM, 256 colours" }, { CRAM, 4, "CRAM, 4 colours" }, { CVID, 256, "Cinepak, 256 colours" }, { CVID, 4, "Cinepak, 4 colours" } };
static const RGBQUAD four[4] = { { 10, 200, 30, 0 }, { 250, 20, 60, 0 }, { 70, 90, 240, 0 }, { 128, 255, 1, 0 } };   /* blue, green, red */

static int index_at(int k, int frame, int x, int y) { return (kinds[k].table == 256 ? 200 : 0) + ((x / 4 + 2 * (y / 4) + frame) & 3); }
static Dib header(int k)
{
    Dib d = { { sizeof d.h, 16, 16, 1, 8, kinds[k].codec } };
    d.h.biClrUsed = kinds[k].table == 256 ? 0 : (DWORD)kinds[k].table;
    memcpy(d.c + index_at(k, 0, 0, 0), four, sizeof four);
    return d;
}
static int encode(int k, int frame, BYTE *out)
{
    BYTE *p = out;
    if (kinds[k].codec == CRAM) {   /* blocks from the bottom row up: colour, 0x80 */
        for (int y = 12; y >= 0; y -= 4) for (int x = 0; x < 16; x += 4) { *p++ = (BYTE)index_at(k, frame, x, y); *p++ = 0x80; }
        return (int)(p - out);
    }
    static const BYTE head[] = { 0, 0, 0, 62, 0, 16, 0, 16, 0, 1, /* strip */ 0x10, 0, 0, 52, 0, 0, 0, 0, 0, 16, 0, 16, /* 4 vectors of 4 colours */ 0x26, 0, 0, 20 };
    memcpy(p, head, sizeof head); p += sizeof head;
    for (int i = 0; i < 16; i++) *p++ = (BYTE)(index_at(k, 0, 0, 0) + i / 4);
    *p++ = 0x32; *p++ = 0; *p++ = 0; *p++ = 20;   /* one vector per block, from the top row down */
    for (int y = 0; y < 16; y += 4) for (int x = 0; x < 16; x += 4) *p++ = (BYTE)(index_at(k, frame, x, y) & 3);
    return (int)(p - out);
}
/* pixels of a bottom-up picture that differ from the frame */
static int wrong(int k, int frame, const BYTE *bits, int bpp)
{
    int n = 0;
    for (int y = 0; y < 16; y++) for (int x = 0; x < 16; x++) {
        const BYTE *p = bits + (15 - y) * 16 * (bpp / 8) + x * (bpp / 8);
        int i = index_at(k, frame, x, y);
        const RGBQUAD *c = &four[i & 3];
        if (bpp == 8) n += *p != i;
        else if (bpp == 16) {   /* the nearest of the four colours: FFmpeg's scaler dithers 16 bits and blurs the edges a little (row VIDPAL-2) */
            WORD w; memcpy(&w, p, 2);
            int best = -1, least = 1 << 30;
            for (int j = 0; j < 4; j++) {
                int db = (w & 31) - four[j].rgbBlue / 8, dg = (w >> 5 & 31) - four[j].rgbGreen / 8, dr = (w >> 10 & 31) - four[j].rgbRed / 8, d = db * db + dg * dg + dr * dr;
                if (d < least) { least = d; best = j; }
            }
            n += best != (i & 3) || least > 45;   /* (squared distance; measured: up to 38) */
        }
        else n += p[0] != c->rgbBlue || p[1] != c->rgbGreen || p[2] != c->rgbRed;
    }
    return n;
}

/* ------------------------------------------------------------------ msvfw32 */
static void vfw(void)
{
    for (int k = 0; k < 4; k++) {
        HIC ic = ICOpen(ICTYPE_VIDEO, kinds[k].codec, ICMODE_DECOMPRESS);
        if (!ic) { no_codec = 1; return; }
        Dib in = header(k); BYTE data[64], bits[16 * 16 * 4];
        static const WORD depths[] = { 24, 32, 16, 8 };
        for (int d = 0; d < 4; d++) {
            Dib out = { { sizeof out.h, 16, 16, 1, depths[d], BI_RGB } };
            CHECK_IN(ICDecompressBegin(ic, &in, &out) == ICERR_OK, "%s, %d bits", kinds[k].name, depths[d]);
            for (int f = 0; f < 2; f++) {
                in.h.biSizeImage = encode(k, f, data);
                memset(bits, 0xCC, sizeof bits);
                CHECK(ICDecompress(ic, 0, &in.h, data, &out.h, bits) == ICERR_OK);
                int n = wrong(k, f, bits, depths[d]);
                CHECK_IN(n == 0, "%s, %d bits, frame %d: %d wrong pixels, the first %02x %02x %02x", kinds[k].name, depths[d], f, n, bits[0], bits[1], bits[2]);
            }
            CHECK(ICDecompressEnd(ic) == ICERR_OK);
        }
        /* the colours of an 8-bit output */
        Dib shown; memset(&shown, 0xCC, sizeof shown);
        CHECK(ICGetDisplayFormat(ic, &in.h, &shown.h, 8, 0, 0) == ic && shown.h.biBitCount == 8);
        CHECK_IN(!memcmp(shown.c + index_at(k, 0, 0, 0), four, sizeof four), "ICGetDisplayFormat, %s", kinds[k].name);
        if (kinds[k].codec == CRAM) {
            memset(&shown, 0xCC, sizeof shown);
            CHECK(ICDecompressGetFormatSize(ic, &in.h) == sizeof shown && ICDecompressGetFormat(ic, &in.h, &shown.h) == ICERR_OK && shown.h.biBitCount == 8);
            CHECK_IN(shown.h.biClrUsed == in.h.biClrUsed, "ICDecompressGetFormat, %s: %lu colours", kinds[k].name, shown.h.biClrUsed);
            CHECK_IN(!memcmp(shown.c + index_at(k, 0, 0, 0), four, sizeof four), "ICDecompressGetFormat, %s", kinds[k].name);
        }
        CHECK(ICClose(ic) == ICERR_OK);

        HDRAWDIB dd = DrawDibOpen(); HDC dc = CreateCompatibleDC(NULL); BYTE *px = NULL;
        BITMAPINFO bi = { { sizeof bi.bmiHeader, 16, 16, 1, 32, BI_RGB } };
        HBITMAP bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0); HGDIOBJ old = SelectObject(dc, bmp);
        in.h.biSizeImage = encode(k, 1, data);
        CHECK(px && DrawDibDraw(dd, dc, 0, 0, 16, 16, &in.h, data, 0, 0, 16, 16, 0)); GdiFlush();
        if (px) CHECK_IN(wrong(k, 1, px, 32) == 0, "DrawDibDraw, %s", kinds[k].name);
        SelectObject(dc, old); DeleteObject(bmp); DeleteDC(dc); DrawDibClose(dd);
    }
}

/* a driver whose only output has 8 bits: DrawDibDraw asks it for the format and the colours */
static UINT bad_at; static HDRAWDIB call_back;   /* part held: the message in which it fails, the DrawDib it calls back */
static LRESULT CALLBACK only8(DWORD_PTR id, HDRVR h, UINT m, LPARAM a, LPARAM b)
{
    (void)id; (void)h;
    if (m == bad_at) { bad_at = 0; *(volatile int *)16 = 1; }
    if (m == ICM_DECOMPRESS && call_back) {
        BITMAPINFOHEADER big = { sizeof big, 512, 512, 1, 32, BI_RGB };
        CHECK(DrawDibBegin(call_back, NULL, 512, 512, &big, 512, 512, 0)); call_back = NULL;
    }
    BITMAPINFOHEADER *in = (void *)a, *out = (void *)b;
    switch (m) {
    case DRV_LOAD: case DRV_ENABLE: case DRV_OPEN: case DRV_CLOSE: case DRV_DISABLE: case DRV_FREE: return 1;
    case ICM_DECOMPRESS_QUERY: return in->biCompression == mmioFOURCC('O', 'N', 'L', '8') && (!out || out->biBitCount == 8) ? ICERR_OK : ICERR_BADFORMAT;
    case ICM_DECOMPRESS_GET_FORMAT: if (!out) return sizeof(Dib); memcpy(out, in, sizeof(Dib)); out->biCompression = BI_RGB; out->biSizeImage = 256; return ICERR_OK;
    case ICM_DECOMPRESS_GET_PALETTE: memcpy(out + 1, in + 1, 1024); return ICERR_OK;
    case ICM_DECOMPRESS_BEGIN: case ICM_DECOMPRESS_END: return ICERR_OK;
    case ICM_DECOMPRESS: { ICDECOMPRESS *d = (void *)a; memcpy(d->lpOutput, d->lpInput, 256); return ICERR_OK; }
    }
    return ICERR_UNSUPPORTED;
}
static void drawdib8(void)
{
    CHECK(ICInstall(ICTYPE_VIDEO, mmioFOURCC('O', 'N', 'L', '8'), (LPARAM)only8, NULL, ICINSTALL_FUNCTION));
    Dib in = { { sizeof in.h, 16, 16, 1, 8, mmioFOURCC('O', 'N', 'L', '8'), 256 } }; BYTE data[256];
    memcpy(in.c + 200, four, sizeof four);
    for (int y = 0; y < 16; y++) for (int x = 0; x < 16; x++) data[(15 - y) * 16 + x] = (BYTE)index_at(0, 0, x, y);
    HDRAWDIB dd = DrawDibOpen(); HDC dc = CreateCompatibleDC(NULL); BYTE *px = NULL;
    BITMAPINFO bi = { { sizeof bi.bmiHeader, 16, 16, 1, 32, BI_RGB } };
    HBITMAP bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0); HGDIOBJ old = SelectObject(dc, bmp);
    CHECK(px && DrawDibDraw(dd, dc, 0, 0, 16, 16, &in.h, data, 0, 0, 16, 16, 0)); GdiFlush();
    if (px) CHECK_IN(wrong(0, 0, px, 32) == 0, "first %02x %02x %02x", px[0], px[1], px[2]);
    SelectObject(dc, old); DeleteObject(bmp); DeleteDC(dc); DrawDibClose(dd);
    CHECK(ICRemove(ICTYPE_VIDEO, mmioFOURCC('O', 'N', 'L', '8'), 0));
}

/* ------------------------------------------------------------------ msvidc32.dll, iccvid.dll */
typedef LRESULT (WINAPI *Driver)(DWORD_PTR, HDRVR, UINT, LPARAM, LPARAM);
static void drivers(void)
{
    for (int k = 0; k < 4; k++) {
        Driver drv = (Driver)(void *)GetProcAddress(LoadLibraryA(kinds[k].codec == CRAM ? "msvidc32.dll" : "iccvid.dll"), "DriverProc");
        CHECK(drv); if (!drv) return;
        DWORD_PTR id = drv(0, NULL, DRV_OPEN, 0, 0); CHECK(id);
        Dib in = header(k); BYTE data[64], bits[16 * 16 * 4];
        for (int bpp = 16; bpp <= 32; bpp += 8) {
            BITMAPINFOHEADER out = { sizeof out, 16, 16, 1, (WORD)bpp, BI_RGB };
            LRESULT r = drv(id, NULL, ICM_DECOMPRESS_BEGIN, (LPARAM)&in, (LPARAM)&out);
            if (r == ICERR_UNSUPPORTED) { no_codec = 1; return; }
            CHECK(r == ICERR_OK);
            for (int f = 0; f < 2; f++) {
                in.h.biSizeImage = encode(k, f, data);
                ICDECOMPRESS d = { 0, &in.h, data, &out, bits, 0 };
                memset(bits, 0xCC, sizeof bits);
                CHECK(drv(id, NULL, ICM_DECOMPRESS, (LPARAM)&d, sizeof d) == ICERR_OK && out.biSizeImage == (DWORD)(32 * bpp));
                int n = wrong(k, f, bits, bpp);
                CHECK_IN(n == 0, "%s, %d bits, frame %d: %d wrong pixels, the first %02x %02x %02x", kinds[k].name, bpp, f, n, bits[0], bits[1], bits[2]);
            }
            CHECK(drv(id, NULL, ICM_DECOMPRESS_END, 0, 0) == ICERR_OK);
        }
        drv(id, NULL, DRV_CLOSE, 0, 0);
    }
}

/* ------------------------------------------------------------------ an AVI file of 10 frames, 10 per second */
static BYTE file[8192]; static int at;
static void put(const void *p, int n) { memcpy(file + at, p, n); at += n; }
static void put32(DWORD v) { put(&v, 4); }
static int chunk(const char *id) { put(id, 4); put32(0); return at; }
static void end(int start) { DWORD n = at - start; memcpy(file + start - 4, &n, 4); if (at & 1) file[at++] = 0; }
static const WCHAR *avi(int k)
{
    static WCHAR path[MAX_PATH]; BYTE data[64]; int n[10], off[10], movi;
    memset(file, 0, sizeof file); at = 0;
    int riff = chunk("RIFF"); put("AVI ", 4);
    int hdrl = chunk("LIST"); put("hdrl", 4);
    int c = chunk("avih"); put32(100000); put32(1000); put32(0); put32(AVIF_HASINDEX); put32(10); put32(0); put32(1); put32(64); put32(16); put32(16); at += 16; end(c);
    int strl = chunk("LIST"); put("strl", 4);
    AVIStreamHeader sh = { 0 }; sh.fccType = streamtypeVIDEO; sh.fccHandler = kinds[k].codec; sh.dwScale = 1; sh.dwRate = 10; sh.dwLength = 10;
    sh.dwSuggestedBufferSize = 64; sh.dwQuality = (DWORD)-1; sh.rcFrame.right = sh.rcFrame.bottom = 16;
    c = chunk("strh"); put((BYTE *)&sh + offsetof(AVIStreamHeader, fccType), sizeof sh - offsetof(AVIStreamHeader, fccType)); end(c);
    Dib h = header(k); h.h.biSizeImage = 256;
    c = chunk("strf"); put(&h, sizeof h.h + kinds[k].table * 4); end(c);
    end(strl); end(hdrl);
    int list = chunk("LIST"); movi = at; put("movi", 4);
    for (int f = 0; f < 10; f++) { off[f] = at - movi; c = chunk("00dc"); n[f] = encode(k, f, data); put(data, n[f]); end(c); }
    end(list);
    c = chunk("idx1"); for (int f = 0; f < 10; f++) { put("00dc", 4); put32(AVIIF_KEYFRAME); put32(off[f]); put32(n[f]); } end(c);
    end(riff);
    GetTempPathW(MAX_PATH, path); wcscat(path, L"video1440.avi");
    HANDLE h_ = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); DWORD got = 0;
    CHECK(WriteFile(h_, file, at, &got, NULL) && got == (DWORD)at); CloseHandle(h_);
    return path;
}
static void avifile(void)
{
    AVIFileInit();
    for (int k = 0; k < 4; k++) {
        const WCHAR *path = avi(k); PAVISTREAM s = NULL;
        CHECK(AVIStreamOpenFromFileW(&s, path, streamtypeVIDEO, 0, OF_READ, NULL) == 0); if (!s) return;
        PGETFRAME g = AVIStreamGetFrameOpen(s, NULL);
        if (!g) { no_codec = 1; AVIStreamRelease(s); DeleteFileW(path); return; }
        static const int order[] = { 5, 0, 1 };   /* (the first frame that is asked for is not the first of the file) */
        for (int i = 0; i < 3; i++) {
            BITMAPINFOHEADER *b = AVIStreamGetFrame(g, order[i]);
            CHECK_IN(b && b->biBitCount == 24 && wrong(k, order[i], (BYTE *)(b + 1), 24) == 0, "%s, frame %d", kinds[k].name, order[i]);
        }
        AVIStreamGetFrameClose(g); AVIStreamRelease(s); DeleteFileW(path);
    }
    AVIFileExit();
}

/* ------------------------------------------------------------------ DirectShow */
static IPin *pin_of(IBaseFilter *f, const WCHAR *id, PIN_DIRECTION dir)
{
    IPin *p = NULL; IEnumPins *e = NULL; PIN_DIRECTION d;
    if (id) { IBaseFilter_FindPin(f, id, &p); return p; }
    IBaseFilter_EnumPins(f, &e);
    while (IEnumPins_Next(e, 1, &p, NULL) == S_OK) { if (IPin_QueryDirection(p, &d) == S_OK && d == dir) break; IPin_Release(p); p = NULL; }
    IEnumPins_Release(e);
    return p;
}
static IBaseFilter *filter(IGraphBuilder *g, const CLSID *c)
{
    IBaseFilter *f = NULL;
    CHECK(CoCreateInstance(c, NULL, CLSCTX_INPROC_SERVER, &IID_IBaseFilter, (void **)&f) == S_OK && IGraphBuilder_AddFilter(g, f, NULL) == S_OK);
    return f;
}
/* source and splitter of a file; *in, *video: the splitter's pins */
static IGraphBuilder *graph(const WCHAR *path, IPin **in, IPin **video)
{
    IGraphBuilder *g = NULL; IBaseFilter *src = NULL;
    CHECK(CoCreateInstance(&CLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &IID_IGraphBuilder, (void **)&g) == S_OK);
    CHECK(IGraphBuilder_AddSourceFilter(g, path, L"source", &src) == S_OK);
    IBaseFilter *spl = filter(g, &CLSID_TtFFmpegSplitter);
    IPin *out = pin_of(src, NULL, PINDIR_OUTPUT);
    *in = pin_of(spl, NULL, PINDIR_INPUT);
    if (IGraphBuilder_ConnectDirect(g, out, *in, NULL) != S_OK) no_codec = 1;   /* (no FFmpeg) */
    *video = no_codec ? NULL : pin_of(spl, L"Video", PINDIR_OUTPUT);
    CHECK(no_codec || *video);
    IPin_Release(out); IBaseFilter_Release(src); IBaseFilter_Release(spl);
    return g;
}
static void dshow(void)
{
    CoInitialize(NULL);
    for (int k = 0; k < 4 && !no_codec; k++) {
        const WCHAR *path = avi(k); IPin *in, *video; IGraphBuilder *g = graph(path, &in, &video);
        if (video) {
            IBaseFilter *gf = filter(g, &CLSID_SampleGrabber), *nf = filter(g, &CLSID_NullRenderer);
            ISampleGrabber *sg; IMediaControl *mc; IMediaEvent *me; IMediaFilter *mf; IMediaSeeking *ms;
            IBaseFilter_QueryInterface(gf, &IID_ISampleGrabber, (void **)&sg);
            IGraphBuilder_QueryInterface(g, &IID_IMediaControl, (void **)&mc); IGraphBuilder_QueryInterface(g, &IID_IMediaEvent, (void **)&me);
            IGraphBuilder_QueryInterface(g, &IID_IMediaFilter, (void **)&mf); IGraphBuilder_QueryInterface(g, &IID_IMediaSeeking, (void **)&ms);
            AM_MEDIA_TYPE mt = { 0 }; mt.majortype = MEDIATYPE_Video; mt.subtype = MEDIASUBTYPE_RGB24;
            ISampleGrabber_SetMediaType(sg, &mt); ISampleGrabber_SetBufferSamples(sg, TRUE);
            IPin *gi = pin_of(gf, NULL, PINDIR_INPUT), *go = pin_of(gf, NULL, PINDIR_OUTPUT), *ni = pin_of(nf, NULL, PINDIR_INPUT);
            CHECK(IGraphBuilder_Connect(g, video, gi) == S_OK && IGraphBuilder_Connect(g, go, ni) == S_OK);
            IMediaFilter_SetSyncSource(mf, NULL);
            for (int run = 0; run < 2; run++) {   /* to the end of the file, then from 0.3 s to 0.6 s */
                LONGLONG a = 3000000, b = 6000000; LONG code = 0, size = 0; BYTE bits[16 * 16 * 3] = { 0 };
                if (run) CHECK(SUCCEEDED(IMediaSeeking_SetPositions(ms, &a, AM_SEEKING_AbsolutePositioning, &b, AM_SEEKING_AbsolutePositioning)));
                CHECK(SUCCEEDED(IMediaControl_Run(mc)) && IMediaEvent_WaitForCompletion(me, 5000, &code) == S_OK && code == EC_COMPLETE);
                CHECK(ISampleGrabber_GetCurrentBuffer(sg, &size, NULL) == S_OK && size == sizeof bits && ISampleGrabber_GetCurrentBuffer(sg, &size, (LONG *)bits) == S_OK);
                int n = wrong(k, run ? 5 : 9, bits, 24);
                CHECK_IN(n == 0, "%s, run %d: %d wrong pixels, the first %02x %02x %02x", kinds[k].name, run, n, bits[0], bits[1], bits[2]);
                IMediaControl_Stop(mc);
            }
            IPin_Release(gi); IPin_Release(go); IPin_Release(ni);
            ISampleGrabber_Release(sg); IMediaControl_Release(mc); IMediaEvent_Release(me); IMediaFilter_Release(mf); IMediaSeeking_Release(ms);
            IBaseFilter_Release(gf); IBaseFilter_Release(nf); IPin_Release(video);
        }
        IPin_Release(in); CHECK(IGraphBuilder_Release(g) == 0); DeleteFileW(path);
    }
    CoUninitialize();
}

/* a renderer's pin of the program */
static IPin peer; static IMemInputPin peer_mem; static IPin *drop; static LONG refs; static int early;
static HRESULT WINAPI pe_qi(IPin *t, REFIID r, void **o)
{
    (void)t; *o = IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPin) ? (void *)&peer : IsEqualIID(r, &IID_IMemInputPin) ? (void *)&peer_mem : NULL;
    if (!*o) return E_NOINTERFACE;
    refs++; return S_OK;
}
static ULONG WINAPI pe_addref(IPin *t)
{
    (void)t; IPin *d = drop; drop = NULL;
    if (d) { CHECK(IPin_Disconnect(d) == S_OK); early = !refs; }   /* the splitter's pin lets go of us while we count its new reference */
    return ++refs;
}
static ULONG WINAPI pe_release(IPin *t) { (void)t; return --refs; }
static HRESULT WINAPI pe_ok(IPin *t) { (void)t; return S_OK; }
static HRESULT WINAPI pe_receive(IPin *t, IPin *p, const AM_MEDIA_TYPE *m) { (void)t; (void)p; (void)m; return S_OK; }
static HRESULT WINAPI pe_dir(IPin *t, PIN_DIRECTION *d) { (void)t; *d = PINDIR_INPUT; return S_OK; }
static HRESULT WINAPI pe_types(IPin *t, IEnumMediaTypes **e) { (void)t; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI pe_no(IPin *t, void *a) { (void)t; (void)a; return E_NOTIMPL; }
static IPinVtbl peer_vtbl = { .QueryInterface = pe_qi, .AddRef = pe_addref, .Release = pe_release, .ReceiveConnection = pe_receive, .Disconnect = pe_ok,
    .QueryDirection = pe_dir, .EnumMediaTypes = pe_types, .QueryPinInfo = (void *)pe_no, .QueryId = (void *)pe_no, .ConnectedTo = (void *)pe_no, .QueryAccept = (void *)pe_no };
static HRESULT WINAPI pm_qi(IMemInputPin *t, REFIID r, void **o) { (void)t; return pe_qi(&peer, r, o); }
static ULONG WINAPI pm_addref(IMemInputPin *t) { (void)t; return ++refs; }
static ULONG WINAPI pm_release(IMemInputPin *t) { (void)t; return pe_release(&peer); }
static HRESULT WINAPI pm_alloc(IMemInputPin *t, IMemAllocator **a) { (void)t; *a = NULL; return E_NOTIMPL; }
static HRESULT WINAPI pm_notify(IMemInputPin *t, IMemAllocator *a, BOOL ro) { (void)t; (void)a; (void)ro; return S_OK; }
static HRESULT WINAPI pm_need(IMemInputPin *t, ALLOCATOR_PROPERTIES *p) { (void)t; (void)p; return E_NOTIMPL; }
static IMemInputPinVtbl peer_mem_vtbl = { .QueryInterface = pm_qi, .AddRef = pm_addref, .Release = pm_release, .GetAllocator = pm_alloc, .NotifyAllocator = pm_notify, .GetAllocatorRequirements = pm_need };
static void pin(void)
{
    CoInitialize(NULL);
    peer.lpVtbl = &peer_vtbl; peer_mem.lpVtbl = &peer_mem_vtbl; refs = 0;
    const WCHAR *path = avi(0); IPin *in, *video; IGraphBuilder *g = graph(path, &in, &video);
    if (video) {
        CHECK(IPin_Connect(video, &peer, NULL) == S_OK && refs > 0);
        drop = video;
        CHECK(IPin_Disconnect(in) == S_OK && !drop);
        CHECK(!early); CHECK(!refs);
        IPin_Release(video);
    }
    IPin_Release(in); IGraphBuilder_Release(g); DeleteFileW(path);
    CoUninitialize();
}

/* ------------------------------------------------------------------ memory of the program that goes away during the call */
static jmp_buf back; static volatile LONG armed; static DWORD armed_thread;
static LONG CALLBACK veh(EXCEPTION_POINTERS *e)
{
    if (!armed || GetCurrentThreadId() != armed_thread || e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    armed = 0; longjmp(back, 1);
}
static void *volatile taken; static volatile DWORD taken_size; static volatile LONG racing;
static DWORD WINAPI racer(void *u)
{
    (void)u; DWORD old;
    while (racing) { VirtualProtect(taken, taken_size, PAGE_NOACCESS, &old); for (volatile int i = 0; i < 40; i++) { } VirtualProtect(taken, taken_size, PAGE_READWRITE, &old); for (volatile int i = 0; i < 40; i++) { } }
    return 0;
}
static void gone(void)
{
    enum { W = 256, H = 256, INSIZE = W * H / 16 * 2, OUTSIZE = W * H * 4 };
    Driver drv = (Driver)(void *)GetProcAddress(LoadLibraryA("msvidc32.dll"), "DriverProc");
    CHECK(drv); if (!drv) return;
    DWORD_PTR id = drv(0, NULL, DRV_OPEN, 0, 0); void *h = AddVectoredExceptionHandler(1, veh);
    BYTE *mem = VirtualAlloc(NULL, 0x100000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    BYTE *data = mem, *bits = mem + 0x10000; Dib *in = (Dib *)(mem + 0x80000); BITMAPINFOHEADER *out = (BITMAPINFOHEADER *)(mem + 0x90000);
    const BITMAPINFOHEADER i8 = { sizeof i8, W, H, 1, 8, CRAM, INSIZE }, o32 = { sizeof o32, W, H, 1, 32, BI_RGB };
    in->h = i8; *out = o32; in->c[7] = four[2];
    for (int i = 0; i < INSIZE; i += 2) { data[i] = 7; data[i + 1] = 0x80; }
    ICDECOMPRESS d = { 0, &in->h, data, out, bits, 0 };
    LRESULT r = drv(id, NULL, ICM_DECOMPRESS, (LPARAM)&d, sizeof d);
    if (r == ICERR_UNSUPPORTED) { no_codec = 1; return; }
    CHECK(r == ICERR_OK && !memcmp(bits, four + 2, 3));
    const struct { void *p; DWORD n; } what[] = { { data, INSIZE }, { bits, OUTSIZE }, { in, sizeof *in }, { out, sizeof *out } };
    armed_thread = GetCurrentThreadId();
    for (int i = 0; i < 4; i++) {
        volatile int done = 0, left = 0; const ULONGLONG t0 = GetTickCount64();
        taken = what[i].p; taken_size = what[i].n; racing = 1;
        HANDLE t = CreateThread(NULL, 0, racer, NULL, 0, NULL);
        while (GetTickCount64() - t0 < 250) {
            if (setjmp(back)) { left++; continue; }
            armed = 1; r = drv(id, NULL, ICM_DECOMPRESS, (LPARAM)&d, sizeof d); armed = 0; done++;
            if (r != ICERR_OK && r != ICERR_BADPARAM && r != ICERR_BADFORMAT) { CHECK_IN(0, "%ld", (long)r); break; }
        }
        racing = 0; WaitForSingleObject(t, INFINITE); CloseHandle(t);
        printf("part %d: %d calls came back, %d with an access violation\n", i, done, left);
        memset(bits, 0, OUTSIZE);
        CHECK(drv(id, NULL, ICM_DECOMPRESS, (LPARAM)&d, sizeof d) == ICERR_OK && !memcmp(bits, four + 2, 3) && !memcmp(bits + OUTSIZE - 4, four + 2, 3));
    }
    RemoveVectoredExceptionHandler(h);
    drv(id, NULL, DRV_CLOSE, 0, 0); VirtualFree(mem, 0, MEM_RELEASE);
}

/* DrawDibDraw: a compressed picture and one of 32 bits */
static void gonedraw(void)
{
    enum { W = 256, H = 256 };
    BYTE *mem = VirtualAlloc(NULL, W * H * 4, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    Dib in = { { sizeof in.h, W, H, 1, 8, CRAM, W * H / 8 } }; const BITMAPINFOHEADER bi32 = { sizeof bi32, W, H, 1, 32, BI_RGB, W * H * 4 };
    for (int i = 0; i < W * H * 4; i += 2) { mem[i] = 7; mem[i + 1] = 0x80; }
    HIC ic = ICOpen(ICTYPE_VIDEO, CRAM, ICMODE_DECOMPRESS); if (!ic) { no_codec = 1; return; }
    ICClose(ic);
    HDRAWDIB dd = DrawDibOpen();
    for (int i = 0; i < 2; i++) {
        BITMAPINFOHEADER b = bi32, *bi = i ? &b : &in.h; int drawn = 0;
        taken = mem; taken_size = bi->biSizeImage; racing = 1;
        const ULONGLONG t0 = GetTickCount64();
        HANDLE t = CreateThread(NULL, 0, racer, NULL, 0, NULL);
        while (GetTickCount64() - t0 < 250) drawn += DrawDibDraw(dd, NULL, 0, 0, W, H, bi, mem, 0, 0, W, H, DDF_DONTDRAW);
        racing = 0; WaitForSingleObject(t, INFINITE); CloseHandle(t);
        printf("DrawDibDraw %d: %d pictures\n", i, drawn);
        CHECK(DrawDibDraw(dd, NULL, 0, 0, W, H, bi, mem, 0, 0, W, H, DDF_DONTDRAW));
    }
    DrawDibClose(dd); VirtualFree(mem, 0, MEM_RELEASE);
}

static HDRAWDIB held_dd;
static DWORD WINAPI draw(void *bi)   /* 64 x 64, all of the picture is there */
{
    static BYTE px[64 * 64 * 4];
    return DrawDibDraw(held_dd, NULL, 0, 0, 64, 64, bi, px, 0, 0, 64, 64, DDF_DONTDRAW);
}
static void held(void)
{
    ICInstall(ICTYPE_VIDEO, mmioFOURCC('O', 'N', 'L', '8'), (LPARAM)only8, NULL, ICINSTALL_FUNCTION);
    void *h = AddVectoredExceptionHandler(1, veh);
    BYTE *mem = VirtualAlloc(NULL, 0x2000, MEM_RESERVE, PAGE_NOACCESS); CHECK(VirtualAlloc(mem, 4096, MEM_COMMIT, PAGE_READWRITE));   /* YUY2 needs 8192 bytes */
    static Dib yuy2 = { { sizeof yuy2.h, 64, 64, 1, 16, mmioFOURCC('Y', 'U', 'Y', '2') } }, own = { { sizeof own.h, 64, 64, 1, 8, mmioFOURCC('O', 'N', 'L', '8') } };
    static BYTE px[64 * 64 * 4]; armed_thread = GetCurrentThreadId();
    static const char *const what[] = { "a YUY2 picture that is too short", "a codec that fails in ICM_DECOMPRESS", "a codec that fails in ICM_DECOMPRESS_BEGIN" };
    for (volatile int i = 0; i < 3; i++) {
        held_dd = DrawDibOpen(); bad_at = i == 1 ? ICM_DECOMPRESS : i == 2 ? ICM_DECOMPRESS_BEGIN : 0;
        if (!setjmp(back)) {
            armed = 1;
            BOOL r = i == 2 ? DrawDibBegin(held_dd, NULL, 64, 64, &own.h, 64, 64, 0) : DrawDibDraw(held_dd, NULL, 0, 0, 64, 64, i ? &own.h : &yuy2.h, i ? px : mem, 0, 0, 64, 64, DDF_DONTDRAW);
            armed = 0; CHECK_IN(!r && !i, "%s: no access violation", what[i]);
        }
        HANDLE t = CreateThread(NULL, 0, draw, i ? &own : &yuy2, 0, NULL); DWORD drawn = 0;
        CHECK_IN(WaitForSingleObject(t, 1000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &drawn) && drawn == TRUE, "%s: the next thread hangs or draws nothing (%lu)", what[i], drawn);
        CloseHandle(t);
        if (drawn == TRUE) DrawDibClose(held_dd);
    }
    /* the codec begins another picture with the same DrawDib: the header that is kept is that of the frame */
    call_back = held_dd = DrawDibOpen(); BITMAPINFOHEADER kept = { 0 };
    CHECK(draw(&own) == TRUE && !call_back);
    CHECK_IN(DrawDibGetBuffer(held_dd, &kept, sizeof kept, 0) && kept.biWidth == 64 && kept.biHeight == 64, "%ld x %ld", kept.biWidth, kept.biHeight);
    CHECK(draw(&own) == TRUE); DrawDibClose(held_dd);
    RemoveVectoredExceptionHandler(h); VirtualFree(mem, 0, MEM_RELEASE);
}

/* ------------------------------------------------------------------ msvproc.dll: Chromium loads it and makes the transform through DllGetClassObject */
static IMFMediaType *type(const GUID *sub)
{
    IMFMediaType *t = NULL; CHECK(MFCreateMediaType(&t) == S_OK);
    IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video); IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, sub);
    IMFMediaType_SetUINT64(t, &MF_MT_FRAME_SIZE, 64ull << 32 | 64); IMFMediaType_SetUINT64(t, &MF_MT_FRAME_RATE, 30ull << 32 | 1);
    IMFMediaType_SetUINT32(t, &MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    return t;
}
static void msvproc(void)
{
    HMODULE m = LoadLibraryW(L"msvproc.dll"); CHECK(m); if (!m) return;
    HRESULT (WINAPI *get)(REFCLSID, REFIID, void **) = (void *)GetProcAddress(m, "DllGetClassObject"), (WINAPI *activate)(void *, void **) = (void *)GetProcAddress(m, "DllGetActivationFactory");
    CHECK(get && activate && GetProcAddress(m, "DllCanUnloadNow")); if (!get || !activate) return;
    CoInitialize(NULL); CHECK(MFStartup(MF_VERSION, 0) == S_OK);
    IClassFactory *cf = (void *)1; IMFTransform *t = NULL;
    CHECK(get(&CLSID_NullRenderer, &IID_IClassFactory, (void **)&cf) == CLASS_E_CLASSNOTAVAILABLE && !cf);
    CHECK(FAILED(activate(NULL, (void **)&cf)) && !cf);
    CHECK(get(&CLSID_VideoProcessorMFT_, &IID_IClassFactory, (void **)&cf) == S_OK && cf); if (!cf) return;
    HRESULT hr = IClassFactory_CreateInstance(cf, NULL, &IID_IMFTransform, (void **)&t);
    IClassFactory_Release(cf);
    CHECK(hr == S_OK && t); if (!t) return;
    /* NV12 white on the left, black on the right -> 32 bits */
    IMFMediaType *a = type(&MFVideoFormat_NV12), *b = type(&MFVideoFormat_RGB32);
    CHECK(IMFTransform_SetInputType(t, 0, a, 0) == S_OK && IMFTransform_SetOutputType(t, 0, b, 0) == S_OK);
    IMFSample *si, *so; IMFMediaBuffer *bi, *bo; BYTE *p; DWORD n, status;
    CHECK(MFCreateSample(&si) == S_OK && MFCreateSample(&so) == S_OK && MFCreateMemoryBuffer(64 * 96, &bi) == S_OK && MFCreateMemoryBuffer(64 * 64 * 4, &bo) == S_OK);
    IMFMediaBuffer_Lock(bi, &p, NULL, NULL);
    for (int i = 0; i < 64 * 96; i++) p[i] = i >= 64 * 64 ? 128 : i % 64 < 32 ? 235 : 16;
    IMFMediaBuffer_Unlock(bi); IMFMediaBuffer_SetCurrentLength(bi, 64 * 96);
    IMFSample_AddBuffer(si, bi); IMFSample_AddBuffer(so, bo); IMFSample_SetSampleTime(si, 0); IMFSample_SetSampleDuration(si, 333333);
    MFT_OUTPUT_DATA_BUFFER o = { 0, so, 0, NULL };
    hr = IMFTransform_ProcessInput(t, 0, si, 0);
    if (hr == S_OK) hr = IMFTransform_ProcessOutput(t, 0, 1, &o, &status);
    CHECK_IN(hr == S_OK, "%#lx", (long)hr);
    CHECK(IMFMediaBuffer_Lock(bo, &p, NULL, &n) == S_OK && n == 64 * 64 * 4);
    const BYTE *l = p + 4 * (32 * 64 + 8), *r = p + 4 * (32 * 64 + 56);
    CHECK_IN(l[0] > 250 && l[1] > 250 && l[2] > 250 && r[0] < 5 && r[1] < 5 && r[2] < 5, "%02x %02x", l[1], r[1]);
    IMFMediaBuffer_Unlock(bo);
    IMFMediaBuffer_Release(bi); IMFMediaBuffer_Release(bo); IMFSample_Release(si); IMFSample_Release(so); IMFMediaType_Release(a); IMFMediaType_Release(b);
    CHECK(IMFTransform_Release(t) == 0); MFShutdown(); CoUninitialize();
}

int main(int argc, char **argv)
{
    static const struct { const char *name; void (*f)(void); } parts[] = {
        { "vfw", vfw }, { "drawdib8", drawdib8 }, { "drivers", drivers }, { "avifile", avifile }, { "dshow", dshow }, { "pin", pin }, { "gone", gone }, { "gonedraw", gonedraw }, { "held", held }, { "msvproc", msvproc } };
    setvbuf(stdout, NULL, _IONBF, 0);
    int ran = 0;
    for (int a = 1; a < argc; a++)
        for (size_t i = 0; i < sizeof parts / sizeof *parts; i++) if (!strcmp(argv[a], parts[i].name)) { parts[i].f(); ran++; }
    if (ran < argc - 1 || !ran) { printf("unknown part\n"); return 2; }
    if (fails) { printf("%d failures\n", fails); return 1; }
    if (no_codec) { printf("no codec: FFmpeg's libraries are not there\n"); return 0; }   /* (not OK: run_tests.sh skips it, or fails when there is one) */
    printf("TEST_VIDEO_CODECS_1440 OK\n");
    return 0;
}
