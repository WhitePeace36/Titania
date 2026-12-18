/* Windows Media Format SDK readers (src/wmvcore.cpp): the factories and stubs, IWMSyncReader(2),
 * IWMReader with IWMReaderAdvanced2 and its delivery thread, IWMProfile/IWMStreamConfig/IWMMediaProps,
 * IWMOutputMediaProps, IWMHeaderInfo3, the metadata editor and profile manager. Without arguments the
 * API without media (every arch); "wmvcore.exe media CLIP NOTMEDIA" reads a WMV2/WMA2 ASF clip made by
 * tests/run_tests.sh with ffmpeg (64x48, 10 fps, 2 s; top half red for 1 s then green, bottom half
 * blue; keyframes every 0.5 s; stereo 44.1 kHz sine; title and author tags): frame colours and row
 * order, sample times, seeking, selection, compressed samples, allocators, the asynchronous reader's
 * callback order, pacing, user clock, pause/resume and close from a callback. Expected values come
 * from Microsoft's documentation and Wine's wmvcore tests (Windows results). */
#define COBJMACROS
#define INITGUID
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <wmsdk.h>
#include <nserror.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_HR(e, want) do { HRESULT hr_ = (e); if (hr_ != (HRESULT)(want)) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #e, (unsigned long)hr_, (unsigned long)(want)); fails++; } } while (0)
static int fails;

#define WM_START_CURRENTPOSITION_ (~(QWORD)0)
#define ASF_E_BUFFERTOOSMALL_ ((HRESULT)0xC00D07D1)
#define ASF_E_NOTFOUND_ ((HRESULT)0xC00D07F0)
#define ASF_E_BADMEDIATYPE_ ((HRESULT)0xC00D0807)
DEFINE_GUID(MEDIATYPE_Video_, 0x73646976, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(MEDIATYPE_Audio_, 0x73647561, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(MEDIASUBTYPE_RGB24_, 0xe436eb7d, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(MEDIASUBTYPE_RGB32_, 0xe436eb7e, 0x524f, 0x11ce, 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70);
DEFINE_GUID(MEDIASUBTYPE_PCM_, 0x00000001, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(MEDIASUBTYPE_IEEE_FLOAT_, 0x00000003, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(MEDIASUBTYPE_WMV2_, 0x32564d57, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(MEDIASUBTYPE_WMA2_, 0x00000161, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(MEDIASUBTYPE_YUY2_, 0x32595559, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(FORMAT_VideoInfo_, 0x05589f80, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
DEFINE_GUID(FORMAT_WaveFormatEx_, 0x05589f81, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
typedef struct { RECT rcSource, rcTarget; DWORD dwBitRate, dwBitErrorRate; LONGLONG AvgTimePerFrame; BITMAPINFOHEADER bmiHeader; } VIH;

static HRESULT (WINAPI *pWMCreateSyncReader)(IUnknown *, DWORD, IWMSyncReader **);
static HRESULT (WINAPI *pWMCreateReader)(IUnknown *, DWORD, IWMReader **);
static HRESULT (WINAPI *pWMCreateProfileManager)(IWMProfileManager **);
static HRESULT (WINAPI *pWMCreateEditor)(IWMMetadataEditor **);
static HRESULT (WINAPI *pWMCreateWriter)(IUnknown *, IWMWriter **);
static HRESULT (WINAPI *pWMCheckURLExtension)(const WCHAR *);
static HRESULT (WINAPI *pWMCheckURLScheme)(const WCHAR *);
static HRESULT (WINAPI *pWMIsContentProtected)(const WCHAR *, BOOL *);

static WCHAR clip[MAX_PATH], notmedia[MAX_PATH];
/* the first video time: ffmpeg's ASF muxer starts the video after the audio encoder's delay (46 ms) */
static QWORD base;

/* ------------------------------------------------------------------ helpers */

static ULONG refcount(IUnknown *u) { IUnknown_AddRef(u); return IUnknown_Release(u); }

/* an output's media type in a static buffer */
static WM_MEDIA_TYPE *output_type(IWMSyncReader *r, DWORD o)
{
    static union { WM_MEDIA_TYPE mt; BYTE b[2048]; } buf;
    IWMOutputMediaProps *p = NULL;
    DWORD size = sizeof buf;
    memset(&buf, 0xcc, sizeof buf);
    if (FAILED(IWMSyncReader_GetOutputProps(r, o, &p))) return NULL;
    HRESULT hr = IWMOutputMediaProps_GetMediaType(p, &buf.mt, &size);
    IWMOutputMediaProps_Release(p);
    return SUCCEEDED(hr) ? &buf.mt : NULL;
}
/* sets an output type through the reader's own props object */
static HRESULT set_type(IWMSyncReader *r, DWORD o, WM_MEDIA_TYPE *mt)
{
    IWMOutputMediaProps *p;
    HRESULT hr = IWMSyncReader_GetOutputProps(r, o, &p);
    if (FAILED(hr)) return hr;
    hr = IWMOutputMediaProps_SetMediaType(p, mt);
    if (SUCCEEDED(hr)) hr = IWMSyncReader_SetOutputProps(r, o, p);
    IWMOutputMediaProps_Release(p);
    return hr;
}
static void video_mt(WM_MEDIA_TYPE *mt, VIH *v, const GUID *sub, WORD bits, DWORD fourcc, LONG w, LONG h)
{
    memset(mt, 0, sizeof *mt); memset(v, 0, sizeof *v);
    mt->majortype = MEDIATYPE_Video_; mt->subtype = *sub; mt->bFixedSizeSamples = TRUE;
    mt->formattype = FORMAT_VideoInfo_; mt->cbFormat = sizeof *v; mt->pbFormat = (BYTE *)v;
    SetRect(&v->rcSource, 0, 0, w, h < 0 ? -h : h); v->rcTarget = v->rcSource;
    v->bmiHeader.biSize = sizeof v->bmiHeader; v->bmiHeader.biWidth = w; v->bmiHeader.biHeight = h;
    v->bmiHeader.biPlanes = 1; v->bmiHeader.biBitCount = bits; v->bmiHeader.biCompression = fourcc;
}
static void audio_mt(WM_MEDIA_TYPE *mt, WAVEFORMATEX *w, const GUID *sub, WORD bits, WORD ch, DWORD rate)
{
    memset(mt, 0, sizeof *mt); memset(w, 0, sizeof *w);
    mt->majortype = MEDIATYPE_Audio_; mt->subtype = *sub; mt->bFixedSizeSamples = TRUE;
    mt->formattype = FORMAT_WaveFormatEx_; mt->cbFormat = sizeof *w; mt->pbFormat = (BYTE *)w;
    w->wFormatTag = sub->Data1 == 3 ? WAVE_FORMAT_IEEE_FLOAT : WAVE_FORMAT_PCM; w->nChannels = ch; w->nSamplesPerSec = rate;
    w->wBitsPerSample = bits; w->nBlockAlign = ch * bits / 8; w->nAvgBytesPerSec = rate * w->nBlockAlign;
}
/* the colour of a pixel (BGR) is near r,g,b */
static BOOL near_rgb(const BYTE *p, int r, int g, int b)
{
    return abs(p[2] - r) < 48 && abs(p[1] - g) < 48 && abs(p[0] - b) < 48;
}

/* an application INSSBuffer (allocator tests) */
typedef struct { INSSBuffer iface; LONG refs; DWORD len, max; BYTE data[]; } AppBuffer;
static const INSSBufferVtbl app_buffer_vtbl;
static LONG app_buffers;
static HRESULT WINAPI ab_qi(INSSBuffer *b, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_INSSBuffer)) { *out = b; INSSBuffer_AddRef(b); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ab_addref(INSSBuffer *b) { return InterlockedIncrement(&((AppBuffer *)b)->refs); }
#define GUARD 256   /* bytes after an application buffer that the reader must not touch */
static ULONG WINAPI ab_release(INSSBuffer *b)
{
    AppBuffer *a = (AppBuffer *)b;
    LONG r = InterlockedDecrement(&a->refs);
    if (!r) {
        for (int i = 0; i < GUARD; i++) if (a->data[a->max + i] != 0xa5) { CHECK(!"write past an application buffer"); break; }
        InterlockedDecrement(&app_buffers);
        free(b);
    }
    return r;
}
static HRESULT WINAPI ab_getlength(INSSBuffer *b, DWORD *l) { *l = ((AppBuffer *)b)->len; return S_OK; }
static HRESULT WINAPI ab_setlength(INSSBuffer *b, DWORD l) { if (l > ((AppBuffer *)b)->max) return E_INVALIDARG; ((AppBuffer *)b)->len = l; return S_OK; }
static HRESULT WINAPI ab_getmax(INSSBuffer *b, DWORD *l) { *l = ((AppBuffer *)b)->max; return S_OK; }
static HRESULT WINAPI ab_getbuffer(INSSBuffer *b, BYTE **p) { *p = ((AppBuffer *)b)->data; return S_OK; }
static HRESULT WINAPI ab_getbl(INSSBuffer *b, BYTE **p, DWORD *l) { *p = ((AppBuffer *)b)->data; *l = ((AppBuffer *)b)->len; return S_OK; }
static const INSSBufferVtbl app_buffer_vtbl = { ab_qi, ab_addref, ab_release, ab_getlength, ab_setlength, ab_getmax, ab_getbuffer, ab_getbl };
static INSSBuffer *new_app_buffer(DWORD size)
{
    AppBuffer *b = malloc(sizeof *b + size + GUARD);
    b->iface.lpVtbl = (INSSBufferVtbl *)&app_buffer_vtbl; b->refs = 1; b->len = 0; b->max = size;
    memset(b->data + size, 0xa5, GUARD);
    InterlockedIncrement(&app_buffers);
    return &b->iface;
}

/* IWMReaderAllocatorEx for the sync reader */
static struct {
    IWMReaderAllocatorEx iface; LONG refs; int out_calls, stream_calls; DWORD last_size, last_output, last_flags;
    QWORD last_time, last_dur;
    IWMSyncReader *switch_to_rgb32;   /* SetOutputProps(1, RGB32) from inside the allocator */
} alloc;
static HRESULT set_type(IWMSyncReader *r, DWORD o, WM_MEDIA_TYPE *mt);
static void video_mt(WM_MEDIA_TYPE *mt, VIH *v, const GUID *sub, WORD bits, DWORD fourcc, LONG w, LONG h);
static HRESULT WINAPI al_qi(IWMReaderAllocatorEx *a, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IWMReaderAllocatorEx)) { *out = a; IWMReaderAllocatorEx_AddRef(a); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI al_addref(IWMReaderAllocatorEx *a) { (void)a; return InterlockedIncrement(&alloc.refs); }
static ULONG WINAPI al_release(IWMReaderAllocatorEx *a) { (void)a; return InterlockedDecrement(&alloc.refs); }
static HRESULT WINAPI al_stream(IWMReaderAllocatorEx *a, WORD s, DWORD size, INSSBuffer **b, DWORD f, QWORD t, QWORD d, void *c)
{
    (void)a; (void)s; (void)f; (void)t; (void)d; (void)c;
    alloc.stream_calls++; alloc.last_size = size;
    *b = new_app_buffer(size);
    return S_OK;
}
static HRESULT WINAPI al_output(IWMReaderAllocatorEx *a, DWORD o, DWORD size, INSSBuffer **b, DWORD f, QWORD t, QWORD d, void *c)
{
    (void)a; (void)c;
    alloc.out_calls++; alloc.last_size = size; alloc.last_output = o;
    alloc.last_flags = f; alloc.last_time = t; alloc.last_dur = d;
    if (alloc.switch_to_rgb32) {
        WM_MEDIA_TYPE m; VIH v;
        video_mt(&m, &v, &MEDIASUBTYPE_RGB32_, 32, BI_RGB, 64, 48);
        CHECK_HR(set_type(alloc.switch_to_rgb32, 1, &m), S_OK);
        alloc.switch_to_rgb32 = NULL;
    }
    *b = new_app_buffer(size);
    return S_OK;
}
static IWMReaderAllocatorExVtbl alloc_vtbl = { al_qi, al_addref, al_release, al_stream, al_output };

/* an application IStream over a file, counting its references */
typedef struct { IStream iface; LONG refs; HANDLE file; BOOL pipe; } FileStream;
static HRESULT WINAPI fs_qi(IStream *s, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IStream) || IsEqualGUID(iid, &IID_ISequentialStream)) { *out = s; IStream_AddRef(s); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fs_addref(IStream *s) { return InterlockedIncrement(&((FileStream *)s)->refs); }
static ULONG WINAPI fs_release(IStream *s) { return InterlockedDecrement(&((FileStream *)s)->refs); }
static HRESULT WINAPI fs_read(IStream *s, void *buf, ULONG n, ULONG *got)
{
    DWORD g = 0;
    if (!ReadFile(((FileStream *)s)->file, buf, n, &g, NULL)) return E_FAIL;
    if (got) *got = g;
    return g == n ? S_OK : S_FALSE;
}
static HRESULT WINAPI fs_write(IStream *s, const void *b, ULONG n, ULONG *w) { (void)s; (void)b; (void)n; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI fs_seek(IStream *s, LARGE_INTEGER off, DWORD origin, ULARGE_INTEGER *pos)
{
    LARGE_INTEGER p, cur = { 0 };
    FileStream *fs = (FileStream *)s;
    if (fs->pipe) {   /* cannot seek: only "where am I" and a seek to where it is */
        SetFilePointerEx(fs->file, cur, &cur, FILE_CURRENT);
        if (!(origin == STREAM_SEEK_CUR && !off.QuadPart) && !(origin == STREAM_SEEK_SET && off.QuadPart == cur.QuadPart)) return STG_E_INVALIDFUNCTION;
    }
    if (!SetFilePointerEx(fs->file, off, &p, origin)) return E_FAIL;
    if (pos) pos->QuadPart = p.QuadPart;
    return S_OK;
}
static HRESULT WINAPI fs_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI fs_copyto(IStream *s, IStream *d, ULARGE_INTEGER n, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)n; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI fs_commit(IStream *s, DWORD f) { (void)s; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI fs_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI fs_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER n, DWORD t) { (void)s; (void)o; (void)n; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI fs_stat(IStream *s, STATSTG *st, DWORD f)
{
    (void)f;
    memset(st, 0, sizeof *st);
    st->type = STGTY_STREAM;
    return GetFileSizeEx(((FileStream *)s)->file, (LARGE_INTEGER *)&st->cbSize) ? S_OK : E_FAIL;
}
static HRESULT WINAPI fs_clone(IStream *s, IStream **o) { (void)s; *o = NULL; return E_NOTIMPL; }
static IStreamVtbl fs_vtbl = { fs_qi, fs_addref, fs_release, fs_read, fs_write, fs_seek, fs_setsize, fs_copyto, fs_commit, fs_revert, fs_lock, fs_lock, fs_stat, fs_clone };

/* ------------------------------------------------------------------ API without media */

static void test_api(void)
{
    IWMSyncReader *sync = NULL;
    IWMReader *reader = NULL;
    IUnknown *unk;
    DWORD count = 0xdeadbeef;
    BOOL b;

    /* Win11 26100: WMCreateSyncReader(..., NULL) raises STATUS_ACCESS_VIOLATION (pinned in wave_1193). */
    CHECK_HR(pWMCreateSyncReader(NULL, 0, &sync), S_OK);
    CHECK_HR(IWMSyncReader_QueryInterface(sync, &IID_IWMSyncReader2, (void **)&unk), S_OK); IUnknown_Release(unk);
    CHECK_HR(IWMSyncReader_QueryInterface(sync, &IID_IWMProfile3, (void **)&unk), S_OK); IUnknown_Release(unk);
    CHECK_HR(IWMSyncReader_QueryInterface(sync, &IID_IWMHeaderInfo3, (void **)&unk), S_OK); IUnknown_Release(unk);
    unk = (IUnknown *)0xdeadbeef;
    CHECK_HR(IWMSyncReader_QueryInterface(sync, &IID_IWMReader, (void **)&unk), E_NOINTERFACE);
    CHECK(!unk);
    /* before Open */
    CHECK_HR(IWMSyncReader_GetOutputCount(sync, &count), NS_E_INVALID_REQUEST);
    CHECK_HR(IWMSyncReader_Close(sync), NS_E_INVALID_REQUEST);
    {
        WMT_ATTR_DATATYPE type = WMT_TYPE_BOOL; DWORD v = 0; WORD size = 4;
        CHECK_HR(IWMSyncReader_GetOutputSetting(sync, 0, L"AllowInterlacedOutput", &type, (BYTE *)&v, &size), E_UNEXPECTED);
        INSSBuffer *s; QWORD t, d; DWORD f; WORD n;
        CHECK_HR(IWMSyncReader_GetNextSample(sync, 0, &s, &t, &d, &f, NULL, &n), NS_E_INVALID_REQUEST);
    }
    CHECK_HR(IWMSyncReader_Open(sync, NULL), E_INVALIDARG);
    CHECK_HR(IWMSyncReader_OpenStream(sync, NULL), E_INVALIDARG);
    CHECK(FAILED(IWMSyncReader_Open(sync, L"C:\\no\\such\\file.wmv")));
    CHECK_HR(IWMSyncReader_GetOutputCount(sync, &count), NS_E_INVALID_REQUEST);   /* a failed Open leaves it closed */
    CHECK_HR(IWMSyncReader_Release(sync), 0);

    CHECK_HR(pWMCreateReader(NULL, 0, NULL), E_POINTER);
    CHECK_HR(pWMCreateReader(NULL, 0, &reader), S_OK);
    CHECK_HR(IWMReader_QueryInterface(reader, &IID_IWMReaderAdvanced2, (void **)&unk), S_OK); IUnknown_Release(unk);
    CHECK_HR(IWMReader_QueryInterface(reader, &IID_IWMHeaderInfo, (void **)&unk), S_OK); IUnknown_Release(unk);
    CHECK_HR(IWMReader_QueryInterface(reader, &IID_IWMSyncReader, (void **)&unk), E_NOINTERFACE);
    /* Windows: Stop before Open is E_UNEXPECTED, Start NS_E_INVALID_REQUEST (Wine's tests) */
    CHECK_HR(IWMReader_Stop(reader), E_UNEXPECTED);
    CHECK_HR(IWMReader_Start(reader, 0, 0, 1.0f, NULL), NS_E_INVALID_REQUEST);
    CHECK_HR(IWMReader_Close(reader), NS_E_INVALID_REQUEST);
    CHECK_HR(IWMReader_Pause(reader), E_UNEXPECTED);
    CHECK_HR(IWMReader_Open(reader, L"x.wmv", NULL, NULL), E_INVALIDARG);
    {
        IWMReaderAdvanced2 *adv;
        IWMReader_QueryInterface(reader, &IID_IWMReaderAdvanced2, (void **)&adv);
        CHECK_HR(IWMReaderAdvanced2_DeliverTime(adv, 0), E_UNEXPECTED);
        CHECK_HR(IWMReaderAdvanced2_SetUserProvidedClock(adv, TRUE), S_OK);
        b = FALSE;
        CHECK_HR(IWMReaderAdvanced2_GetUserProvidedClock(adv, &b), S_OK);
        CHECK(b == TRUE);
        CHECK_HR(IWMReaderAdvanced2_DeliverTime(adv, 0), E_UNEXPECTED);   /* not open */
        CHECK_HR(IWMReaderAdvanced2_GetUserProvidedClock(adv, NULL), E_INVALIDARG);
        IWMReaderAdvanced2_Release(adv);
    }
    CHECK_HR(IWMReader_Release(reader), 0);

    /* profile manager: no system profiles, no profile creation (there is no writer) */
    {
        IWMProfileManager *pm = NULL;
        IWMProfileManager2 *pm2;
        IWMProfile *p = (IWMProfile *)0xdeadbeef;
        WMT_VERSION v = 0;
        CHECK_HR(pWMCreateProfileManager(NULL), E_INVALIDARG);
        CHECK_HR(pWMCreateProfileManager(&pm), S_OK);
        count = 0xdeadbeef;
        CHECK_HR(IWMProfileManager_GetSystemProfileCount(pm, &count), S_OK);
        CHECK(count == 0);
        CHECK_HR(IWMProfileManager_GetSystemProfileCount(pm, NULL), E_INVALIDARG);
        CHECK_HR(IWMProfileManager_CreateEmptyProfile(pm, WMT_VER_9_0, &p), E_NOTIMPL);
        CHECK(!p);
        CHECK_HR(IWMProfileManager_QueryInterface(pm, &IID_IWMProfileManager2, (void **)&pm2), S_OK);
        CHECK_HR(IWMProfileManager2_GetSystemProfileVersion(pm2, &v), S_OK);
        CHECK(v == WMT_VER_8_0);
        CHECK_HR(IWMProfileManager2_SetSystemProfileVersion(pm2, WMT_VER_7_0), S_OK);
        CHECK_HR(IWMProfileManager2_GetSystemProfileVersion(pm2, &v), S_OK);
        CHECK(v == WMT_VER_7_0);
        CHECK_HR(IWMProfileManager2_SetSystemProfileVersion(pm2, (WMT_VERSION)0x12345), E_INVALIDARG);
        IWMProfileManager2_Release(pm2);
        CHECK_HR(IWMProfileManager_Release(pm), 0);
    }
    /* editor before Open */
    {
        IWMMetadataEditor *ed = NULL;
        CHECK_HR(pWMCreateEditor(NULL), E_POINTER);
        CHECK_HR(pWMCreateEditor(&ed), S_OK);
        CHECK_HR(IWMMetadataEditor_Open(ed, NULL), E_INVALIDARG);
        CHECK_HR(IWMMetadataEditor_Close(ed), NS_E_INVALID_REQUEST);
        CHECK_HR(IWMMetadataEditor_Flush(ed), NS_E_INVALID_REQUEST);
        CHECK_HR(IWMMetadataEditor_Release(ed), 0);
    }
    /* writer */
    {
        IWMWriter *w = NULL;
        CHECK_HR(pWMCreateWriter(NULL, &w), S_OK);
        CHECK(w != NULL);
        if (w) CHECK_HR(IWMWriter_Release(w), 0);
        /* Win11 26100: WMCreateWriter(NULL, NULL) raises STATUS_ACCESS_VIOLATION (pinned in wave_1193). */
    }
    /* URL helpers (Windows results from Wine's tests) */
    CHECK_HR(pWMCheckURLExtension(NULL), E_INVALIDARG);
    CHECK_HR(pWMCheckURLExtension(L"test.mkv"), NS_E_INVALID_NAME);
    CHECK_HR(pWMCheckURLExtension(L"test.mp3"), S_OK);
    CHECK_HR(pWMCheckURLExtension(L"abcd://test/test.wmv"), S_OK);
    CHECK_HR(pWMCheckURLExtension(L"http://test/t.asf?alt=t.mkv"), S_OK);
    CHECK_HR(pWMCheckURLExtension(L"C:\\Movies\\INTRO.WMV"), S_OK);
    CHECK_HR(pWMCheckURLExtension(L"wmvfile"), S_OK);
    CHECK_HR(pWMCheckURLScheme(L"http"), S_OK);
    CHECK_HR(pWMCheckURLScheme(L"MMS"), S_OK);
    CHECK_HR(pWMCheckURLScheme(L"gopher"), NS_E_INVALID_NAME);
    CHECK_HR(pWMCheckURLScheme(NULL), NS_E_INVALID_NAME);
    CHECK_HR(pWMIsContentProtected(NULL, NULL), E_INVALIDARG);
    CHECK_HR(pWMIsContentProtected(NULL, &b), E_INVALIDARG);
    b = TRUE;
    CHECK_HR(pWMIsContentProtected(L"a.wmv", &b), S_FALSE);
    CHECK(!b);
}

/* ------------------------------------------------------------------ the synchronous reader */

static void check_attributes(IWMHeaderInfo *hi)
{
    WMT_ATTR_DATATYPE type = 0xdeadbeef;
    WORD stream = 0, size;
    QWORD dur = 0xdeadbeef;
    DWORD dw;
    WCHAR title[64];

    size = sizeof dur;
    CHECK_HR(IWMHeaderInfo_GetAttributeByName(hi, NULL, L"Duration", &type, (BYTE *)&dur, &size), E_INVALIDARG);
    CHECK(type == 0xdeadbeef && dur == 0xdeadbeef);
    CHECK_HR(IWMHeaderInfo_GetAttributeByName(hi, &stream, L"Duration", &type, (BYTE *)&dur, &size), S_OK);
    CHECK(type == WMT_TYPE_QWORD && size == 8 && stream == 0);
    CHECK(dur >= 19000000 && dur <= 21500000);
    /* too small: the size needed, nothing else touched */
    type = 0xdeadbeef; dur = 0xdeadbeef; size = 7;
    CHECK_HR(IWMHeaderInfo_GetAttributeByName(hi, &stream, L"Duration", &type, (BYTE *)&dur, &size), ASF_E_BUFFERTOOSMALL_);
    CHECK(size == 8 && type == 0xdeadbeef && dur == 0xdeadbeef);
    /* NULL value: the size and type */
    size = 0xdead;
    CHECK_HR(IWMHeaderInfo_GetAttributeByName(hi, &stream, L"Duration", &type, NULL, &size), S_OK);
    CHECK(size == 8 && type == WMT_TYPE_QWORD);
    /* stream attributes: none */
    stream = 1; size = 8; type = 0xdeadbeef;
    CHECK_HR(IWMHeaderInfo_GetAttributeByName(hi, &stream, L"Duration", &type, (BYTE *)&dur, &size), ASF_E_NOTFOUND_);
    CHECK(stream == 1 && type == 0xdeadbeef);
    stream = 0; size = 4;
    CHECK_HR(IWMHeaderInfo_GetAttributeByName(hi, &stream, L"WM/VideoFrameRate", &type, (BYTE *)&dw, &size), ASF_E_NOTFOUND_);
    dw = 0xdeadbeef; size = 4;
    CHECK_HR(IWMHeaderInfo_GetAttributeByName(hi, &stream, L"Seekable", &type, (BYTE *)&dw, &size), S_OK);
    CHECK(type == WMT_TYPE_BOOL && dw == TRUE && size == 4);
    dw = 0xdeadbeef; size = 4;
    CHECK_HR(IWMHeaderInfo_GetAttributeByName(hi, &stream, L"HasVideo", &type, (BYTE *)&dw, &size), S_OK);
    CHECK(dw == TRUE);
    size = sizeof title;
    CHECK_HR(IWMHeaderInfo_GetAttributeByName(hi, &stream, L"Title", &type, (BYTE *)title, &size), S_OK);
    CHECK(type == WMT_TYPE_STRING && size == sizeof(L"Titania test") && !wcscmp(title, L"Titania test"));
    size = sizeof title;
    CHECK_HR(IWMHeaderInfo_GetAttributeByName(hi, &stream, L"Author", &type, (BYTE *)title, &size), S_OK);
    CHECK(!wcscmp(title, L"Tester"));
    size = sizeof title;
    CHECK_HR(IWMHeaderInfo_GetAttributeByName(hi, &stream, L"Copyright", &type, (BYTE *)title, &size), S_OK);
    CHECK(size == 2 && !title[0]);   /* the content description is always there */
    {
        WORD n = 0, i, nlen;
        CHECK_HR(IWMHeaderInfo_GetAttributeCount(hi, 0, &n), S_OK);
        CHECK(n >= 10);
        BOOL seen = FALSE;
        for (i = 0; i < n; i++) {
            WCHAR name[64]; nlen = 64; size = sizeof title; stream = 0;
            CHECK_HR(IWMHeaderInfo_GetAttributeByIndex(hi, i, &stream, name, &nlen, &type, (BYTE *)title, &size), S_OK);
            if (!wcscmp(name, L"Title")) seen = !wcscmp(title, L"Titania test");
        }
        CHECK(seen);
        stream = 0; nlen = 64;
        CHECK_HR(IWMHeaderInfo_GetAttributeByIndex(hi, n, &stream, title, &nlen, &type, NULL, &size), E_INVALIDARG);
        nlen = 1; stream = 0;
        CHECK_HR(IWMHeaderInfo_GetAttributeByIndex(hi, 0, &stream, title, &nlen, &type, NULL, &size), ASF_E_BUFFERTOOSMALL_);
        CHECK(nlen == sizeof("Duration"));
    }
    {
        IWMHeaderInfo3 *h3;
        WORD idx[4], n = 4, lang = 0;
        DWORD dlen = 8;
        CHECK_HR(IWMHeaderInfo_QueryInterface(hi, &IID_IWMHeaderInfo3, (void **)&h3), S_OK);
        CHECK_HR(IWMHeaderInfo3_GetAttributeIndices(h3, 0, L"Duration", &lang, idx, &n), S_OK);
        CHECK(n == 1);
        WCHAR name[32]; WORD nlen = 32;
        dur = 0;
        CHECK_HR(IWMHeaderInfo3_GetAttributeByIndexEx(h3, 0, idx[0], name, &nlen, &type, &lang, (BYTE *)&dur, &dlen), S_OK);
        CHECK(!wcscmp(name, L"Duration") && dlen == 8 && dur >= 19000000);
        n = 4;
        CHECK_HR(IWMHeaderInfo3_GetAttributeIndices(h3, 0, L"NoSuchAttribute", &lang, idx, &n), ASF_E_NOTFOUND_);
        CHECK(n == 0);
        DWORD codecs = 0;
        CHECK_HR(IWMHeaderInfo3_GetCodecInfoCount(h3, &codecs), S_OK);
        CHECK(codecs == 2);
        WCHAR cname[64], cdesc[64]; WORD cnl = 64, cdl = 64, il = 4; WMT_CODEC_INFO_TYPE ct; BYTE info[4];
        CHECK_HR(IWMHeaderInfo3_GetCodecInfo(h3, 0, &cnl, cname, &cdl, cdesc, &ct, &il, info), S_OK);
        CHECK(ct == WMT_CODECINFO_VIDEO && il == 4 && !memcmp(info, "WMV2", 4));
        CHECK_HR(IWMHeaderInfo3_GetCodecInfo(h3, 2, &cnl, cname, &cdl, cdesc, &ct, &il, info), E_INVALIDARG);
        IWMHeaderInfo3_Release(h3);
    }
}

static void test_profile(IWMProfile *p)
{
    IWMStreamConfig *c, *c2;
    IWMMediaProps *mp;
    DWORD n = 0, size;
    WORD num;
    GUID major;
    union { WM_MEDIA_TYPE mt; BYTE b[1024]; } buf;

    CHECK_HR(IWMProfile_GetStreamCount(p, NULL), E_INVALIDARG);
    CHECK_HR(IWMProfile_GetStreamCount(p, &n), S_OK);
    CHECK(n == 2);
    CHECK_HR(IWMProfile_GetStream(p, 0, &c), S_OK);
    CHECK_HR(IWMProfile_GetStream(p, 0, &c2), S_OK);
    CHECK(c != c2);   /* a new object each time */
    CHECK_HR(IWMStreamConfig_Release(c2), 0);
    CHECK_HR(IWMStreamConfig_GetStreamNumber(c, &num), S_OK);
    CHECK(num == 1);
    CHECK_HR(IWMStreamConfig_GetStreamType(c, &major), S_OK);
    CHECK(IsEqualGUID(&major, &MEDIATYPE_Video_));
    CHECK_HR(IWMStreamConfig_QueryInterface(c, &IID_IWMMediaProps, (void **)&mp), S_OK);
    size = 0xdeadbeef;
    CHECK_HR(IWMMediaProps_GetMediaType(mp, NULL, &size), S_OK);
    CHECK(size >= sizeof(WM_MEDIA_TYPE) + sizeof(VIH));
    DWORD small = size - 1;
    CHECK_HR(IWMMediaProps_GetMediaType(mp, &buf.mt, &small), ASF_E_BUFFERTOOSMALL_);
    CHECK(small == size);
    small = sizeof buf;
    CHECK_HR(IWMMediaProps_GetMediaType(mp, &buf.mt, &small), S_OK);
    CHECK(small == size && size == sizeof(WM_MEDIA_TYPE) + buf.mt.cbFormat);
    CHECK(IsEqualGUID(&buf.mt.subtype, &MEDIASUBTYPE_WMV2_) && IsEqualGUID(&buf.mt.formattype, &FORMAT_VideoInfo_));
    CHECK(buf.mt.bTemporalCompression && buf.mt.pbFormat == (BYTE *)(&buf.mt + 1));
    {
        VIH *v = (VIH *)buf.mt.pbFormat;
        CHECK(v->bmiHeader.biWidth == 64 && v->bmiHeader.biHeight == 48 && v->bmiHeader.biCompression == MAKEFOURCC('W','M','V','2'));
    }
    IWMMediaProps_Release(mp);
    CHECK_HR(IWMStreamConfig_Release(c), 0);
    CHECK_HR(IWMProfile_GetStreamByNumber(p, 2, &c), S_OK);
    CHECK_HR(IWMStreamConfig_QueryInterface(c, &IID_IWMMediaProps, (void **)&mp), S_OK);
    size = sizeof buf;
    CHECK_HR(IWMMediaProps_GetMediaType(mp, &buf.mt, &size), S_OK);
    CHECK(IsEqualGUID(&buf.mt.majortype, &MEDIATYPE_Audio_) && IsEqualGUID(&buf.mt.subtype, &MEDIASUBTYPE_WMA2_));
    CHECK(((WAVEFORMATEX *)buf.mt.pbFormat)->nChannels == 2 && ((WAVEFORMATEX *)buf.mt.pbFormat)->nSamplesPerSec == 44100);
    IWMMediaProps_Release(mp);
    IWMStreamConfig_Release(c);
    c = (IWMStreamConfig *)0xdeadbeef;
    CHECK_HR(IWMProfile_GetStream(p, 2, &c), E_INVALIDARG);
    CHECK_HR(IWMProfile_GetStreamByNumber(p, 0, &c), NS_E_NO_STREAM);
    CHECK_HR(IWMProfile_GetStreamByNumber(p, 3, &c), NS_E_NO_STREAM);
}

static void test_outputs(IWMSyncReader *r)
{
    WM_MEDIA_TYPE *mt, m;
    VIH v;
    WAVEFORMATEX w;
    IWMOutputMediaProps *p, *p2;
    DWORD n = 0, o = 0xdeadbeef;
    WORD s = 0xdead;
    GUID major;

    CHECK_HR(IWMSyncReader_GetOutputCount(r, &n), S_OK);
    CHECK(n == 2);
    CHECK_HR(IWMSyncReader_GetOutputCount(r, NULL), E_INVALIDARG);
    /* Windows numbers the audio output first (Wine's tests) */
    CHECK_HR(IWMSyncReader_GetOutputNumberForStream(r, 1, &o), S_OK);
    CHECK(o == 1);
    CHECK_HR(IWMSyncReader_GetStreamNumberForOutput(r, 0, &s), S_OK);
    CHECK(s == 2);
    CHECK_HR(IWMSyncReader_GetOutputNumberForStream(r, 3, &o), E_INVALIDARG);
    CHECK_HR(IWMSyncReader_GetStreamNumberForOutput(r, 2, &s), E_INVALIDARG);

    /* defaults: RGB24 bottom-up video, 16-bit PCM audio at the stream's rate and channels */
    mt = output_type(r, 1);
    CHECK(mt && IsEqualGUID(&mt->subtype, &MEDIASUBTYPE_RGB24_) && IsEqualGUID(&mt->formattype, &FORMAT_VideoInfo_));
    if (mt) {
        VIH *vi = (VIH *)mt->pbFormat;
        CHECK(mt->bFixedSizeSamples && !mt->bTemporalCompression && !mt->pUnk && mt->lSampleSize == 64 * 48 * 3);
        CHECK(vi->bmiHeader.biWidth == 64 && vi->bmiHeader.biHeight == 48 && vi->bmiHeader.biBitCount == 24 && vi->bmiHeader.biCompression == BI_RGB);
        CHECK(vi->rcTarget.right == 64 && vi->rcTarget.bottom == 48 && !vi->dwBitRate);
    }
    mt = output_type(r, 0);
    CHECK(mt && IsEqualGUID(&mt->subtype, &MEDIASUBTYPE_PCM_) && IsEqualGUID(&mt->formattype, &FORMAT_WaveFormatEx_));
    if (mt) {
        WAVEFORMATEX *wf = (WAVEFORMATEX *)mt->pbFormat;
        CHECK(wf->wFormatTag == WAVE_FORMAT_PCM && wf->nChannels == 2 && wf->nSamplesPerSec == 44100 && wf->wBitsPerSample == 16);
    }
    CHECK_HR(IWMSyncReader_GetOutputProps(r, 2, &p), E_INVALIDARG);
    CHECK_HR(IWMSyncReader_GetOutputProps(r, 0, NULL), E_POINTER);
    CHECK_HR(IWMSyncReader_GetOutputProps(r, 0, &p), S_OK);
    CHECK_HR(IWMSyncReader_GetOutputProps(r, 0, &p2), S_OK);
    CHECK(p != p2);
    IWMOutputMediaProps_Release(p2);
    CHECK_HR(IWMOutputMediaProps_GetType(p, &major), S_OK);
    CHECK(IsEqualGUID(&major, &MEDIATYPE_Audio_));
    CHECK_HR(IWMOutputMediaProps_SetMediaType(p, NULL), E_POINTER);
    memset(&m, 0, sizeof m);
    CHECK_HR(IWMOutputMediaProps_SetMediaType(p, &m), E_FAIL);   /* another major type */
    /* the wrong kind of type for an output (Windows results) */
    CHECK_HR(IWMSyncReader_SetOutputProps(r, 1, p), NS_E_INCOMPATIBLE_FORMAT);
    CHECK_HR(IWMSyncReader_SetOutputProps(r, 2, p), E_INVALIDARG);
    CHECK_HR(IWMSyncReader_SetOutputProps(r, 0, NULL), E_INVALIDARG);
    IWMOutputMediaProps_Release(p);
    CHECK_HR(IWMSyncReader_GetOutputProps(r, 1, &p), S_OK);
    CHECK_HR(IWMSyncReader_SetOutputProps(r, 0, p), ASF_E_BADMEDIATYPE_);
    IWMOutputMediaProps_Release(p);
    /* no up-mixing, no scaling */
    audio_mt(&m, &w, &MEDIASUBTYPE_IEEE_FLOAT_, 32, 4, 44100);
    CHECK_HR(set_type(r, 0, &m), NS_E_AUDIO_CODEC_NOT_INSTALLED);
    audio_mt(&m, &w, &MEDIASUBTYPE_PCM_, 24, 2, 44100);
    CHECK_HR(set_type(r, 0, &m), NS_E_AUDIO_CODEC_NOT_INSTALLED);
    video_mt(&m, &v, &MEDIASUBTYPE_RGB32_, 32, BI_RGB, 84, 68);
    CHECK_HR(set_type(r, 1, &m), NS_E_INVALID_OUTPUT_FORMAT);
    m.formattype = FORMAT_WaveFormatEx_;
    v.bmiHeader.biWidth = 64; v.bmiHeader.biHeight = 48;
    CHECK_HR(set_type(r, 1, &m), NS_E_INVALID_OUTPUT_FORMAT);
    /* a height of INT_MIN (review: abs(INT_MIN) is undefined) */
    video_mt(&m, &v, &MEDIASUBTYPE_RGB32_, 32, BI_RGB, 64, (LONG)0x80000000);
    CHECK_HR(set_type(r, 1, &m), NS_E_INVALID_OUTPUT_FORMAT);
    mt = output_type(r, 1);
    CHECK(mt && IsEqualGUID(&mt->subtype, &MEDIASUBTYPE_RGB24_));   /* failures keep the type */

    /* formats */
    CHECK_HR(IWMSyncReader_GetOutputFormatCount(r, 1, &n), S_OK);
    CHECK(n >= 6);
    {
        DWORD i; BOOL yuy2 = FALSE;
        for (i = 0; i < n; i++) {
            union { WM_MEDIA_TYPE mt; BYTE b[1024]; } buf;
            DWORD size = sizeof buf;
            CHECK_HR(IWMSyncReader_GetOutputFormat(r, 1, i, &p), S_OK);
            CHECK_HR(IWMOutputMediaProps_GetMediaType(p, &buf.mt, &size), S_OK);
            CHECK(IsEqualGUID(&buf.mt.majortype, &MEDIATYPE_Video_) && buf.mt.bFixedSizeSamples);
            if (IsEqualGUID(&buf.mt.subtype, &MEDIASUBTYPE_YUY2_)) { yuy2 = TRUE; CHECK(buf.mt.lSampleSize == 64 * 48 * 2); }
            CHECK_HR(IWMSyncReader_SetOutputProps(r, 1, p), S_OK);   /* each listed format is accepted */
            IWMOutputMediaProps_Release(p);
        }
        CHECK(yuy2);
    }
    p = (IWMOutputMediaProps *)0xdeadbeef;
    CHECK_HR(IWMSyncReader_GetOutputFormat(r, 1, n, &p), NS_E_INVALID_OUTPUT_FORMAT);
    CHECK_HR(IWMSyncReader_GetOutputFormat(r, 2, 0, &p), E_INVALIDARG);
    CHECK(p == (IWMOutputMediaProps *)0xdeadbeef);
    n = 0xdeadbeef;
    CHECK_HR(IWMSyncReader_GetOutputFormatCount(r, 2, &n), E_INVALIDARG);
    CHECK(n == 0xdeadbeef);
    CHECK_HR(IWMSyncReader_GetOutputFormatCount(r, 0, &n), S_OK);
    CHECK(n >= 1);
    video_mt(&m, &v, &MEDIASUBTYPE_RGB24_, 24, BI_RGB, 64, 48);
    CHECK_HR(set_type(r, 1, &m), S_OK);

    /* max sizes */
    CHECK_HR(IWMSyncReader_GetMaxOutputSampleSize(r, 1, &n), S_OK);
    CHECK(n == 64 * 48 * 3);
    CHECK_HR(IWMSyncReader_GetMaxOutputSampleSize(r, 2, &n), E_INVALIDARG);
    CHECK_HR(IWMSyncReader_GetMaxStreamSampleSize(r, 1, &n), S_OK);
    CHECK(n > 0);
    CHECK_HR(IWMSyncReader_GetMaxStreamSampleSize(r, 0, &n), E_INVALIDARG);
}

static void test_settings(IWMSyncReader *r)
{
    WMT_ATTR_DATATYPE type;
    DWORD v;
    WORD size;
    /* Windows results (Wine's tests): output 0 is audio, 1 video */
    v = 0; size = 4;
    CHECK_HR(IWMSyncReader_GetOutputSetting(r, 1, L"SoftwareScaling", &type, (BYTE *)&v, &size), S_OK);
    CHECK(type == WMT_TYPE_BOOL && v == 1 && size == 4);
    size = 4;
    CHECK_HR(IWMSyncReader_GetOutputSetting(r, 0, L"SoftwareScaling", &type, (BYTE *)&v, &size), E_INVALIDARG);
    v = 0; size = 4;
    CHECK_HR(IWMSyncReader_GetOutputSetting(r, 0, L"SpeakerConfig", &type, (BYTE *)&v, &size), S_OK);
    CHECK(type == WMT_TYPE_DWORD && v == 0xFFFFFFFF);
    size = 4;
    CHECK_HR(IWMSyncReader_GetOutputSetting(r, 0, L"DedicatedDeliveryThread", &type, (BYTE *)&v, &size), NS_E_INVALID_REQUEST);
    CHECK_HR(IWMSyncReader_GetOutputSetting(r, 0, L"NoSuchSetting", &type, (BYTE *)&v, &size), E_INVALIDARG);
    CHECK_HR(IWMSyncReader_GetOutputSetting(r, 2, L"EarlyDataDelivery", &type, (BYTE *)&v, &size), E_INVALIDARG);
    v = 1000;
    CHECK_HR(IWMSyncReader_SetOutputSetting(r, 1, L"EarlyDataDelivery", WMT_TYPE_DWORD, (BYTE *)&v, 4), S_OK);
    v = 0; size = 4;
    CHECK_HR(IWMSyncReader_GetOutputSetting(r, 1, L"EarlyDataDelivery", &type, (BYTE *)&v, &size), S_OK);
    CHECK(v == 1000);
    CHECK_HR(IWMSyncReader_SetOutputSetting(r, 1, L"EarlyDataDelivery", WMT_TYPE_BOOL, (BYTE *)&v, 4), E_INVALIDARG);
    CHECK_HR(IWMSyncReader_SetOutputSetting(r, 1, L"JustInTimeDecode", WMT_TYPE_BOOL, (BYTE *)&v, 4), NS_E_INVALID_REQUEST);
    size = 2;
    CHECK_HR(IWMSyncReader_GetOutputSetting(r, 1, L"EarlyDataDelivery", &type, (BYTE *)&v, &size), ASF_E_BUFFERTOOSMALL_);
    CHECK(size == 4);
}

/* reads stream 1 to its end: frame times, colours and row order */
static void test_video_frames(IWMSyncReader *r)
{
    INSSBuffer *s;
    QWORD t, d;
    DWORD f, o = 0xdeadbeef, len, max;
    WORD sn = 0;
    BYTE *data, *data2;
    int frames = 0;
    QWORD last = 0;

    CHECK_HR(IWMSyncReader_GetNextSample(r, 1, &s, &t, &d, &f, &o, &sn), S_OK);
    base = t;
    CHECK(t < 1000000 && d == 10000 && f == (WM_SF_CLEANPOINT | WM_SF_DISCONTINUITY) && o == 1 && sn == 1);
    CHECK_HR(INSSBuffer_GetBufferAndLength(s, &data, &len), S_OK);
    CHECK_HR(INSSBuffer_GetBuffer(s, &data2), S_OK);
    CHECK(data == data2 && len == 64 * 48 * 3);
    CHECK_HR(INSSBuffer_GetMaxLength(s, &max), S_OK);
    CHECK(len <= max);
    CHECK_HR(INSSBuffer_SetLength(s, max + 1), E_INVALIDARG);
    CHECK_HR(INSSBuffer_SetLength(s, max - 1), S_OK);
    CHECK_HR(INSSBuffer_GetLength(s, &len), S_OK);
    CHECK(len == max - 1);
    /* bottom-up: the first row in memory is the bottom of the picture (blue), the last the top (red) */
    CHECK(near_rgb(data + 2 * 64 * 3, 0, 0, 255));
    CHECK(near_rgb(data + 45 * 64 * 3, 255, 0, 0));
    CHECK_HR(INSSBuffer_Release(s), 0);
    frames = 1;
    for (;;) {
        f = 0;
        HRESULT hr = IWMSyncReader_GetNextSample(r, 1, &s, &t, &d, &f, NULL, NULL);
        if (hr == NS_E_NO_MORE_SAMPLES) break;
        CHECK_HR(hr, S_OK);
        if (FAILED(hr)) break;
        CHECK(t > last && f == WM_SF_CLEANPOINT);
        last = t;
        INSSBuffer_GetBufferAndLength(s, &data, &len);
        if (t >= base + 10000000) CHECK(near_rgb(data + 45 * 64 * 3, 0, 128, 0));   /* green after 1 s */
        else CHECK(near_rgb(data + 45 * 64 * 3, 255, 0, 0));
        INSSBuffer_Release(s);
        frames++;
    }
    CHECK(frames >= 19 && frames <= 21);
    /* at the end: outputs untouched, the stream number set */
    t = d = 0xdeadbeef; f = o = 0xdeadbeef; sn = 0;
    CHECK_HR(IWMSyncReader_GetNextSample(r, 1, &s, &t, &d, &f, &o, &sn), NS_E_NO_MORE_SAMPLES);
    CHECK(t == 0xdeadbeef && d == 0xdeadbeef && f == 0xdeadbeef && o == 0xdeadbeef && sn == 1);
}

static void test_seek_and_order(IWMSyncReader *r)
{
    INSSBuffer *s;
    QWORD t, d, last = 0;
    DWORD f, o, len, audio_bytes = 0;
    WORD sn = 0xbeef;
    BYTE *data;
    WM_MEDIA_TYPE m;
    VIH v;
    WAVEFORMATEX w;
    int i, video = 0;

    /* SetRange: the first frame is the one at the start time, decoded from the key frame before it */
    CHECK_HR(IWMSyncReader_SetRange(r, base + 15000000, 0), S_OK);
    CHECK_HR(IWMSyncReader_GetNextSample(r, 1, &s, &t, &d, &f, NULL, &sn), S_OK);
    CHECK(t == base + 15000000 && (f & WM_SF_DISCONTINUITY));
    INSSBuffer_GetBufferAndLength(s, &data, &len);
    CHECK(near_rgb(data + 45 * 64 * 3, 0, 128, 0));
    INSSBuffer_Release(s);
    /* a duration ends the range */
    CHECK_HR(IWMSyncReader_SetRange(r, base + 5000000, 3000000), S_OK);
    for (i = 0; IWMSyncReader_GetNextSample(r, 1, &s, &t, &d, &f, NULL, &sn) == S_OK; i++) {
        CHECK(t >= base + 5000000 && t < base + 8000000);
        INSSBuffer_Release(s);
    }
    CHECK(i == 3);
    CHECK_HR(IWMSyncReader_SetRange(r, 0, -1), E_INVALIDARG);
    /* by frame: frames count from 1 */
    CHECK_HR(IWMSyncReader_SetRangeByFrame(r, 1, 11, 5), S_OK);
    for (i = 0; IWMSyncReader_GetNextSample(r, 1, &s, &t, &d, &f, NULL, &sn) == S_OK; i++) {
        if (!i) CHECK(t == base + 10000000);
        INSSBuffer_Release(s);
    }
    CHECK(i == 5);
    CHECK_HR(IWMSyncReader_SetRangeByFrame(r, 2, 1, 0), E_INVALIDARG);   /* an audio stream */
    CHECK_HR(IWMSyncReader_SetRangeByFrame(r, 1, 0, 0), E_INVALIDARG);
    /* overflowing frame numbers and counts (review fix: the time math overflowed) */
    CHECK_HR(IWMSyncReader_SetRangeByFrame(r, 1, ~(QWORD)0 / 2, 0), E_INVALIDARG);
    CHECK_HR(IWMSyncReader_SetRangeByFrame(r, 1, 11, 0x7fffffffffffffffLL), S_OK);
    for (i = 0; IWMSyncReader_GetNextSample(r, 1, &s, &t, &d, &f, NULL, &sn) == S_OK; i++) INSSBuffer_Release(s);
    CHECK(i == 10);   /* to the end */
    CHECK_HR(IWMSyncReader_SetRange(r, base + 15000000, 0x7fffffffffffffffLL), S_OK);
    for (i = 0; IWMSyncReader_GetNextSample(r, 1, &s, &t, &d, &f, NULL, &sn) == S_OK; i++) INSSBuffer_Release(s);
    CHECK(i == 5);
    {
        IWMSyncReader2 *r2; QWORD start = 0;
        IWMSyncReader_QueryInterface(r, &IID_IWMSyncReader2, (void **)&r2);
        CHECK_HR(IWMSyncReader2_SetRangeByFrameEx(r2, 1, 6, 0, &start), S_OK);
        CHECK(start == base + 5000000);
        IWMSyncReader2_Release(r2);
    }

    /* top-down RGB32: the first row in memory is the top */
    video_mt(&m, &v, &MEDIASUBTYPE_RGB32_, 32, BI_RGB, 64, -48);
    CHECK_HR(set_type(r, 1, &m), S_OK);
    /* 8-bit mono 11025 Hz audio (Windows accepts it) */
    audio_mt(&m, &w, &MEDIASUBTYPE_PCM_, 8, 1, 11025);
    m.cbFormat = 16;   /* a PCMWAVEFORMAT is enough (review fix: 18 bytes were required) */
    CHECK_HR(set_type(r, 0, &m), S_OK);
    m.cbFormat = 14;
    CHECK_HR(set_type(r, 0, &m), NS_E_INVALID_OUTPUT_FORMAT);
    CHECK_HR(IWMSyncReader_SetRange(r, 0, 0), S_OK);
    /* stream 0 needs somewhere to say what it returned */
    CHECK_HR(IWMSyncReader_GetNextSample(r, 0, &s, &t, &d, &f, NULL, NULL), E_INVALIDARG);
    CHECK_HR(IWMSyncReader_GetNextSample(r, 0, NULL, &t, &d, &f, NULL, &sn), E_INVALIDARG);
    for (;;) {
        o = 0xdeadbeef;
        HRESULT hr = IWMSyncReader_GetNextSample(r, 0, &s, &t, &d, &f, &o, &sn);
        if (hr == NS_E_NO_MORE_SAMPLES) break;
        CHECK_HR(hr, S_OK);
        if (FAILED(hr)) break;
        /* in time order across the streams */
        CHECK(t + 1500000 >= last);
        if (t > last) last = t;
        INSSBuffer_GetBufferAndLength(s, &data, &len);
        if (sn == 1) {
            CHECK(o == 1 && len == 64 * 48 * 4);
            BOOL green = t >= base + 10000000;
            CHECK(near_rgb(data + 2 * 64 * 4, green ? 0 : 255, green ? 128 : 0, 0));
            CHECK(near_rgb(data + 45 * 64 * 4, 0, 0, 255));
            video++;
        } else {
            CHECK(sn == 2 && o == 0);
            audio_bytes += len;
        }
        INSSBuffer_Release(s);
    }
    CHECK(sn == 2 || sn == 1);
    CHECK(video >= 19 && video <= 21);
    CHECK(audio_bytes >= 11025 * 19 / 10 && audio_bytes <= 11025 * 22 / 10);
    video_mt(&m, &v, &MEDIASUBTYPE_RGB24_, 24, BI_RGB, 64, 48);
    CHECK_HR(set_type(r, 1, &m), S_OK);
}

static void test_selection_compressed(IWMSyncReader *r)
{
    WMT_STREAM_SELECTION sel[2];
    WORD nums[2], sn;
    INSSBuffer *s;
    QWORD t, d;
    DWORD f, len;
    BOOL c;
    BYTE *data;
    int n;

    sel[0] = 0xdeadbeef;
    CHECK_HR(IWMSyncReader_GetStreamSelected(r, 0, &sel[0]), E_INVALIDARG);
    CHECK(sel[0] == 0xdeadbeef);
    CHECK_HR(IWMSyncReader_GetStreamSelected(r, 1, &sel[0]), S_OK);
    CHECK(sel[0] == WMT_ON);
    CHECK_HR(IWMSyncReader_SetStreamsSelected(r, 0, NULL, NULL), E_INVALIDARG);
    nums[0] = 1; nums[1] = 0; sel[0] = sel[1] = WMT_OFF;
    CHECK_HR(IWMSyncReader_SetStreamsSelected(r, 2, nums, sel), NS_E_INVALID_REQUEST);
    CHECK_HR(IWMSyncReader_GetStreamSelected(r, 1, &sel[0]), S_OK);
    CHECK(sel[0] == WMT_ON);   /* nothing changed */
    nums[1] = 1; sel[0] = WMT_OFF;
    CHECK_HR(IWMSyncReader_SetStreamsSelected(r, 2, nums, sel), S_OK);
    CHECK_HR(IWMSyncReader_GetNextSample(r, 1, &s, &t, &d, &f, NULL, NULL), NS_E_INVALID_REQUEST);
    CHECK_HR(IWMSyncReader_SetRange(r, 0, 0), S_OK);
    for (n = 0; IWMSyncReader_GetNextSample(r, 0, &s, &t, &d, &f, NULL, &sn) == S_OK; n++) { CHECK(sn == 2); INSSBuffer_Release(s); }
    CHECK(n > 0);
    nums[0] = 1; nums[1] = 2; sel[0] = sel[1] = WMT_OFF;
    CHECK_HR(IWMSyncReader_SetStreamsSelected(r, 2, nums, sel), S_OK);
    CHECK_HR(IWMSyncReader_SetRange(r, 0, 0), S_OK);
    CHECK_HR(IWMSyncReader_GetNextSample(r, 0, &s, &t, &d, &f, NULL, &sn), NS_E_NO_MORE_SAMPLES);
    sel[0] = sel[1] = WMT_ON;
    CHECK_HR(IWMSyncReader_SetStreamsSelected(r, 2, nums, sel), S_OK);

    /* compressed samples: the packets with their key-frame flags */
    CHECK_HR(IWMSyncReader_SetReadStreamSamples(r, 0, TRUE), E_INVALIDARG);
    CHECK_HR(IWMSyncReader_SetReadStreamSamples(r, 3, TRUE), E_INVALIDARG);
    CHECK_HR(IWMSyncReader_SetReadStreamSamples(r, 1, TRUE), S_OK);
    CHECK_HR(IWMSyncReader_GetReadStreamSamples(r, 1, &c), S_OK);
    CHECK(c == TRUE);
    CHECK_HR(IWMSyncReader_SetRange(r, 0, 0), S_OK);
    int keys = 0;
    for (n = 0; IWMSyncReader_GetNextSample(r, 1, &s, &t, &d, &f, NULL, &sn) == S_OK; n++) {
        INSSBuffer_GetBufferAndLength(s, &data, &len);
        CHECK(len > 0 && len < 64 * 48 * 3);
        if (!n) CHECK(f == (WM_SF_CLEANPOINT | WM_SF_DISCONTINUITY));
        if (f & WM_SF_CLEANPOINT) keys++;
        INSSBuffer_Release(s);
    }
    CHECK(n >= 19 && keys >= 3 && keys < n);
    /* CLEANPOINT_ONLY: key frames only */
    nums[0] = 1; sel[0] = WMT_CLEANPOINT_ONLY;
    CHECK_HR(IWMSyncReader_SetStreamsSelected(r, 1, nums, sel), S_OK);
    CHECK_HR(IWMSyncReader_SetRange(r, 0, 0), S_OK);
    for (n = 0; IWMSyncReader_GetNextSample(r, 1, &s, &t, &d, &f, NULL, &sn) == S_OK; n++) { CHECK(f & WM_SF_CLEANPOINT); INSSBuffer_Release(s); }
    CHECK(n == keys);
    sel[0] = WMT_ON;
    IWMSyncReader_SetStreamsSelected(r, 1, nums, sel);
    CHECK_HR(IWMSyncReader_SetReadStreamSamples(r, 1, FALSE), S_OK);
    CHECK_HR(IWMSyncReader_SetRange(r, 0, 0), S_OK);
    CHECK_HR(IWMSyncReader_GetNextSample(r, 1, &s, &t, &d, &f, NULL, &sn), S_OK);
    INSSBuffer_GetBufferAndLength(s, &data, &len);
    CHECK(len == 64 * 48 * 3);   /* decoded again */
    INSSBuffer_Release(s);
}

static void test_allocator(IWMSyncReader *r)
{
    IWMSyncReader2 *r2;
    IWMReaderAllocatorEx *a;
    INSSBuffer *s;
    QWORD t, d;
    DWORD f, len;
    BYTE *data;
    WORD sn;

    alloc.iface.lpVtbl = &alloc_vtbl; alloc.refs = 1;
    IWMSyncReader_QueryInterface(r, &IID_IWMSyncReader2, (void **)&r2);
    CHECK_HR(IWMSyncReader2_GetAllocateForOutput(r2, 5, &a), E_INVALIDARG);
    CHECK_HR(IWMSyncReader2_GetAllocateForOutput(r2, 0, NULL), E_INVALIDARG);
    CHECK_HR(IWMSyncReader2_SetAllocateForStream(r2, 0, &alloc.iface), E_INVALIDARG);
    a = (IWMReaderAllocatorEx *)0xdeadbeef;
    CHECK_HR(IWMSyncReader2_GetAllocateForOutput(r2, 1, &a), S_OK);
    CHECK(!a);
    CHECK_HR(IWMSyncReader2_SetAllocateForOutput(r2, 1, &alloc.iface), S_OK);
    CHECK(alloc.refs == 2);
    CHECK_HR(IWMSyncReader2_GetAllocateForOutput(r2, 1, &a), S_OK);
    CHECK(a == &alloc.iface);
    IWMReaderAllocatorEx_Release(a);
    CHECK_HR(IWMSyncReader2_SetRange(r2, 0, 0), S_OK);
    CHECK_HR(IWMSyncReader2_GetNextSample(r2, 1, &s, &t, &d, &f, NULL, &sn), S_OK);
    CHECK(alloc.out_calls == 1 && alloc.last_output == 1 && alloc.last_size == 64 * 48 * 3);
    /* Win11 IWMSyncReader2 passes 0 for reserved flags/time/duration; default VideoSampleDurations=0 yields 10000 */
    CHECK(alloc.last_time == 0 && alloc.last_dur == 0 && alloc.last_flags == 0 && t == base && d == 10000);
    CHECK(s->lpVtbl == &app_buffer_vtbl);
    INSSBuffer_GetBufferAndLength(s, &data, &len);
    CHECK(len == 64 * 48 * 3 && near_rgb(data + 45 * 64 * 3, 255, 0, 0));
    INSSBuffer_Release(s);
    CHECK(app_buffers == 0);
    /* SetOutputProps(RGB24 -> RGB32) from inside the allocator (review: the copy then used the new
     * stride and overran the RGB24-sized buffer): this sample stays RGB24, the next one is RGB32 */
    alloc.switch_to_rgb32 = r;
    CHECK_HR(IWMSyncReader2_GetNextSample(r2, 1, &s, &t, &d, &f, NULL, &sn), S_OK);
    CHECK(!alloc.switch_to_rgb32 && alloc.last_size == 64 * 48 * 3);
    INSSBuffer_GetBufferAndLength(s, &data, &len);
    CHECK(len == 64 * 48 * 3 && near_rgb(data + 45 * 64 * 3, 255, 0, 0));
    INSSBuffer_Release(s);
    CHECK_HR(IWMSyncReader2_GetNextSample(r2, 1, &s, &t, &d, &f, NULL, &sn), S_OK);
    CHECK(alloc.last_size == 64 * 48 * 4);
    INSSBuffer_GetBufferAndLength(s, &data, &len);
    CHECK(len == 64 * 48 * 4 && near_rgb(data + 45 * 64 * 4, 255, 0, 0));
    INSSBuffer_Release(s);
    CHECK(app_buffers == 0);
    {
        WM_MEDIA_TYPE m; VIH v;
        video_mt(&m, &v, &MEDIASUBTYPE_RGB24_, 24, BI_RGB, 64, 48);
        CHECK_HR(set_type(r, 1, &m), S_OK);
    }
    /* compressed samples through the stream allocator (open a fresh reader because allocators lock after first read on Win11) */
    CHECK_HR(IWMSyncReader2_SetAllocateForOutput(r2, 1, NULL), NS_E_INVALID_REQUEST);
    CHECK_HR(IWMSyncReader2_SetAllocateForStream(r2, 2, &alloc.iface), NS_E_INVALID_REQUEST);
    IWMSyncReader2_Release(r2);
    {
        IWMSyncReader *r_cmp = NULL;
        IWMSyncReader2 *r2_cmp = NULL;
        CHECK_HR(pWMCreateSyncReader(NULL, 0, &r_cmp), S_OK);
        CHECK_HR(IWMSyncReader_QueryInterface(r_cmp, &IID_IWMSyncReader2, (void **)&r2_cmp), S_OK);
        CHECK_HR(IWMSyncReader2_Open(r2_cmp, clip), S_OK);
        CHECK_HR(IWMSyncReader2_SetAllocateForStream(r2_cmp, 2, &alloc.iface), S_OK);
        CHECK_HR(IWMSyncReader2_SetReadStreamSamples(r2_cmp, 2, TRUE), S_OK);
        CHECK_HR(IWMSyncReader2_GetNextSample(r2_cmp, 2, &s, &t, &d, &f, NULL, &sn), S_OK);
        CHECK(alloc.stream_calls == 1 && s->lpVtbl == &app_buffer_vtbl);
        INSSBuffer_Release(s);
        CHECK_HR(IWMSyncReader2_SetAllocateForStream(r2_cmp, 2, NULL), NS_E_INVALID_REQUEST);
        IWMSyncReader2_Release(r2_cmp);
        IWMSyncReader_Release(r_cmp);
    }
    CHECK_HR(IWMSyncReader_Close(r), S_OK);
    CHECK(alloc.refs == 1);
    CHECK_HR(IWMSyncReader_Open(r, clip), S_OK);
}

static void test_sync(void)
{
    IWMSyncReader *r;
    IWMProfile *p;
    IWMHeaderInfo *hi;

    pWMCreateSyncReader(NULL, 0, &r);
    IWMSyncReader_QueryInterface(r, &IID_IWMProfile, (void **)&p);
    IWMSyncReader_QueryInterface(r, &IID_IWMHeaderInfo, (void **)&hi);
    {
        WORD n = 0xdead;
        CHECK_HR(IWMHeaderInfo_GetAttributeCount(hi, 0, &n), NS_E_INVALID_REQUEST);
    }
    CHECK_HR(IWMSyncReader_Open(r, notmedia), NS_E_UNRECOGNIZED_STREAM_TYPE);
    CHECK_HR(IWMSyncReader_Open(r, clip), S_OK);
    CHECK_HR(IWMSyncReader_Open(r, clip), E_UNEXPECTED);
    test_profile(p);
    check_attributes(hi);
    test_outputs(r);
    test_settings(r);
    test_video_frames(r);
    test_seek_and_order(r);
    test_selection_compressed(r);
    /* Win11 IWMSyncReader2 locks allocators after the first read; reopen cleanly for allocator tests */
    CHECK_HR(IWMSyncReader_Close(r), S_OK);
    CHECK_HR(IWMSyncReader_Open(r, clip), S_OK);
    test_allocator(r);
    CHECK_HR(IWMSyncReader_Close(r), S_OK);
    CHECK_HR(IWMSyncReader_Close(r), NS_E_INVALID_REQUEST);
    {
        DWORD n;
        CHECK_HR(IWMSyncReader_GetOutputCount(r, &n), NS_E_INVALID_REQUEST);
        CHECK_HR(IWMProfile_GetStreamCount(p, &n), S_OK);
        CHECK(n == 0);
    }

    /* SetRange(1 s) then SetRange(0) with no read between: the first sample is at 0 (re-check of the
     * review: the seek to 0 was skipped and the source stayed at 1 s) */
    {
        INSSBuffer *s; QWORD t, d; DWORD f; WORD sn;
        CHECK_HR(IWMSyncReader_Open(r, clip), S_OK);
        CHECK_HR(IWMSyncReader_SetRange(r, 10000000, 0), S_OK);
        CHECK_HR(IWMSyncReader_SetRange(r, 0, 0), S_OK);
        CHECK_HR(IWMSyncReader_GetNextSample(r, 1, &s, &t, &d, &f, NULL, &sn), S_OK);
        CHECK(t == base);
        INSSBuffer_Release(s);
        CHECK_HR(IWMSyncReader_Close(r), S_OK);
    }

    /* an application IStream: held while open, released by Close and by the last Release */
    {
        FileStream fs = { { &fs_vtbl }, 1, CreateFileW(clip, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL) };
        INSSBuffer *s; QWORD t, d; DWORD f, n; WORD sn;
        CHECK(fs.file != INVALID_HANDLE_VALUE);
        SetFilePointer(fs.file, 1000, NULL, FILE_BEGIN);   /* the container starts at the beginning anyway */
        CHECK_HR(IWMSyncReader_OpenStream(r, &fs.iface), S_OK);
        CHECK(fs.refs > 1);
        CHECK_HR(IWMSyncReader_GetOutputCount(r, &n), S_OK);
        CHECK(n == 2);
        CHECK_HR(IWMSyncReader_GetNextSample(r, 1, &s, &t, &d, &f, NULL, &sn), S_OK);
        INSSBuffer_Release(s);
        CHECK_HR(IWMSyncReader_Close(r), S_OK);
        CHECK(fs.refs == 1);
        /* a stream that cannot seek plays from the start (review: SetRange(0) failed the seek and every
         * stream ended at once). The 38 KB clip fits in FFmpeg's I/O buffer, so this passes without the
         * fix too; it pins the behaviour, a large non-seekable source is not covered */
        fs.pipe = TRUE;
        SetFilePointer(fs.file, 0, NULL, FILE_BEGIN);
        CHECK_HR(IWMSyncReader_OpenStream(r, &fs.iface), S_OK);
        CHECK_HR(IWMSyncReader_SetRange(r, 0, 0), S_OK);
        n = 0;
        while (IWMSyncReader_GetNextSample(r, 1, &s, &t, &d, &f, NULL, &sn) == S_OK) { INSSBuffer_Release(s); n++; }
        CHECK(n >= 19 && n <= 21);
        CHECK_HR(IWMSyncReader_Close(r), S_OK);
        fs.pipe = FALSE;
        CHECK_HR(IWMSyncReader_OpenStream(r, &fs.iface), S_OK);
        IWMProfile_Release(p);
        IWMHeaderInfo_Release(hi);
        CHECK_HR(IWMSyncReader_Release(r), 0);
        CHECK(fs.refs == 1);
        CloseHandle(fs.file);
    }
}

/* ------------------------------------------------------------------ the asynchronous reader */

#define MAXEV 4096
static struct callback {
    IWMReaderCallback iface;
    IWMReaderCallbackAdvanced adv;
    LONG refs;
    BOOL advanced;               /* answers IWMReaderCallbackAdvanced */
    CRITICAL_SECTION cs;
    HANDLE ev;                   /* set on every status */
    int status[MAXEV], nstatus;
    void *status_ctx[MAXEV];
    DWORD status_tid[MAXEV];
    int samples[2], stream_samples[3], during_pause, ontimes, allocs;
    QWORD last_time[2], max_time[2], ontime;
    BOOL order_ok, ctx_ok, thread_ok, paused;
    DWORD tid;                   /* the delivery thread */
    void *expect_ctx;
    double first_sample, eof_at;
    IWMReader *close_from_callback;
    HRESULT close_hr;
    DWORD video_len;             /* the expected video sample length */
    QWORD first_time[2], end_time[2];   /* per output: the first sample's time, the last one's time + duration */
    IWMReader *alloc_probe;      /* AllocateForOutput calls this reader from another thread */
    IWMReader *start_twice;      /* Start(1 s) then Start(0) from WMT_OPENED: both queued before any read */
    BOOL alloc_blocked;
} cb;

static double now(void) { LARGE_INTEGER f, c; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&c); return (double)c.QuadPart / f.QuadPart; }
static HRESULT WINAPI cb_qi(IWMReaderCallback *i, REFIID iid, void **out)
{
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IWMStatusCallback) || IsEqualGUID(iid, &IID_IWMReaderCallback)) { *out = i; }
    else if (cb.advanced && IsEqualGUID(iid, &IID_IWMReaderCallbackAdvanced)) { *out = &cb.adv; }
    else { *out = NULL; return E_NOINTERFACE; }
    InterlockedIncrement(&cb.refs);
    return S_OK;
}
static ULONG WINAPI cb_addref(IWMReaderCallback *i) { (void)i; return InterlockedIncrement(&cb.refs); }
static ULONG WINAPI cb_release(IWMReaderCallback *i) { (void)i; return InterlockedDecrement(&cb.refs); }
static HRESULT WINAPI cb_status(IWMReaderCallback *i, WMT_STATUS st, HRESULT hr, WMT_ATTR_DATATYPE type, BYTE *value, void *ctx)
{
    (void)i;
    EnterCriticalSection(&cb.cs);
    if (cb.nstatus < MAXEV) { cb.status[cb.nstatus] = st; cb.status_ctx[cb.nstatus] = ctx; cb.status_tid[cb.nstatus] = GetCurrentThreadId(); cb.nstatus++; }
    if (hr != S_OK || type != WMT_TYPE_DWORD || *(DWORD *)value) cb.order_ok = FALSE;
    if (st == WMT_STARTED) cb.tid = GetCurrentThreadId();
    if (st == WMT_EOF) cb.eof_at = now();
    LeaveCriticalSection(&cb.cs);
    if (st == WMT_OPENED && cb.start_twice) {
        IWMReader *r = cb.start_twice;
        cb.start_twice = NULL;
        if (FAILED(IWMReader_Start(r, 10000000, 0, 1.0f, NULL)) || FAILED(IWMReader_Start(r, 0, 0, 1.0f, NULL))) cb.order_ok = FALSE;
    }
    SetEvent(cb.ev);
    return S_OK;
}
static void sample_common(int out, QWORD time, void *ctx)
{
    if (ctx != cb.expect_ctx) cb.ctx_ok = FALSE;
    if (GetCurrentThreadId() != cb.tid) cb.thread_ok = FALSE;
    if (out >= 0) {
        if (time < cb.last_time[out]) cb.order_ok = FALSE;
        cb.last_time[out] = time;
        if (time > cb.max_time[out]) cb.max_time[out] = time;
        if (!cb.first_time[out]) cb.first_time[out] = time ? time : 1;
    }
    if (cb.paused) cb.during_pause++;
    if (!cb.first_sample) cb.first_sample = now();
}
static HRESULT WINAPI cb_sample(IWMReaderCallback *i, DWORD out, QWORD time, QWORD dur, DWORD flags, INSSBuffer *s, void *ctx)
{
    BYTE *data; DWORD len;
    (void)i; (void)flags;
    EnterCriticalSection(&cb.cs);
    if (out > 1) cb.order_ok = FALSE;
    else {
        sample_common(out, time, ctx);
        cb.samples[out]++;
        cb.end_time[out] = time + dur;
        if (FAILED(INSSBuffer_GetBufferAndLength(s, &data, &len)) || (out == 1 && len != cb.video_len)) cb.order_ok = FALSE;
        if (out == 1 && len == 64 * 48 * 3 && time < base + 10000000 && !near_rgb(data + 45 * 64 * 3, 255, 0, 0)) cb.order_ok = FALSE;
    }
    LeaveCriticalSection(&cb.cs);
    if (cb.close_from_callback) {   /* reentrancy: Close from a delivery callback must not deadlock */
        IWMReader *r = cb.close_from_callback;
        cb.close_from_callback = NULL;
        cb.close_hr = IWMReader_Close(r);
    }
    return S_OK;
}
static IWMReaderCallbackVtbl cb_vtbl = { cb_qi, cb_addref, cb_release, cb_status, cb_sample };
static HRESULT WINAPI adv_qi(IWMReaderCallbackAdvanced *a, REFIID iid, void **out) { (void)a; return cb_qi(&cb.iface, iid, out); }
static ULONG WINAPI adv_addref(IWMReaderCallbackAdvanced *a) { (void)a; return InterlockedIncrement(&cb.refs); }
static ULONG WINAPI adv_release(IWMReaderCallbackAdvanced *a) { (void)a; return InterlockedDecrement(&cb.refs); }
static HRESULT WINAPI adv_stream_sample(IWMReaderCallbackAdvanced *a, WORD stream, QWORD time, QWORD dur, DWORD flags, INSSBuffer *s, void *ctx)
{
    (void)a; (void)dur; (void)flags; (void)s;
    EnterCriticalSection(&cb.cs);
    if (stream > 2) cb.order_ok = FALSE; else { sample_common(-1, time, ctx); cb.stream_samples[stream]++; }
    LeaveCriticalSection(&cb.cs);
    return S_OK;
}
static HRESULT WINAPI adv_ontime(IWMReaderCallbackAdvanced *a, QWORD time, void *ctx)
{
    (void)a; (void)ctx;
    EnterCriticalSection(&cb.cs);
    cb.ontimes++; cb.ontime = time;
    if (cb.max_time[0] > time || cb.max_time[1] > time) cb.order_ok = FALSE;   /* nothing after the time given */
    LeaveCriticalSection(&cb.cs);
    SetEvent(cb.ev);
    return S_OK;
}
static HRESULT WINAPI adv_selection(IWMReaderCallbackAdvanced *a, WORD n, WORD *s, WMT_STREAM_SELECTION *sel, void *c) { (void)a; (void)n; (void)s; (void)sel; (void)c; return S_OK; }
static HRESULT WINAPI adv_props(IWMReaderCallbackAdvanced *a, DWORD o, WM_MEDIA_TYPE *mt, void *c) { (void)a; (void)o; (void)mt; (void)c; return S_OK; }
static HRESULT WINAPI adv_alloc_stream(IWMReaderCallbackAdvanced *a, WORD s, DWORD size, INSSBuffer **b, void *c) { (void)a; (void)s; (void)c; cb.allocs++; *b = new_app_buffer(size); return S_OK; }
static DWORD WINAPI probe_thread(void *p) { DWORD n; IWMReader_GetOutputCount((IWMReader *)p, &n); return 0; }
static HRESULT WINAPI adv_alloc_output(IWMReaderCallbackAdvanced *a, DWORD o, DWORD size, INSSBuffer **b, void *c)
{
    (void)a; (void)o; (void)c;
    cb.allocs++;
    if (cb.alloc_probe) {   /* an allocator that waits for its UI thread, which calls the reader */
        HANDLE h = CreateThread(NULL, 0, probe_thread, cb.alloc_probe, 0, NULL);
        if (WaitForSingleObject(h, 2000) != WAIT_OBJECT_0) cb.alloc_blocked = TRUE;   /* it finishes after we return */
        CloseHandle(h);
        cb.alloc_probe = NULL;
    }
    *b = new_app_buffer(size);
    return S_OK;
}
static IWMReaderCallbackAdvancedVtbl adv_vtbl = { adv_qi, adv_addref, adv_release, adv_stream_sample, adv_ontime, adv_selection, adv_props, adv_alloc_stream, adv_alloc_output };

static void cb_reset(void)
{
    EnterCriticalSection(&cb.cs);
    cb.nstatus = 0; memset(cb.samples, 0, sizeof cb.samples); memset(cb.stream_samples, 0, sizeof cb.stream_samples);
    cb.during_pause = cb.ontimes = cb.allocs = 0; cb.ontime = 0;
    memset(cb.last_time, 0, sizeof cb.last_time); memset(cb.max_time, 0, sizeof cb.max_time);
    cb.order_ok = cb.ctx_ok = cb.thread_ok = TRUE; cb.paused = FALSE; cb.first_sample = cb.eof_at = 0;
    memset(cb.first_time, 0, sizeof cb.first_time); memset(cb.end_time, 0, sizeof cb.end_time);
    cb.video_len = 64 * 48 * 3; cb.alloc_blocked = FALSE;
    LeaveCriticalSection(&cb.cs);
}
/* waits for a status (or OnTime with st == -1) to have arrived `count` times */
static BOOL wait_status(int st, int count, DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    for (;;) {
        int n = 0, i;
        EnterCriticalSection(&cb.cs);
        if (st < 0) n = cb.ontimes;
        else for (i = 0; i < cb.nstatus; i++) if (cb.status[i] == st) n++;
        LeaveCriticalSection(&cb.cs);
        if (n >= count) return TRUE;
        if ((LONG)(end - GetTickCount()) <= 0) return FALSE;
        WaitForSingleObject(cb.ev, 20);
    }
}
static int status_index(int st, int nth)
{
    int i;
    for (i = 0; i < cb.nstatus; i++) if (cb.status[i] == st && !nth--) return i;
    return -1;
}

static void test_async(void)
{
    IWMReader *r;
    IWMReaderAdvanced2 *adv;
    DWORD n;
    double t0;

    InitializeCriticalSection(&cb.cs);
    cb.ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    cb.iface.lpVtbl = &cb_vtbl; cb.adv.lpVtbl = &adv_vtbl; cb.refs = 1; cb.advanced = TRUE;
    cb_reset();

    pWMCreateReader(NULL, 0, &r);
    IWMReader_QueryInterface(r, &IID_IWMReaderAdvanced2, (void **)&adv);
    CHECK_HR(IWMReader_Open(r, notmedia, &cb.iface, NULL), NS_E_UNRECOGNIZED_STREAM_TYPE);
    CHECK(cb.refs == 1);
    CHECK_HR(IWMReader_Open(r, clip, &cb.iface, (void *)0xdeadbeef), S_OK);
    CHECK(cb.refs > 1);
    CHECK(wait_status(WMT_OPENED, 1, 5000));
    CHECK(cb.status_ctx[0] == (void *)0xdeadbeef && cb.status_tid[0] != GetCurrentThreadId());
    CHECK_HR(IWMReader_Open(r, clip, &cb.iface, NULL), E_UNEXPECTED);
    CHECK_HR(IWMReader_GetOutputCount(r, &n), S_OK);
    CHECK(n == 2);
    CHECK_HR(IWMReader_Start(r, 0, 0, 0.0f, NULL), E_INVALIDARG);
    CHECK_HR(IWMReaderAdvanced2_SetUserProvidedClock(adv, FALSE), S_OK);
    CHECK_HR(IWMReaderAdvanced2_DeliverTime(adv, 0), E_UNEXPECTED);

    /* real clock: STARTED, the samples at presentation time, END_OF_STREAMING, EOF, on one thread */
    cb_reset(); cb.expect_ctx = (void *)0xfacade;
    t0 = now();
    CHECK_HR(IWMReader_Start(r, 0, 0, 1.0f, (void *)0xfacade), S_OK);
    CHECK(wait_status(WMT_EOF, 1, 10000));
    {
        int st = status_index(WMT_STARTED, 0), es = status_index(WMT_END_OF_STREAMING, 0), eof = status_index(WMT_EOF, 0);
        CHECK(st >= 0 && es > st && eof == es + 1);
        CHECK(cb.status_ctx[st] == (void *)0xfacade && cb.status_tid[eof] == cb.tid && cb.tid != GetCurrentThreadId());
    }
    CHECK(cb.order_ok && cb.ctx_ok && cb.thread_ok);
    CHECK(cb.samples[1] >= 19 && cb.samples[1] <= 21 && cb.samples[0] > 10);
    CHECK(cb.eof_at - t0 >= 1.6 && cb.eof_at - t0 < 6.0);   /* paced: about the 2 s clip */
    printf("async real clock: %d video, %d audio samples, EOF after %.2f s\n", cb.samples[1], cb.samples[0], cb.eof_at - t0);
    CHECK_HR(IWMReader_Stop(r), S_OK);
    CHECK_HR(IWMReader_Stop(r), S_OK);
    CHECK(wait_status(WMT_STOPPED, 2, 3000));   /* one each (Windows) */

    /* pause and resume: STOPPED, nothing delivered while paused, STARTED, the rest */
    cb_reset(); cb.expect_ctx = NULL;
    CHECK_HR(IWMReader_Start(r, 0, 0, 1.0f, NULL), S_OK);
    CHECK(wait_status(WMT_STARTED, 1, 3000));
    Sleep(500);
    CHECK_HR(IWMReader_Pause(r), S_OK);
    CHECK(wait_status(WMT_STOPPED, 1, 3000));
    EnterCriticalSection(&cb.cs); cb.paused = TRUE; LeaveCriticalSection(&cb.cs);
    Sleep(600);
    EnterCriticalSection(&cb.cs); cb.paused = FALSE; LeaveCriticalSection(&cb.cs);
    CHECK(cb.during_pause == 0);
    t0 = now();
    CHECK_HR(IWMReader_Resume(r), S_OK);
    CHECK(wait_status(WMT_STARTED, 2, 3000));
    CHECK(wait_status(WMT_EOF, 1, 10000));
    CHECK(cb.eof_at - t0 >= 1.0);   /* the clock stood still while paused */
    CHECK(cb.samples[1] >= 19 && cb.order_ok);
    CHECK_HR(IWMReader_Stop(r), S_OK);
    CHECK(wait_status(WMT_STOPPED, 2, 3000));

    /* Stop at about 1 s, then Start(WM_START_CURRENTPOSITION): it goes on at once from where it stopped,
     * without losing a sample (review: the clock counted from the last seek, so the first sample waited
     * about 1 s, and the sample already read was dropped) */
    {
        QWORD end[2], last_vid, pos;
        int before[2];
        cb_reset();
        CHECK_HR(IWMReader_Start(r, 0, 0, 1.0f, NULL), S_OK);
        CHECK(wait_status(WMT_STARTED, 1, 3000));
        Sleep(1000);
        CHECK_HR(IWMReader_Stop(r), S_OK);
        CHECK(wait_status(WMT_STOPPED, 1, 3000));
        EnterCriticalSection(&cb.cs);
        end[0] = cb.end_time[0]; end[1] = cb.end_time[1]; last_vid = cb.last_time[1];
        before[0] = cb.samples[0]; before[1] = cb.samples[1];
        LeaveCriticalSection(&cb.cs);
        CHECK(end[1] > base + 5000000 && end[1] < base + 15000000);
        cb_reset();
        t0 = now();
        CHECK_HR(IWMReader_Start(r, WM_START_CURRENTPOSITION_, 0, 1.0f, NULL), S_OK);
        CHECK(wait_status(WMT_EOF, 1, 10000));
        pos = min(cb.first_time[0], cb.first_time[1]);
        printf("async resume: first sample %.3f s after Start, at %.3f s (stopped at %.3f s)\n", cb.first_sample - t0,
               (double)pos / 1e7, (double)min(end[0], end[1]) / 1e7);
        CHECK(cb.first_sample - t0 < 0.25);
        /* Win11 VideoSampleDurations=0 defaults video dur to 10000 (1 ms), so next 10 fps frame is last_vid + 1000000 */
        CHECK(cb.first_time[1] == last_vid + 1000000 && cb.first_time[0] + 10000 >= end[0] && cb.first_time[0] <= end[0] + 10000);
        CHECK(before[1] + cb.samples[1] >= 19 && before[1] + cb.samples[1] <= 21 && cb.order_ok);
        CHECK(cb.eof_at - t0 >= 0.6 && cb.eof_at - t0 < 2.0);   /* the rest of the 2 s clip, paced */
        CHECK_HR(IWMReader_Stop(r), S_OK);
        CHECK(wait_status(WMT_STOPPED, 1, 3000));
    }
    /* the range end counts from the current position (review: from the last seek, 0 here, so nothing
     * was left to play), and a huge duration does not overflow */
    for (int k = 0; k < 2; k++) {
        QWORD pos;
        int before;
        cb_reset();
        CHECK_HR(IWMReader_Start(r, 0, 0, 1.0f, NULL), S_OK);
        CHECK(wait_status(WMT_STARTED, 1, 3000));
        Sleep(500);
        CHECK_HR(IWMReader_Stop(r), S_OK);
        CHECK(wait_status(WMT_STOPPED, 1, 3000));
        before = cb.samples[1];
        cb_reset();
        CHECK_HR(IWMReader_Start(r, WM_START_CURRENTPOSITION_, k ? 0x7fffffffffffff00ull : 3000000, 1.0f, NULL), S_OK);
        CHECK(wait_status(WMT_EOF, 1, 5000));
        pos = min(cb.first_time[0], cb.first_time[1]);
        if (!k) CHECK(cb.samples[1] >= 2 && cb.samples[1] <= 4 && cb.max_time[1] < pos + 3000000 && pos > base + 3000000);
        else CHECK(before + cb.samples[1] >= 19 && before + cb.samples[1] <= 21);
        CHECK_HR(IWMReader_Stop(r), S_OK);
        CHECK(wait_status(WMT_STOPPED, 1, 3000));
    }
    /* a position past INT64_MAX (other than WM_START_CURRENTPOSITION) */
    CHECK_HR(IWMReader_Start(r, 0x8000000000000000ull, 0, 1.0f, NULL), E_INVALIDARG);

    /* user clock: nothing past DeliverTime's time, then OnTime; EOF before the last OnTime */
    cb_reset(); cb.expect_ctx = (void *)1;
    CHECK_HR(IWMReaderAdvanced2_SetUserProvidedClock(adv, TRUE), S_OK);
    CHECK_HR(IWMReader_Start(r, 0, 0, 1.0f, (void *)1), S_OK);
    CHECK(wait_status(WMT_STARTED, 1, 3000));
    Sleep(200);
    CHECK(cb.samples[0] == 0 && cb.samples[1] == 0);   /* no DeliverTime yet */
    CHECK_HR(IWMReaderAdvanced2_DeliverTime(adv, base + 5000000), S_OK);
    CHECK(wait_status(-1, 1, 3000));
    CHECK(cb.ontime == base + 5000000 && cb.order_ok);
    CHECK(cb.samples[1] == 6 && cb.max_time[1] == base + 5000000);
    CHECK_HR(IWMReaderAdvanced2_DeliverTime(adv, 100000000), S_OK);
    CHECK(wait_status(-1, 2, 5000));
    CHECK(status_index(WMT_EOF, 0) >= 0 && cb.ontime == 100000000);
    CHECK(cb.samples[1] >= 19 && cb.order_ok && cb.ctx_ok && cb.thread_ok);
    CHECK_HR(IWMReader_Stop(r), S_OK);
    CHECK(wait_status(WMT_STOPPED, 1, 3000));

    /* a seek, compressed video through OnStreamSample, callback allocation for audio */
    cb_reset(); cb.expect_ctx = NULL;
    CHECK_HR(IWMReaderAdvanced2_SetReceiveStreamSamples(adv, 0, TRUE), E_INVALIDARG);
    CHECK_HR(IWMReaderAdvanced2_SetReceiveStreamSamples(adv, 1, TRUE), S_OK);
    CHECK_HR(IWMReaderAdvanced2_SetAllocateForOutput(adv, 0, TRUE), S_OK);
    CHECK_HR(IWMReaderAdvanced2_SetAllocateForOutput(adv, 2, TRUE), E_INVALIDARG);
    {
        BOOL b = FALSE;
        CHECK_HR(IWMReaderAdvanced2_GetAllocateForOutput(adv, 0, &b), S_OK);
        CHECK(b);
    }
    cb.alloc_probe = r;   /* review: the allocator ran with the reader's lock held, so this deadlocked */
    CHECK_HR(IWMReader_Start(r, 10000000, 0, 1.0f, NULL), S_OK);
    CHECK(wait_status(WMT_STARTED, 1, 3000));
    CHECK_HR(IWMReaderAdvanced2_DeliverTime(adv, 100000000), S_OK);
    CHECK(wait_status(WMT_EOF, 1, 5000));
    CHECK(cb.samples[1] == 0 && cb.stream_samples[1] >= 9 && cb.stream_samples[1] <= 16);
    CHECK(cb.samples[0] > 0 && cb.allocs == cb.samples[0] && app_buffers == 0);
    CHECK(!cb.alloc_probe && !cb.alloc_blocked);
    IWMReaderAdvanced2_SetReceiveStreamSamples(adv, 1, FALSE);
    IWMReaderAdvanced2_SetAllocateForOutput(adv, 0, FALSE);
    CHECK_HR(IWMReader_Stop(r), S_OK);
    CHECK(wait_status(WMT_STOPPED, 1, 3000));

    /* SetOutputProps while a sample read in the old type waits for its time (review: it was delivered
     * with the old length under the new type); the user clock holds it */
    {
        WORD num[1] = { 2 };
        WMT_STREAM_SELECTION sel[1] = { WMT_OFF };
        IWMOutputMediaProps *props;
        cb_reset();
        CHECK_HR(IWMReaderAdvanced2_SetStreamsSelected(adv, 1, num, sel), S_OK);
        CHECK_HR(IWMReader_Start(r, 0, 0, 1.0f, NULL), S_OK);
        CHECK(wait_status(WMT_STARTED, 1, 3000));
        CHECK_HR(IWMReaderAdvanced2_DeliverTime(adv, base), S_OK);
        CHECK(wait_status(-1, 1, 3000));   /* frame 1 out, frame 2 read (RGB24) and waiting */
        CHECK(cb.samples[1] == 1);
        CHECK_HR(IWMReader_GetOutputFormat(r, 1, 1, &props), S_OK);   /* YUY2 */
        CHECK_HR(IWMReader_SetOutputProps(r, 1, props), S_OK);
        IWMOutputMediaProps_Release(props);
        EnterCriticalSection(&cb.cs); cb.video_len = 64 * 48 * 2; LeaveCriticalSection(&cb.cs);
        CHECK_HR(IWMReaderAdvanced2_DeliverTime(adv, 100000000), S_OK);
        CHECK(wait_status(WMT_EOF, 1, 5000));
        CHECK(cb.order_ok && cb.samples[1] >= 17 && cb.samples[0] == 0);
        CHECK_HR(IWMReader_Stop(r), S_OK);
        CHECK(wait_status(WMT_STOPPED, 1, 3000));
        CHECK_HR(IWMReader_GetOutputFormat(r, 1, 5, &props), S_OK);   /* RGB24 again */
        CHECK_HR(IWMReader_SetOutputProps(r, 1, props), S_OK);
        IWMOutputMediaProps_Release(props);
        sel[0] = WMT_ON;
        CHECK_HR(IWMReaderAdvanced2_SetStreamsSelected(adv, 1, num, sel), S_OK);
    }

    /* Close: WMT_CLOSED before it returns, no WMT_STOPPED, the callback released */
    cb_reset();
    CHECK_HR(IWMReader_Close(r), S_OK);
    CHECK(status_index(WMT_CLOSED, 0) == 0 && cb.nstatus == 1);
    CHECK(cb.refs == 1);
    CHECK_HR(IWMReader_Close(r), NS_E_INVALID_REQUEST);
    CHECK_HR(IWMReader_Stop(r), E_UNEXPECTED);
    /* Open at once after Close (review fix: the delivery thread closed the file after Close returned,
     * so a new Open failed or lost its file; timing-dependent) */
    for (int k = 0; k < 5; k++) {
        CHECK_HR(IWMReader_Open(r, clip, &cb.iface, NULL), S_OK);
        CHECK_HR(IWMReader_Close(r), S_OK);
    }
    CHECK_HR(IWMReader_Open(r, clip, &cb.iface, NULL), S_OK);
    Sleep(50);
    CHECK_HR(IWMReader_GetOutputCount(r, &n), S_OK);
    CHECK(n == 2);
    CHECK_HR(IWMReader_Close(r), S_OK);
    CHECK(cb.refs == 1);

    /* Close from a delivery callback: S_OK, WMT_CLOSED, no deadlock; the reader opens again at once from
     * another thread (review: Open failed with E_UNEXPECTED while the delivery thread was still ending) */
    for (int k = 0; k < 50; k++) {
        cb_reset();
        CHECK_HR(IWMReader_Open(r, clip, &cb.iface, NULL), S_OK);
        CHECK(wait_status(WMT_OPENED, 1, 5000));
        cb.close_hr = E_FAIL;
        cb.close_from_callback = r;
        CHECK_HR(IWMReader_Start(r, 0, 0, 1.0f, NULL), S_OK);
        CHECK_HR(IWMReaderAdvanced2_DeliverTime(adv, 100000000), S_OK);
        CHECK(wait_status(WMT_CLOSED, 1, 5000));
        CHECK(cb.close_hr == S_OK);
    }
    CHECK_HR(IWMReader_Open(r, clip, &cb.iface, NULL), S_OK);
    CHECK_HR(IWMReader_Close(r), S_OK);
    CHECK(cb.refs == 1);
    /* Start(1 s) then Start(0) before anything is read plays from 0 (re-check of the review: the skipped
     * seek to 0 left the source at 1 s) */
    cb_reset();
    cb.start_twice = r;
    CHECK_HR(IWMReader_Open(r, clip, &cb.iface, NULL), S_OK);
    CHECK(wait_status(WMT_STARTED, 2, 5000));
    CHECK_HR(IWMReaderAdvanced2_DeliverTime(adv, 100000000), S_OK);
    CHECK(wait_status(WMT_EOF, 1, 5000));
    CHECK(!cb.start_twice && cb.order_ok && cb.first_time[1] == base && cb.samples[1] >= 19);
    CHECK_HR(IWMReader_Close(r), S_OK);
    CHECK(cb.refs == 1);

    /* the last Release while playing closes the reader */
    cb_reset();
    cb.advanced = FALSE;   /* a plain IWMReaderCallback: no OnTime, no OnStreamSample */
    CHECK_HR(IWMReader_Open(r, clip, &cb.iface, NULL), S_OK);
    CHECK(wait_status(WMT_OPENED, 1, 5000));
    CHECK_HR(IWMReaderAdvanced2_SetUserProvidedClock(adv, FALSE), S_OK);
    CHECK_HR(IWMReader_Start(r, 0, 0, 1.0f, NULL), S_OK);
    CHECK(wait_status(WMT_STARTED, 1, 3000));
    Sleep(300);
    IWMReaderAdvanced2_Release(adv);
    CHECK_HR(IWMReader_Release(r), 0);
    CHECK(status_index(WMT_CLOSED, 0) >= 0 && cb.refs == 1 && cb.samples[1] > 0);
}

static void test_editor(void)
{
    IWMMetadataEditor *ed;
    IWMHeaderInfo3 *h;
    WMT_ATTR_DATATYPE type;
    WCHAR title[64];
    WORD size = sizeof title, stream = 0;

    pWMCreateEditor(&ed);
    CHECK_HR(IWMMetadataEditor_Open(ed, notmedia), NS_E_UNRECOGNIZED_STREAM_TYPE);
    CHECK_HR(IWMMetadataEditor_Open(ed, clip), S_OK);
    CHECK_HR(IWMMetadataEditor_Open(ed, clip), NS_E_INVALID_REQUEST);
    CHECK_HR(IWMMetadataEditor_QueryInterface(ed, &IID_IWMHeaderInfo3, (void **)&h), S_OK);
    CHECK_HR(IWMHeaderInfo3_GetAttributeByName(h, &stream, L"Title", &type, (BYTE *)title, &size), S_OK);
    CHECK(!wcscmp(title, L"Titania test"));
    CHECK_HR(IWMMetadataEditor_Flush(ed), E_NOTIMPL);
    CHECK_HR(IWMMetadataEditor_Close(ed), S_OK);
    CHECK_HR(IWMHeaderInfo3_GetAttributeByName(h, &stream, L"Title", &type, (BYTE *)title, &size), NS_E_INVALID_REQUEST);
    IWMHeaderInfo3_Release(h);
    CHECK_HR(IWMMetadataEditor_Release(ed), 0);
}

int main(int argc, char **argv)
{
    HMODULE m = LoadLibraryW(L"wmvcore.dll");
    if (!m) { printf("FAIL: wmvcore.dll\n"); return 1; }
#define LOAD(f) p##f = (void *)GetProcAddress(m, #f); if (!p##f) { printf("FAIL: no %s\n", #f); return 1; }
    LOAD(WMCreateSyncReader) LOAD(WMCreateReader) LOAD(WMCreateProfileManager) LOAD(WMCreateEditor)
    LOAD(WMCreateWriter) LOAD(WMCheckURLExtension) LOAD(WMCheckURLScheme) LOAD(WMIsContentProtected)
    BOOL media = argc > 3 && !strcmp(argv[1], "media");
    test_api();
    if (media) {
        MultiByteToWideChar(CP_ACP, 0, argv[2], -1, clip, MAX_PATH);
        MultiByteToWideChar(CP_ACP, 0, argv[3], -1, notmedia, MAX_PATH);
        WCHAR rel[MAX_PATH];
        wcscpy(rel, clip);
        GetFullPathNameW(rel, MAX_PATH, clip, NULL);
        test_sync();
        test_async();
        test_editor();
    }
    if (!fails) printf(media ? "WMVCORE MEDIA OK\n" : "WMVCORE OK\n");
    return fails != 0;
}
