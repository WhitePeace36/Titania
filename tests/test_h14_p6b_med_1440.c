/*
 * Regression test for Hunt-14 Priority #6B Media / Text / Color findings:
 *   H14P6B-3:  COM self-pin across guest callbacks (avifil32, dmusic, d3drm)
 *   H14P6B-5:  dmusic stale_parent_ds_ double-Release UAF + InsertTool/InsertTrack ComRef pin
 *   H14P6B-13: t2embed bounded string probes + TryBuf/UnwindUndo
 *   H14P6B-14: mscms tt_code_callable + UnwindUndo in TranslateBitmapBits/CheckBitmapBits + bounded string probes
 *   H14P6B-15: msacm_choose bounded string probes + writable output probes + GlobalUnlock UnwindUndo
 *   H14P6B-16: msdmo upfront pointer/array/string probes
 *   H14P6B-17: wintab32 WTMgrContextEnum tt_code_callable + AppCall + UnwindUndo
 *   H14P6B-18: mmio UnwindUndo for proc_entry/allocs + PlaySoundA/mem_ioproc probes
 *   H14P6B-31: d3drm & dplay tt_code_callable + self-pin + UnwindUndo
 *   H14P6B-35: mscms EnumColorProfilesA & avicap32 ACP vs UTF-8 conversions
 *   H14P6B-36: mlang BreakLineA len==0 + stream TryBuf/UnwindUndo
 *   H14P6B-37: icu probe_icu_uchar snapshot + nothrow OOM handling
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* 2-page buffer: page 0 is RW, page 1 is PAGE_NOACCESS */
static BYTE *alloc_guard_pair(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD old = 0;
    if (!VirtualProtect(p + 4096, 4096, PAGE_NOACCESS, &old)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

static void free_guard_pair(BYTE *p)
{
    if (p) VirtualFree(p, 0, MEM_RELEASE);
}

/* ================================================================== H14P6B-5 & H14P6B-3 (dmusic) */

static const GUID kCLSID_DirectMusic       = { 0x636b9f10, 0x0c7d, 0x11d1, { 0x95, 0xb2, 0x00, 0x20, 0xaf, 0xdc, 0x74, 0x21 } };
static const GUID kIID_IDirectMusic8       = { 0x2d3629f7, 0x813d, 0x4939, { 0x85, 0x08, 0xf0, 0x5c, 0x6b, 0x75, 0xfd, 0x97 } };
static const GUID kCLSID_DirectMusicGraph  = { 0xd2ac2884, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
static const GUID kIID_IDirectMusicGraph   = { 0x2befc277, 0x5497, 0x11d2, { 0xbc, 0xcb, 0x00, 0xa0, 0xc9, 0x22, 0xe6, 0xeb } };
static const GUID kCLSID_DirectMusicSeg    = { 0xd2ac2882, 0xb39b, 0x11d1, { 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd } };
static const GUID kIID_IDirectMusicSeg8    = { 0xc6784488, 0x41a3, 0x418f, { 0xaa, 0x15, 0xb3, 0x50, 0x93, 0xba, 0x42, 0xd4 } };
static const GUID kGuidNull                = { 0 };

typedef struct { DWORD dwSize, dwValidParams, dwVoices, dwChannelGroups, dwAudioChannels, dwSampleRate, dwEffectFlags, fShare; } DM_PP7_t;
typedef struct IDM_t IDM_t;
typedef struct IDMPort_t IDMPort_t;
typedef struct {
    HRESULT (WINAPI *QI)(IDM_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDM_t *);
    ULONG   (WINAPI *Release)(IDM_t *);
    void   *EnumPort;
    void   *CreateMusicBuffer;
    HRESULT (WINAPI *CreatePort)(IDM_t *, REFCLSID, DM_PP7_t *, IDMPort_t **, IUnknown *);
    void   *EnumMasterClock;
    void   *GetMasterClock;
    void   *SetMasterClock;
    void   *Activate;
    void   *GetDefaultPort;
    HRESULT (WINAPI *SetDirectSound)(IDM_t *, IUnknown *, HWND);
} IDMVtbl_t;
struct IDM_t { const IDMVtbl_t *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QI)(IDMPort_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDMPort_t *);
    ULONG   (WINAPI *Release)(IDMPort_t *);
    void *PlayBuffer, *SetReadNotificationHandle, *Read, *DownloadInstrument, *UnloadInstrument;
    void *GetLatencyClock, *GetRunningStats, *Compact, *GetCaps, *DeviceIoControl, *SetNumChannelGroups;
    void *GetNumChannelGroups;
    HRESULT (WINAPI *Activate)(IDMPort_t *, BOOL);
    void *SetChannelPriority, *GetChannelPriority;
    HRESULT (WINAPI *SetDirectSound)(IDMPort_t *, IUnknown *, IUnknown *);
    void *GetFormat;
} IDMPortVtbl_t;
struct IDMPort_t { const IDMPortVtbl_t *lpVtbl; };

typedef struct { const IUnknownVtbl *lpVtbl; LONG ref; } DummyDs_t;
static HRESULT WINAPI dds_qi(IUnknown *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown)) { *o = s; IUnknown_AddRef(s); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dds_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((DummyDs_t *)s)->ref); }
static ULONG WINAPI dds_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((DummyDs_t *)s)->ref); }
static const IUnknownVtbl g_dds_vtbl = { dds_qi, dds_ar, dds_rel };

/* Custom tool whose Init() releases the graph's last ref & removes itself */
typedef struct IDMGraph_t IDMGraph_t;
typedef struct {
    HRESULT (WINAPI *QI)(IDMGraph_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDMGraph_t *);
    ULONG   (WINAPI *Release)(IDMGraph_t *);
    void   *StampPMsg;
    HRESULT (WINAPI *InsertTool)(IDMGraph_t *, void *, DWORD *, DWORD, LONG);
    void   *GetTool;
    HRESULT (WINAPI *RemoveTool)(IDMGraph_t *, void *);
} IDMGraphVtbl_t;
struct IDMGraph_t { const IDMGraphVtbl_t *lpVtbl; };

typedef struct MockTool_t MockTool_t;
typedef struct {
    HRESULT (WINAPI *QI)(MockTool_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockTool_t *);
    ULONG   (WINAPI *Release)(MockTool_t *);
    HRESULT (WINAPI *Init)(MockTool_t *, IDMGraph_t *);
} MockToolVtbl_t;
struct MockTool_t { const MockToolVtbl_t *lpVtbl; LONG ref; int init_called; int destroyed; };

static HRESULT WINAPI mt_qi(MockTool_t *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown)) { *o = s; InterlockedIncrement(&s->ref); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mt_ar(MockTool_t *s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI mt_rel(MockTool_t *s)
{
    LONG r = InterlockedDecrement(&s->ref);
    if (r == 0) s->destroyed = 1;
    return (ULONG)r;
}
static HRESULT WINAPI mt_init(MockTool_t *s, IDMGraph_t *g)
{
    s->init_called++;
    /* Remove ourselves from graph while Init is running — graph must still hold a local ComRef */
    if (g) {
        g->lpVtbl->RemoveTool(g, s);
        /* Also drop caller's ref on graph to verify self-pin */
        g->lpVtbl->Release(g);
    }
    CHECK(s->ref >= 1 && !s->destroyed, "dmusic InsertTool destroyed tool during Init (ref=%ld)", s->ref);
    return S_OK;
}
static const MockToolVtbl_t g_mt_vtbl = { mt_qi, mt_ar, mt_rel, mt_init };

/* Custom track whose Init() removes itself & releases segment */
typedef struct IDMSeg_t IDMSeg_t;
typedef struct {
    HRESULT (WINAPI *QI)(IDMSeg_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDMSeg_t *);
    ULONG   (WINAPI *Release)(IDMSeg_t *);
    void *GetLength, *SetLength, *GetRepeats, *SetRepeats, *GetDefaultResolution, *SetDefaultResolution;
    void *GetTrack, *GetTrackGroup;
    HRESULT (WINAPI *InsertTrack)(IDMSeg_t *, void *, DWORD);
    HRESULT (WINAPI *RemoveTrack)(IDMSeg_t *, void *);
} IDMSegVtbl_t;
struct IDMSeg_t { const IDMSegVtbl_t *lpVtbl; };

typedef struct MockTrack_t MockTrack_t;
typedef struct {
    HRESULT (WINAPI *QI)(MockTrack_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockTrack_t *);
    ULONG   (WINAPI *Release)(MockTrack_t *);
    HRESULT (WINAPI *Init)(MockTrack_t *, IDMSeg_t *);
} MockTrackVtbl_t;
struct MockTrack_t { const MockTrackVtbl_t *lpVtbl; LONG ref; int init_called; int destroyed; };

static HRESULT WINAPI mtr_qi(MockTrack_t *s, REFIID iid, void **o)
{
    if (IsEqualIID(iid, &IID_IUnknown)) { *o = s; InterlockedIncrement(&s->ref); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mtr_ar(MockTrack_t *s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI mtr_rel(MockTrack_t *s)
{
    LONG r = InterlockedDecrement(&s->ref);
    if (r == 0) s->destroyed = 1;
    return (ULONG)r;
}
static HRESULT WINAPI mtr_init(MockTrack_t *s, IDMSeg_t *seg)
{
    s->init_called++;
    if (seg) {
        seg->lpVtbl->RemoveTrack(seg, s);
        seg->lpVtbl->Release(seg);
    }
    CHECK(s->ref >= 1 && !s->destroyed, "dmusic InsertTrack destroyed track during Init (ref=%ld)", s->ref);
    return S_OK;
}
static const MockTrackVtbl_t g_mtr_vtbl = { mtr_qi, mtr_ar, mtr_rel, mtr_init };

static void test_dmusic(void)
{
    LoadLibraryA("dmusic.dll");
    LoadLibraryA("dmime.dll");
    IDM_t *dm = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DirectMusic, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusic8, (void **)&dm);
    CHECK(hr == S_OK && dm, "CoCreateInstance DirectMusic8 hr=%#lx", (unsigned long)hr);
    if (dm) {
        DummyDs_t ds1 = { &g_dds_vtbl, 1 }, ds2 = { &g_dds_vtbl, 1 };
        DM_PP7_t pp = { sizeof(pp), 0 };
        IDMPort_t *port = NULL;
        CHECK(dm->lpVtbl->SetDirectSound(dm, (IUnknown *)&ds1, NULL) == S_OK, "dm SetDirectSound ds1");
        CHECK(dm->lpVtbl->CreatePort(dm, &kGuidNull, &pp, &port, NULL) == S_OK && port, "CreatePort");
        if (port) {
            CHECK(dm->lpVtbl->SetDirectSound(dm, (IUnknown *)&ds2, NULL) == S_OK, "dm SetDirectSound ds2");
            CHECK(ds1.ref == 1 && ds2.ref == 2, "refs after dm->ds2: %ld %ld", ds1.ref, ds2.ref);
            CHECK(port->lpVtbl->SetDirectSound(port, (IUnknown *)&ds1, NULL) == S_OK, "port SetDirectSound #1");
            CHECK(port->lpVtbl->SetDirectSound(port, (IUnknown *)&ds1, NULL) == S_OK, "port SetDirectSound #2");
            CHECK(ds2.ref == 1, "ds2.ref after 2nd port->SetDirectSound: %ld", ds2.ref);
            /* H14P6B-5: Activate(TRUE) then Activate(FALSE) must NOT double-Release ds2 (ref stays 1, never 0!) */
            CHECK(port->lpVtbl->Activate(port, TRUE) == S_OK, "port Activate(TRUE)");
            CHECK(port->lpVtbl->Activate(port, FALSE) == S_OK, "port Activate(FALSE)");
            CHECK(ds2.ref == 1, "H14P6B-5: ds2 double-Released on Activate(FALSE)! ref=%ld (expected 1)", ds2.ref);
            port->lpVtbl->Release(port);
        }
        dm->lpVtbl->Release(dm);
    }

    /* H14P6B-5 / H14P6B-3: InsertTool & InsertTrack (dmime.dll is 32-bit WOW64-only on Win11) */
#ifndef _WIN64
    IDMGraph_t *gr = NULL;
    hr = CoCreateInstance(&kCLSID_DirectMusicGraph, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicGraph, (void **)&gr);
    CHECK(hr == S_OK && gr, "CoCreateInstance DirectMusicGraph hr=%#lx", (unsigned long)hr);
    if (gr) {
        MockTool_t *tool = (MockTool_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*tool));
        tool->lpVtbl = &g_mt_vtbl;
        tool->ref = 0;
        CHECK(gr->lpVtbl->InsertTool(gr, tool, NULL, 0, 0) == S_OK, "InsertTool");
        CHECK(tool->init_called == 1 && tool->destroyed == 1 && tool->ref == 0,
              "InsertTool lifecycle: init=%d dest=%d ref=%ld", tool->init_called, tool->destroyed, tool->ref);
        HeapFree(GetProcessHeap(), 0, tool);
    }

    IDMSeg_t *seg = NULL;
    hr = CoCreateInstance(&kCLSID_DirectMusicSeg, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicSeg8, (void **)&seg);
    CHECK(hr == S_OK && seg, "CoCreateInstance DirectMusicSegment hr=%#lx", (unsigned long)hr);
    if (seg) {
        MockTrack_t *trk = (MockTrack_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*trk));
        trk->lpVtbl = &g_mtr_vtbl;
        trk->ref = 0;
        CHECK(seg->lpVtbl->InsertTrack(seg, trk, 1) == S_OK, "InsertTrack");
        CHECK(trk->init_called == 1 && trk->destroyed == 1 && trk->ref == 0,
              "InsertTrack lifecycle: init=%d dest=%d ref=%ld", trk->init_called, trk->destroyed, trk->ref);
        HeapFree(GetProcessHeap(), 0, trk);
    }
#else
    (void)g_mt_vtbl;
    (void)g_mtr_vtbl;
    {
        IDMGraph_t *gr = NULL;
        hr = CoCreateInstance(&kCLSID_DirectMusicGraph, NULL, CLSCTX_INPROC_SERVER, &kIID_IDirectMusicGraph, (void **)&gr);
        CHECK(hr == REGDB_E_CLASSNOTREG && !gr, "DirectMusicGraph x64 absent hr=%#lx", (unsigned long)hr);
    }
#endif
}

/* ================================================================== H14P6B-3 (avifil32) */

typedef struct {
    DWORD fccType, fccHandler, dwFlags, dwCaps;
    WORD  wPriority, wLanguage;
    DWORD dwScale, dwRate, dwStart, dwLength, dwInitialFrames, dwSuggestedBufferSize, dwQuality, dwSampleSize;
    RECT  rcFrame;
    DWORD dwEditCount, dwFormatChangeCount;
    WCHAR szName[64];
} AVISTREAMINFOW_t;

typedef struct {
    DWORD dwMaxBytesPerSec, dwFlags, dwCaps, dwStreams, dwSuggestedBufferSize, dwWidth, dwHeight, dwScale, dwRate, dwLength, dwEditCount;
    WCHAR szFileType[64];
} AVIFILEINFOW_t;

typedef struct IAVIFile_t IAVIFile_t;
typedef struct {
    HRESULT (WINAPI *QI)(IAVIFile_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAVIFile_t *);
    ULONG   (WINAPI *Release)(IAVIFile_t *);
    HRESULT (WINAPI *Info)(IAVIFile_t *, AVIFILEINFOW_t *, LONG);
    HRESULT (WINAPI *GetStream)(IAVIFile_t *, void **, DWORD, LONG);
} IAVIFileVtbl_t;
struct IAVIFile_t { const IAVIFileVtbl_t *lpVtbl; };

typedef struct MockAviStream_t MockAviStream_t;
typedef struct {
    HRESULT (WINAPI *QI)(MockAviStream_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockAviStream_t *);
    ULONG   (WINAPI *Release)(MockAviStream_t *);
    HRESULT (WINAPI *Create)(MockAviStream_t *, LPARAM, LPARAM);
    HRESULT (WINAPI *Info)(MockAviStream_t *, AVISTREAMINFOW_t *, LONG);
    LONG    (WINAPI *FindSample)(MockAviStream_t *, LONG, LONG);
    HRESULT (WINAPI *ReadFormat)(MockAviStream_t *, LONG, void *, LONG *);
    HRESULT (WINAPI *SetFormat)(MockAviStream_t *, LONG, void *, LONG);
    HRESULT (WINAPI *Read)(MockAviStream_t *, LONG, LONG, void *, LONG, LONG *, LONG *);
} MockAviStreamVtbl_t;
struct MockAviStream_t { const MockAviStreamVtbl_t *lpVtbl; LONG ref; IAVIFile_t *parent_to_drop; int info_calls; int grow_fmt; int read_fmt_calls; };

static HRESULT WINAPI mas_qi(MockAviStream_t *s, REFIID iid, void **o) { (void)iid; *o = s; InterlockedIncrement(&s->ref); return S_OK; }
static ULONG WINAPI mas_ar(MockAviStream_t *s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI mas_rel(MockAviStream_t *s) { return (ULONG)InterlockedDecrement(&s->ref); }
static HRESULT WINAPI mas_create(MockAviStream_t *s, LPARAM a, LPARAM b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI mas_info(MockAviStream_t *s, AVISTREAMINFOW_t *psi, LONG sz)
{
    s->info_calls++;
    if (s->parent_to_drop) {
        IAVIFile_t *f = s->parent_to_drop;
        s->parent_to_drop = NULL;
        f->lpVtbl->Release(f);
    }
    if (psi && sz >= (LONG)sizeof(*psi)) {
        memset(psi, 0, sizeof(*psi));
        psi->fccType = 0x73646976u; /* 'vids' */
        psi->dwScale = 1; psi->dwRate = 30; psi->dwLength = 10;
    }
    return S_OK;
}
static LONG WINAPI mas_find_sample(MockAviStream_t *s, LONG pos, LONG flags) { (void)s; (void)flags; return pos; }
static HRESULT WINAPI mas_read_format(MockAviStream_t *s, LONG pos, void *buf, LONG *pcb)
{
    (void)pos;
    s->read_fmt_calls++;
    if (!pcb) return E_POINTER;
    if (!buf) {
        *pcb = (LONG)sizeof(BITMAPINFOHEADER);
        return S_OK;
    }
    BITMAPINFOHEADER bih;
    memset(&bih, 0, sizeof(bih));
    bih.biSize = sizeof(bih);
    bih.biWidth = 16;
    bih.biHeight = 16;
    bih.biPlanes = 1;
    bih.biBitCount = 24;
    if (*pcb >= (LONG)sizeof(bih)) memcpy(buf, &bih, sizeof(bih));
    /* Adversarial guest stream reports a much larger format size on the second call */
    if (s->grow_fmt) *pcb = 4096;
    return S_OK;
}
static HRESULT WINAPI mas_set_format(MockAviStream_t *s, LONG pos, void *buf, LONG cb) { (void)s; (void)pos; (void)buf; (void)cb; return E_NOTIMPL; }
static HRESULT WINAPI mas_read(MockAviStream_t *s, LONG a, LONG b, void *c, LONG d, LONG *e, LONG *f) { (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; return E_NOTIMPL; }
static const MockAviStreamVtbl_t g_mas_vtbl = { mas_qi, mas_ar, mas_rel, mas_create, mas_info, mas_find_sample, mas_read_format, mas_set_format, mas_read };

static void test_avifil32(void)
{
    HMODULE hm = LoadLibraryA("avifil32.dll");
    CHECK(hm != NULL, "LoadLibrary avifil32");
    if (!hm) return;
    typedef void (WINAPI *pAVIFileInit)(void);
    typedef void (WINAPI *pAVIFileExit)(void);
    typedef HRESULT (WINAPI *pAVIMakeFileFromStreams)(IAVIFile_t **, int, void **);
    typedef void *(WINAPI *pAVIStreamGetFrameOpen)(void *, void *);
    pAVIFileInit init_fn = (pAVIFileInit)GetProcAddress(hm, "AVIFileInit");
    pAVIFileExit exit_fn = (pAVIFileExit)GetProcAddress(hm, "AVIFileExit");
    pAVIMakeFileFromStreams mk_fn = (pAVIMakeFileFromStreams)GetProcAddress(hm, "AVIMakeFileFromStreams");
    pAVIStreamGetFrameOpen gfo_fn = (pAVIStreamGetFrameOpen)GetProcAddress(hm, "AVIStreamGetFrameOpen");
    if (!init_fn || !mk_fn) return;
    init_fn();
    MockAviStream_t s1 = { &g_mas_vtbl, 1, NULL, 0, 0, 0 };
    MockAviStream_t s2 = { &g_mas_vtbl, 1, NULL, 0, 0, 0 };
    void *arr[2] = { &s1, &s2 };
    IAVIFile_t *f = NULL;
    HRESULT hr = mk_fn(&f, 2, arr);
    CHECK(hr == S_OK && f, "AVIMakeFileFromStreams hr=%#lx", (unsigned long)hr);
    if (f) {
        /* s1::Info drops last ref to f; without self-pin, loop over s2 is a heap UAF! */
        s1.parent_to_drop = f;
        AVIFILEINFOW_t fi;
        memset(&fi, 0, sizeof(fi));
        hr = f->lpVtbl->Info(f, &fi, (LONG)sizeof(fi));
        CHECK(hr == S_OK && s1.info_calls == 1 && s2.info_calls == 1,
              "TmpFileImpl::Info self-pin: hr=%#lx s1=%d s2=%d", (unsigned long)hr, s1.info_calls, s2.info_calls);
        CHECK(s1.ref == 1 && s2.ref == 1, "TmpFileImpl released cleanly: s1.ref=%ld s2.ref=%ld", s1.ref, s2.ref);
    }
    if (gfo_fn) {
        /* Review fix: GetFrameImpl::SetFormat must reject fmt_sz > alloc_sz from 2nd ReadFormat */
        MockAviStream_t gs = { &g_mas_vtbl, 1, NULL, 0, 1, 0 };
        void *gf = gfo_fn(&gs, NULL);
        CHECK(gf == NULL && gs.read_fmt_calls == 2 && gs.ref == 1,
              "avifil32 SetFormat fmt_sz growth rejected: gf=%p calls=%d ref=%ld", gf, gs.read_fmt_calls, gs.ref);
    }
    if (exit_fn) exit_fn();
}

/* ================================================================== H14P6B-13 (t2embed) */

static void test_t2embed(BYTE *gp)
{
    HMODULE hm = LoadLibraryA("t2embed.dll");
    CHECK(hm != NULL, "LoadLibrary t2embed");
    if (!hm) return;
    typedef LONG (WINAPI *pIsEn)(LPCSTR, BOOL *);
    typedef LONG (WINAPI *pEn)(LPCSTR, BOOL);
    pIsEn is_en = (pIsEn)GetProcAddress(hm, "TTIsEmbeddingEnabledForFacename");
    pEn en_fn = (pEn)GetProcAddress(hm, "TTEnableEmbeddingForFacename");
    CHECK(is_en && en_fn, "t2embed procs");
    if (!is_en || !en_fn) return;

    /* Unterminated string ending right at PAGE_NOACCESS boundary */
    memset(gp + 4096 - 16, 'A', 16);
    const char *bad_str = (const char *)(gp + 4096 - 16);
    BOOL enabled = FALSE;
    LONG r1 = is_en(bad_str, &enabled);
    CHECK(r1 == 0x0113 /* E_FACENAMEINVALID */, "TTIsEmbeddingEnabledForFacename unterminated r=%#lx", (unsigned long)r1);
    LONG r2 = en_fn(bad_str, TRUE);
    CHECK(r2 == 0x0113 /* E_FACENAMEINVALID */, "TTEnableEmbeddingForFacename unterminated r=%#lx", (unsigned long)r2);

    /* Valid string still works */
    CHECK(en_fn("ArialTestH14", FALSE) == 0, "TTEnableEmbeddingForFacename valid disable");
    CHECK(is_en("ArialTestH14", &enabled) == 0 && enabled == FALSE, "TTIsEmbeddingEnabledForFacename disabled");
    CHECK(en_fn("ArialTestH14", TRUE) == 0, "TTEnableEmbeddingForFacename valid re-enable");
}

/* ================================================================== H14P6B-14 & H14P6B-35 (mscms) */

typedef struct { DWORD dwType; void *pProfileData; DWORD cbDataSize; } PROFILE_t;
typedef struct {
    DWORD dwSize, dwVersion, dwFields;
    const char *pDeviceName;
    DWORD dwMediaType, dwDitheringMode, dwResolution[2], dwCMMType, dwClass, dwDataColorSpace, dwConnectionSpace;
    DWORD dwSignature, dwPlatform, dwProfileFlags, dwManufacturer, dwModel, dwAttributes[2], dwRenderingIntent, dwCreator, dwDeviceClass;
} ENUMTYPEA_t;

static void test_mscms(BYTE *gp, BYTE *nx_buf)
{
    HMODULE hm = LoadLibraryA("mscms.dll");
    CHECK(hm != NULL, "LoadLibrary mscms");
    if (!hm) return;

    typedef BOOL (WINAPI *pSetStdW)(LPCWSTR, DWORD, LPWSTR);
    typedef BOOL (WINAPI *pSetStdA)(LPCSTR, DWORD, LPSTR);
    typedef BOOL (WINAPI *pRegCmmW)(LPCWSTR, DWORD, LPCWSTR);
    typedef BOOL (WINAPI *pRegCmmA)(LPCSTR, DWORD, LPCSTR);
    typedef BOOL (WINAPI *pWcsGetPerUser)(LPCWSTR, DWORD, BOOL *);
    typedef BOOL (WINAPI *pWcsSetPerUser)(LPCWSTR, DWORD, BOOL);
    typedef HANDLE (WINAPI *pOpenW)(const PROFILE_t *, DWORD, DWORD, DWORD);
    typedef BOOL (WINAPI *pCloseP)(HANDLE);
    typedef HANDLE (WINAPI *pCreateMulti)(HANDLE *, DWORD, DWORD *, DWORD, DWORD, DWORD);
    typedef BOOL (WINAPI *pDeleteT)(HANDLE);
    typedef BOOL (WINAPI *pTransBm)(HANDLE, void *, DWORD, DWORD, DWORD, DWORD, void *, DWORD, DWORD, void *, LPARAM);
    typedef BOOL (WINAPI *pCheckBm)(HANDLE, void *, DWORD, DWORD, DWORD, DWORD, BYTE *, void *, LPARAM);
    typedef BOOL (WINAPI *pAssocW)(LPCWSTR, LPCWSTR, LPCWSTR);
    typedef BOOL (WINAPI *pDisassocW)(LPCWSTR, LPCWSTR, LPCWSTR);
    typedef BOOL (WINAPI *pEnumA)(LPCSTR, ENUMTYPEA_t *, BYTE *, DWORD *, DWORD *);

    pSetStdW set_std_w = (pSetStdW)GetProcAddress(hm, "SetStandardColorSpaceProfileW");
    pSetStdA set_std_a = (pSetStdA)GetProcAddress(hm, "SetStandardColorSpaceProfileA");
    pRegCmmW reg_cmm_w = (pRegCmmW)GetProcAddress(hm, "RegisterCMMW");
    pRegCmmA reg_cmm_a = (pRegCmmA)GetProcAddress(hm, "RegisterCMMA");
    pWcsGetPerUser wcs_get = (pWcsGetPerUser)GetProcAddress(hm, "WcsGetUsePerUserProfiles");
    pWcsSetPerUser wcs_set = (pWcsSetPerUser)GetProcAddress(hm, "WcsSetUsePerUserProfiles");
    pOpenW open_w = (pOpenW)GetProcAddress(hm, "OpenColorProfileW");
    pCloseP close_p = (pCloseP)GetProcAddress(hm, "CloseColorProfile");
    pCreateMulti create_mt = (pCreateMulti)GetProcAddress(hm, "CreateMultiProfileTransform");
    pDeleteT del_t = (pDeleteT)GetProcAddress(hm, "DeleteColorTransform");
    pTransBm trans_bm = (pTransBm)GetProcAddress(hm, "TranslateBitmapBits");
    pCheckBm check_bm = (pCheckBm)GetProcAddress(hm, "CheckBitmapBits");
    pAssocW assoc_w = (pAssocW)GetProcAddress(hm, "AssociateColorProfileWithDeviceW");
    pDisassocW disassoc_w = (pDisassocW)GetProcAddress(hm, "DisassociateColorProfileFromDeviceW");
    pEnumA enum_a = (pEnumA)GetProcAddress(hm, "EnumColorProfilesA");

    /* Unterminated WCHAR & char strings at guard boundary */
    memset(gp + 4096 - 16, 'X', 16);
    LPWSTR bad_w = (LPWSTR)(gp + 4096 - 16);
    LPSTR  bad_a = (LPSTR)(gp + 4096 - 16);
    BOOL bval = FALSE;
    if (set_std_w) CHECK(!set_std_w(NULL, 0x73524742u /* LCS_sRGB */, bad_w), "SetStandardColorSpaceProfileW bad_w");
    if (set_std_a) CHECK(!set_std_a(NULL, 0x73524742u, bad_a), "SetStandardColorSpaceProfileA bad_a");
    if (reg_cmm_w) CHECK(!reg_cmm_w(NULL, 0x54455354u, bad_w), "RegisterCMMW bad_w");
    if (reg_cmm_a) CHECK(!reg_cmm_a(NULL, 0x54455354u, bad_a), "RegisterCMMA bad_a");
    if (wcs_get)   CHECK(!wcs_get(bad_w, 0x10000u, &bval), "WcsGetUsePerUserProfiles bad_w");
    if (wcs_set)   CHECK(!wcs_set(bad_w, 0x10000u, TRUE), "WcsSetUsePerUserProfiles bad_w");

    /* NX callback check in TranslateBitmapBits / CheckBitmapBits */
    if (open_w && close_p && create_mt && del_t && trans_bm && check_bm) {
        WCHAR srgb[] = L"sRGB Color Space Profile.icm";
        PROFILE_t pr = { 1 /* PROFILE_FILENAME */, srgb, sizeof(srgb) };
        HANDLE hp = open_w(&pr, 1 /* PROFILE_READ */, 1, 3 /* OPEN_EXISTING */);
        CHECK(hp != NULL, "OpenColorProfileW sRGB err=%lu", GetLastError());
        if (hp) {
            HANDLE arr[2] = { hp, hp };
            DWORD intents[2] = { 0, 0 };
            HANDLE ht = create_mt(arr, 2, intents, 2, 0, 0);
            CHECK(ht != NULL, "CreateMultiProfileTransform err=%lu", GetLastError());
            if (ht) {
                BYTE src[16] = { 10, 20, 30, 0 }, dst[16] = { 0 }, res[4] = { 0 };
                /* BM_RGBTRIPLETS = 0x0002 */
                CHECK(!trans_bm(ht, src, 0x0002, 1, 1, 0, dst, 0x0002, 0, nx_buf, 0),
                      "TranslateBitmapBits must reject NX callback");
                CHECK(!check_bm(ht, src, 0x0002, 1, 1, 0, res, nx_buf, 0),
                      "CheckBitmapBits must reject NX callback");
                del_t(ht);
            }
            close_p(hp);
        }
    }

    /* H14P6B-35: EnumColorProfilesA returns ACP, not UTF-8 */
    if (assoc_w && disassoc_w && enum_a) {
        const WCHAR prof_w[] = { L'c', L'a', L'f', 0x00E9, L'_', L'h', L'1', L'4', L'.', L'i', L'c', L'm', 0 };
        const WCHAR dev_w[]  = L"H14_TEST_DEV_ACP";
        /* Create a minimal valid profile file in color dir so collect_matching_profiles finds it */
        typedef BOOL (WINAPI *pGetDirW)(LPCWSTR, LPWSTR, DWORD *);
        pGetDirW get_dir_w = (pGetDirW)GetProcAddress(hm, "GetColorDirectoryW");
        WCHAR dir[MAX_PATH] = { 0 };
        DWORD dsz = sizeof(dir);
        if (get_dir_w && get_dir_w(NULL, dir, &dsz)) {
            WCHAR full[MAX_PATH] = { 0 };
            lstrcpyW(full, dir);
            lstrcatW(full, L"\\");
            lstrcatW(full, prof_w);
            HANDLE fh = CreateFileW(full, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (fh != INVALID_HANDLE_VALUE) {
                BYTE icc[132];
                memset(icc, 0, sizeof(icc));
                icc[3] = 132;
                memcpy(icc + 16, "RGB ", 4);
                memcpy(icc + 36, "acsp", 4);
                DWORD wr = 0;
                WriteFile(fh, icc, sizeof(icc), &wr, NULL);
                CloseHandle(fh);

                assoc_w(NULL, prof_w, dev_w);
                ENUMTYPEA_t et;
                memset(&et, 0, sizeof(et));
                et.dwSize = sizeof(et);
                et.dwVersion = 0x0300;
                et.dwFields = 0x00000001u /* ET_DEVICENAME */;
                et.pDeviceName = "H14_TEST_DEV_ACP";
                char out[512] = { 0 };
                DWORD osz = sizeof(out), cnt = 0;
                BOOL ok = enum_a(NULL, &et, (BYTE *)out, &osz, &cnt);
                CHECK(ok && cnt >= 1, "EnumColorProfilesA ok=%d cnt=%lu err=%lu", ok, cnt, GetLastError());
                if (ok && cnt >= 1) {
                    /* In CP1252 (default ACP), U+00E9 is single byte 0xE9, NOT UTF-8 0xC3 0xA9 */
                    char expected_acp[64] = { 0 };
                    WideCharToMultiByte(CP_ACP, 0, prof_w, -1, expected_acp, sizeof(expected_acp), NULL, NULL);
                    CHECK(strcmp(out, expected_acp) == 0,
                          "H14P6B-35 EnumColorProfilesA ACP mismatch: got '%s' (byte3=%#x) expected '%s' (byte3=%#x)",
                          out, (unsigned)(BYTE)out[3], expected_acp, (unsigned)(BYTE)expected_acp[3]);
                }
                disassoc_w(NULL, prof_w, dev_w);
                DeleteFileW(full);
            }
        }
    }
}

/* ================================================================== H14P6B-15 (msacm_choose) */

#pragma pack(push, 1)
typedef struct {
    DWORD cbStruct, fdwStyle; HWND hwndOwner; void *pwfx; DWORD cbwfx; const char *pszTitle;
    char szTag[48], szItem[128]; char *pszName; DWORD cchName; DWORD fdwEnum; void *pwfxEnum;
    HINSTANCE hInstance; const char *pszTemplateName; LPARAM lCustData; void *pfnHook;
} ACMFC_A_t;
typedef struct {
    DWORD cbStruct, fdwStyle; HWND hwndOwner; void *pwfx; DWORD cbwfx; const WCHAR *pszTitle;
    WCHAR szTag[48], szItem[128]; WCHAR *pszName; DWORD cchName; DWORD fdwEnum; void *pwfxEnum;
    HINSTANCE hInstance; const WCHAR *pszTemplateName; LPARAM lCustData; void *pfnHook;
} ACMFC_W_t;
#pragma pack(pop)

static void test_msacm_choose(BYTE *gp)
{
    HMODULE hm = LoadLibraryA("msacm32.dll");
    CHECK(hm != NULL, "LoadLibrary msacm32");
    if (!hm) return;
    typedef UINT (WINAPI *pChooseA)(ACMFC_A_t *);
    typedef UINT (WINAPI *pChooseW)(ACMFC_W_t *);
    pChooseA choose_a = (pChooseA)GetProcAddress(hm, "acmFormatChooseA");
    pChooseW choose_w = (pChooseW)GetProcAddress(hm, "acmFormatChooseW");
    if (!choose_a || !choose_w) return;

    BYTE wfx[64] = { 0 };
    memset(gp + 4096 - 16, 'T', 16);

    /* Unterminated pszTitle must fail with MMSYSERR_INVALPARAM (11), not SIGSEGV */
    ACMFC_A_t ca;
    memset(&ca, 0, sizeof(ca));
    ca.cbStruct = sizeof(ca);
    ca.pwfx = wfx; ca.cbwfx = sizeof(wfx);
    ca.pszTitle = (const char *)(gp + 4096 - 16);
    UINT ra = choose_a(&ca);
    CHECK(ra == 11 /* MMSYSERR_INVALPARAM */, "acmFormatChooseA unterminated pszTitle r=%u", ra);

    ACMFC_W_t cw;
    memset(&cw, 0, sizeof(cw));
    cw.cbStruct = sizeof(cw);
    cw.pwfx = wfx; cw.cbwfx = sizeof(wfx);
    cw.pszTitle = (const WCHAR *)(gp + 4096 - 16);
    UINT rw = choose_w(&cw);
    CHECK(rw == 11 /* MMSYSERR_INVALPARAM */, "acmFormatChooseW unterminated pszTitle r=%u", rw);

    /* Unwritable pszName with cchName > 0 must fail with INVALPARAM (11) */
    memset(&cw, 0, sizeof(cw));
    cw.cbStruct = sizeof(cw);
    cw.pwfx = wfx; cw.cbwfx = sizeof(wfx);
    cw.pszName = (WCHAR *)(gp + 4096);
    cw.cchName = 16;
    rw = choose_w(&cw);
    CHECK(rw == 11 /* MMSYSERR_INVALPARAM */, "acmFormatChooseW unwritable pszName r=%u", rw);
}

/* ================================================================== H14P6B-16 (msdmo) */

static void test_msdmo(BYTE *gp)
{
    HMODULE hm = LoadLibraryA("msdmo.dll");
    CHECK(hm != NULL, "LoadLibrary msdmo");
    if (!hm) return;
    typedef HRESULT (WINAPI *pDMOGetName)(const GUID *, WCHAR *);
    typedef HRESULT (WINAPI *pDMOReg)(LPCWSTR, const GUID *, const GUID *, DWORD, DWORD, const void *, DWORD, const void *);
    typedef HRESULT (WINAPI *pDMOUnreg)(const GUID *, const GUID *);
    typedef HRESULT (WINAPI *pDMOEnum)(const GUID *, DWORD, DWORD, const void *, DWORD, const void *, void **);
    typedef HRESULT (WINAPI *pDMOGetTypes)(const GUID *, ULONG, ULONG *, void *, ULONG, ULONG *, void *);

    pDMOGetName get_name = (pDMOGetName)GetProcAddress(hm, "DMOGetName");
    pDMOReg reg_fn = (pDMOReg)GetProcAddress(hm, "DMORegister");
    pDMOUnreg unreg_fn = (pDMOUnreg)GetProcAddress(hm, "DMOUnregister");
    pDMOEnum enum_fn = (pDMOEnum)GetProcAddress(hm, "DMOEnum");
    pDMOGetTypes get_types = (pDMOGetTypes)GetProcAddress(hm, "DMOGetTypes");

    void *bad_ptr = gp + 4096; /* PAGE_NOACCESS */
    GUID g_test = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };
    WCHAR name_buf[80] = { 0 };

    if (get_name) {
        CHECK(get_name((const GUID *)bad_ptr, name_buf) == E_POINTER, "DMOGetName bad clsid");
        /* Valid builtin DMO CLSID (MP3 Decoder) with unwritable szName */
        GUID mp3 = { 0xBBEEA841, 0x0A63, 0x4F52, { 0xA7, 0xAB, 0xA9, 0xB3, 0xA8, 0x4E, 0xD3, 0x8A } };
        CHECK(get_name(&mp3, (WCHAR *)bad_ptr) == E_POINTER, "DMOGetName bad szName");
    }
    if (reg_fn) {
        CHECK(reg_fn(L"Test", (const GUID *)bad_ptr, &g_test, 0, 0, NULL, 0, NULL) == E_POINTER, "DMORegister bad clsid");
        memset(gp + 4096 - 16, 'D', 16);
        CHECK(reg_fn((LPCWSTR)(gp + 4096 - 16), &g_test, &g_test, 0, 0, NULL, 0, NULL) == E_POINTER, "DMORegister unterminated name");
        CHECK(reg_fn(L"Test", &g_test, &g_test, 0, 1, bad_ptr, 0, NULL) == E_POINTER, "DMORegister bad pInTypes");
    }
    if (unreg_fn) {
        CHECK(unreg_fn((const GUID *)bad_ptr, &g_test) == E_POINTER, "DMOUnregister bad clsid");
    }
    if (get_types) {
        ULONG sup = 0;
        CHECK(get_types((const GUID *)bad_ptr, 0, &sup, NULL, 0, NULL, NULL) == E_POINTER, "DMOGetTypes bad clsid");
        GUID mp3 = { 0xBBEEA841, 0x0A63, 0x4F52, { 0xA7, 0xAB, 0xA9, 0xB3, 0xA8, 0x4E, 0xD3, 0x8A } };
        CHECK(get_types(&mp3, 1, (ULONG *)bad_ptr, name_buf, 0, NULL, NULL) == E_POINTER, "DMOGetTypes bad pulSup");
        CHECK(get_types(&mp3, 1, &sup, bad_ptr, 0, NULL, NULL) == E_POINTER, "DMOGetTypes bad pInTypes");
    }
    if (enum_fn) {
        void *en = NULL;
        CHECK(enum_fn((const GUID *)bad_ptr, 0, 0, NULL, 0, NULL, &en) == E_POINTER, "DMOEnum bad cat");
        CHECK(enum_fn(&kGuidNull, 0, 0, NULL, 0, NULL, (void **)bad_ptr) == E_POINTER, "DMOEnum bad ppEnum");
        if (enum_fn(&kGuidNull, 0, 0, NULL, 0, NULL, &en) == S_OK && en) {
            typedef struct IEnumDMO_t IEnumDMO_t;
            typedef struct {
                HRESULT (WINAPI *QI)(IEnumDMO_t *, REFIID, void **);
                ULONG   (WINAPI *AddRef)(IEnumDMO_t *);
                ULONG   (WINAPI *Release)(IEnumDMO_t *);
                HRESULT (WINAPI *Next)(IEnumDMO_t *, DWORD, GUID *, WCHAR **, DWORD *);
            } IEnumDMOVtbl_t;
            struct IEnumDMO_t { const IEnumDMOVtbl_t *lpVtbl; };
            IEnumDMO_t *ed = (IEnumDMO_t *)en;
            DWORD got = 0;
            CHECK(ed->lpVtbl->Next(ed, 1, (GUID *)bad_ptr, NULL, &got) == E_POINTER, "IEnumDMO::Next bad pCLSID");
            GUID out_g;
            CHECK(ed->lpVtbl->Next(ed, 1, &out_g, NULL, (DWORD *)bad_ptr) == E_POINTER, "IEnumDMO::Next bad pcFetched");
            ed->lpVtbl->Release(ed);
        }
    }
}

/* ================================================================== H14P6B-17 (wintab32) */

static jmp_buf g_wt_jb;
static BOOL WINAPI wt_enum_jump(HANDLE h, LPARAM lp)
{
    (void)h; (void)lp;
    longjmp(g_wt_jb, 1);
    return TRUE;
}

static void test_wintab32(BYTE *nx_buf)
{
    HMODULE hm = LoadLibraryA("wintab32.dll");
    CHECK(hm != NULL, "LoadLibrary wintab32");
    if (!hm) return;
    typedef HANDLE (WINAPI *pMgrOpen)(HWND, UINT);
    typedef BOOL (WINAPI *pMgrClose)(HANDLE);
    typedef BOOL (WINAPI *pMgrEnum)(HANDLE, void *, LPARAM);
    typedef HANDLE (WINAPI *pMgrDefCtx)(HANDLE, BOOL);
    typedef BOOL (WINAPI *pWTClose)(HANDLE);

    pMgrOpen mopen = (pMgrOpen)GetProcAddress(hm, "WTMgrOpen");
    pMgrClose mclose = (pMgrClose)GetProcAddress(hm, "WTMgrClose");
    pMgrEnum menum = (pMgrEnum)GetProcAddress(hm, "WTMgrContextEnum");
    pMgrDefCtx mdef = (pMgrDefCtx)GetProcAddress(hm, "WTMgrDefContext");
    pWTClose wtclose = (pWTClose)GetProcAddress(hm, "WTClose");
    if (!mopen || !mclose || !menum) return;

    HANDLE hm_wt = mopen(NULL, 0x7FF0);
    CHECK(hm_wt != NULL, "WTMgrOpen");
    if (!hm_wt) return;
    HANDLE hctx = mdef ? mdef(hm_wt, TRUE) : NULL;

    /* Non-executable callback must return FALSE instead of DEP SIGSEGV */
    CHECK(!menum(hm_wt, nx_buf, 0), "WTMgrContextEnum must reject NX callback");

    /* Unwind out of callback must not crash or leak */
    if (hctx) {
        if (setjmp(g_wt_jb) == 0) {
            menum(hm_wt, (void *)wt_enum_jump, 0);
        }
        if (wtclose) wtclose(hctx);
    }
    mclose(hm_wt);
}

/* ================================================================== H14P6B-18 (mmio) */

static jmp_buf g_mmio_jb;
static LRESULT CALLBACK mmio_unwind_proc(char *info, UINT msg, LPARAM a, LPARAM b)
{
    (void)info; (void)a; (void)b;
    if (msg == 3 /* MMIOM_OPEN */ || msg == 6 /* MMIOM_RENAME */) {
        longjmp(g_mmio_jb, 1);
    }
    return 0;
}

static void test_mmio(BYTE *gp)
{
    HMODULE hm = LoadLibraryA("winmm.dll");
    CHECK(hm != NULL, "LoadLibrary winmm");
    if (!hm) return;
    typedef void *(WINAPI *pInstallA)(DWORD, void *, DWORD);
    typedef HANDLE (WINAPI *pOpenA)(char *, void *, DWORD);
    typedef UINT (WINAPI *pRenameA)(const char *, const char *, const void *, DWORD);
    typedef BOOL (WINAPI *pPlayA)(LPCSTR, HMODULE, DWORD);

    pInstallA inst = (pInstallA)GetProcAddress(hm, "mmioInstallIOProcA");
    pOpenA mopen = (pOpenA)GetProcAddress(hm, "mmioOpenA");
    pRenameA mren = (pRenameA)GetProcAddress(hm, "mmioRenameA");
    pPlayA playa = (pPlayA)GetProcAddress(hm, "PlaySoundA");
    if (!inst || !mopen || !mren) return;

    DWORD fcc = ('H') | ('1' << 8) | ('4' << 16) | ('U' << 24);
    void *r = inst(fcc, (void *)mmio_unwind_proc, 0x00010000u /* MMIO_INSTALLPROC */);
    CHECK(r == (void *)mmio_unwind_proc, "mmioInstallIOProcA install");

    /* Unwind out of MMIOM_OPEN: proc_entry::users MUST be released by UnwindUndo */
    if (setjmp(g_mmio_jb) == 0) {
        char path[] = "test.H14U+inner";
        mopen(path, NULL, 0);
    }
    void *rem1 = inst(fcc, NULL, 0x00020000u /* MMIO_REMOVEPROC */);
    CHECK(rem1 == (void *)mmio_unwind_proc, "H14P6B-18: mmioOpen unwind leaked proc_entry::users (REMOVEPROC=%p)", rem1);

    /* Reinstall and test MMIOM_RENAME unwind */
    r = inst(fcc, (void *)mmio_unwind_proc, 0x00010000u);
    CHECK(r == (void *)mmio_unwind_proc, "mmioInstallIOProcA reinstall");
    if (setjmp(g_mmio_jb) == 0) {
        mren("a.H14U+x", "b.H14U+y", NULL, 0);
    }
    void *rem2 = inst(fcc, NULL, 0x00020000u);
    CHECK(rem2 == (void *)mmio_unwind_proc, "H14P6B-18: mmioRename unwind leaked proc_entry::users (REMOVEPROC=%p)", rem2);

    /* PlaySoundA with unterminated string at guard page must not fault */
    if (playa) {
        memset(gp + 4096 - 16, 'P', 16);
        CHECK(!playa((LPCSTR)(gp + 4096 - 16), NULL, 0x00020000u /* SND_FILENAME */ | 0x00000002u /* SND_NODEFAULT */),
              "PlaySoundA unterminated string must return FALSE");
    }
}

/* ================================================================== H14P6B-35 (avicap32) */

static void test_avicap32(void)
{
    HMODULE hm = LoadLibraryA("avicap32.dll");
    CHECK(hm != NULL, "LoadLibrary avicap32");
    if (!hm) return;
    typedef HWND (WINAPI *pCapCreateW)(LPCWSTR, DWORD, int, int, int, int, HWND, int);
    pCapCreateW cap_create = (pCapCreateW)GetProcAddress(hm, "capCreateCaptureWindowW");
    if (!cap_create) return;

    HWND hw = cap_create(L"h14_cap", 0, 0, 0, 16, 16, NULL, 0);
    if (!hw) return; /* headless without windowing still ok if NULL */

    /* WM_CAP_FILE_SET_CAPTURE_FILEA = WM_USER + 20 = 0x414; GETA = 0x415; GETW = 0x479 */
    const WCHAR expected_w[] = { L'c', L'a', L'f', 0x00E9, L'.', L'a', L'v', L'i', 0 };
    char acp_in[32] = { 0 };
    WideCharToMultiByte(CP_ACP, 0, expected_w, -1, acp_in, sizeof(acp_in), NULL, NULL);

    CHECK(SendMessageA(hw, WM_USER + 20, 0, (LPARAM)acp_in) != 0, "WM_CAP_FILE_SET_CAPTURE_FILEA");
    WCHAR got_w[64] = { 0 };
    CHECK(SendMessageW(hw, WM_USER + 121, 64, (LPARAM)got_w) != 0, "WM_CAP_FILE_GET_CAPTURE_FILEW");
    CHECK(lstrcmpW(got_w, expected_w) == 0, "H14P6B-35 avicap32 SET_CAPTURE_FILEA -> GETW mismatch (got[3]=%#x exp=%#x)",
          (unsigned)got_w[3], (unsigned)expected_w[3]);

    char got_a[64] = { 0 };
    CHECK(SendMessageA(hw, WM_USER + 21, 64, (LPARAM)got_a) != 0, "WM_CAP_FILE_GET_CAPTURE_FILEA");
    CHECK(strcmp(got_a, acp_in) == 0, "H14P6B-35 avicap32 GET_CAPTURE_FILEA ACP mismatch (got[3]=%#x exp=%#x)",
          (unsigned)(BYTE)got_a[3], (unsigned)(BYTE)acp_in[3]);

    DestroyWindow(hw);
}

/* ================================================================== H14P6B-36 (mlang) */

static const GUID kCLSID_CMultiLanguage = { 0x275c23e2, 0x3747, 0x11d0, { 0x9f, 0xea, 0x00, 0xaa, 0x00, 0x3f, 0x86, 0x46 } };
static const GUID kIID_IMLangLineBreak  = { 0xf5be2ee1, 0xbfd7, 0x11d0, { 0xb1, 0x88, 0x00, 0xaa, 0x00, 0x38, 0xc9, 0x69 } };

typedef struct IMLangLB_t IMLangLB_t;
typedef struct {
    HRESULT (WINAPI *QI)(IMLangLB_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMLangLB_t *);
    ULONG   (WINAPI *Release)(IMLangLB_t *);
    void *BreakLineML;
    HRESULT (WINAPI *BreakLineW)(IMLangLB_t *, DWORD, const WCHAR *, LONG, LONG, LONG *, LONG *);
    HRESULT (WINAPI *BreakLineA)(IMLangLB_t *, DWORD, UINT, const char *, LONG, LONG, LONG *, LONG *);
} IMLangLBVtbl_t;
struct IMLangLB_t { const IMLangLBVtbl_t *lpVtbl; };

static void test_mlang(void)
{
    IMLangLB_t *lb = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CMultiLanguage, NULL, CLSCTX_INPROC_SERVER, &kIID_IMLangLineBreak, (void **)&lb);
    CHECK(hr == S_OK && lb, "CoCreateInstance IMLangLineBreakConsole hr=%#lx", (unsigned long)hr);
    if (!lb) return;

    LONG line_len = -1, skip_len = -1;
    hr = lb->lpVtbl->BreakLineA(lb, 0x0409, 1252, "", 0, 80, &line_len, &skip_len);
    CHECK(hr == S_OK && line_len == 0 && skip_len == 0,
          "H14P6B-36 BreakLineA len==0 hr=%#lx line=%ld skip=%ld", (unsigned long)hr, line_len, skip_len);
    lb->lpVtbl->Release(lb);
}

/* ================================================================== H14P6B-31 (dplay & d3drm) */

static const GUID kCLSID_DP8Peer = { 0x286f484d, 0x375e, 0x4458, { 0xa2, 0x72, 0xb1, 0x38, 0xe2, 0xf8, 0x0a, 0x6a } };
static const GUID kIID_IDP8Peer  = { 0x5102dacf, 0x241b, 0x11d3, { 0xae, 0xa7, 0x00, 0x60, 0x97, 0xb0, 0x14, 0x11 } };

typedef struct IDP8Peer_t IDP8Peer_t;
typedef struct {
    HRESULT (WINAPI *QI)(IDP8Peer_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDP8Peer_t *);
    ULONG   (WINAPI *Release)(IDP8Peer_t *);
    HRESULT (WINAPI *Initialize)(IDP8Peer_t *, void *, void *, DWORD);
    void *EnumServiceProviders, *CancelAsyncOperation, *Connect, *SendTo, *GetSendQueueInfo;
    HRESULT (WINAPI *Host)(IDP8Peer_t *, const void *, void **, DWORD, const void *, const void *, void *, DWORD);
    void *GetApplicationDesc, *SetApplicationDesc, *CreateGroup, *DestroyGroup, *AddPlayerToGroup, *RemovePlayerFromGroup;
    void *SetGroupInfo, *GetGroupInfo, *EnumPlayersAndGroups, *EnumGroupMembers, *SetPeerInfo, *GetPeerInfo;
    void *GetPeerAddress, *GetLocalHostAddresses;
    HRESULT (WINAPI *Close)(IDP8Peer_t *, DWORD);
} IDP8PeerVtbl_t;
struct IDP8Peer_t { const IDP8PeerVtbl_t *lpVtbl; };

static IDP8Peer_t *g_dp8_to_drop = NULL;
static int g_dp8_destroy_cb = 0;
static HRESULT WINAPI dp8_msg_cb(void *ctx, DWORD msg_id, void *msg)
{
    (void)ctx; (void)msg;
    if (msg_id == 0xFFFF0009u /* DPN_MSGID_DESTROY_PLAYER */ && g_dp8_to_drop) {
        g_dp8_destroy_cb++;
        IDP8Peer_t *p = g_dp8_to_drop;
        g_dp8_to_drop = NULL;
        p->lpVtbl->Release(p);
    }
    return S_OK;
}

static void test_dplay(void)
{
    IDP8Peer_t *peer = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DP8Peer, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Peer, (void **)&peer);
    CHECK(hr == S_OK && peer, "CoCreateInstance DP8Peer hr=%#lx", (unsigned long)hr);
    if (!peer) return;
    hr = peer->lpVtbl->Initialize(peer, NULL, (void *)dp8_msg_cb, 0);
    CHECK(hr == S_OK, "DP8Peer Initialize hr=%#lx", (unsigned long)hr);
    struct { DWORD dwSize, dwFlags; GUID guidInstance, guidApplication; DWORD dwMaxPlayers, dwCurrentPlayers; } app_desc;
    memset(&app_desc, 0, sizeof(app_desc));
    app_desc.dwSize = sizeof(app_desc);
    hr = peer->lpVtbl->Host(peer, &app_desc, NULL, 0, NULL, NULL, NULL, 0);
    CHECK(hr == S_OK, "DP8Peer Host hr=%#lx", (unsigned long)hr);
    g_dp8_to_drop = peer;
    hr = peer->lpVtbl->Close(peer, 0);
    CHECK(hr == S_OK && g_dp8_destroy_cb == 1, "DP8Peer Close self-pin hr=%#lx cb=%d", (unsigned long)hr, g_dp8_destroy_cb);
}

static const GUID kIID_ID3DRM3 = { 0x4516ec83, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };
static const GUID kIID_ID3DRMMeshBuilder3 = { 0x4516ec82, 0x8f20, 0x11d0, { 0x9b, 0x6d, 0x00, 0x00, 0xc0, 0x78, 0x1b, 0xc3 } };

static jmp_buf g_d3drm_jb;
static volatile int g_d3drm_armed = 0;
static volatile DWORD g_d3drm_exc = 0;
static LONG CALLBACK d3drm_veh(EXCEPTION_POINTERS *ep)
{
    if (g_d3drm_armed && (ep->ExceptionRecord->ExceptionCode == 0xE0140001u ||
                          ep->ExceptionRecord->ExceptionCode == 0xE0140002u)) {
        g_d3drm_exc = ep->ExceptionRecord->ExceptionCode;
        g_d3drm_armed = 0;
        longjmp(g_d3drm_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct UnwindStream_t UnwindStream_t;
typedef struct {
    HRESULT (WINAPI *QI)(UnwindStream_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(UnwindStream_t *);
    ULONG   (WINAPI *Release)(UnwindStream_t *);
    HRESULT (WINAPI *Read)(UnwindStream_t *, void *, ULONG, ULONG *);
} UnwindStreamVtbl_t;
struct UnwindStream_t { const UnwindStreamVtbl_t *lpVtbl; LONG ref; int read_calls; };
static HRESULT WINAPI us_qi(UnwindStream_t *s, REFIID iid, void **o) { (void)iid; *o = s; InterlockedIncrement(&s->ref); return S_OK; }
static ULONG WINAPI us_ar(UnwindStream_t *s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI us_rel(UnwindStream_t *s) { return (ULONG)InterlockedDecrement(&s->ref); }
static HRESULT WINAPI us_read(UnwindStream_t *s, void *pv, ULONG cb, ULONG *got)
{
    (void)pv; (void)cb;
    s->read_calls++;
    if (got) *got = 0;
    RaiseException(0xE0140001u, 0, 0, NULL);
    return E_FAIL;
}
static const UnwindStreamVtbl_t g_us_vtbl = { us_qi, us_ar, us_rel, us_read };

static int g_d3drm_texcb_calls = 0;
static HRESULT WINAPI d3drm_unwind_tex_cb(char *name, void *ctx, void **tex_out)
{
    (void)name; (void)ctx;
    g_d3drm_texcb_calls++;
    if (tex_out) *tex_out = NULL;
    RaiseException(0xE0140002u, 0, 0, NULL);
    return E_FAIL;
}

static void test_d3drm(BYTE *nx_buf)
{
    HMODULE hm = LoadLibraryA("d3drm.dll");
    CHECK(hm != NULL, "LoadLibrary d3drm");
    if (!hm) return;
    typedef HRESULT (WINAPI *pCreate)(void **);
    pCreate fn = (pCreate)GetProcAddress(hm, "Direct3DRMCreate");
    if (!fn) return;
    IUnknown *drm1 = NULL;
    HRESULT hr = fn((void **)&drm1);
    CHECK(hr == S_OK && drm1, "Direct3DRMCreate hr=%#lx", (unsigned long)hr);
    if (!drm1) return;

    typedef struct ID3DRM3_t ID3DRM3_t;
    typedef struct {
        HRESULT (WINAPI *QI)(ID3DRM3_t *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(ID3DRM3_t *);
        ULONG   (WINAPI *Release)(ID3DRM3_t *);
        void *CreateObject, *CreateFrame, *CreateMesh, *CreateMeshBuilder, *CreateFace, *CreateAnimation, *CreateAnimationSet;
        void *CreateTexture, *CreateLight, *CreateLightRGB, *CreateMaterial, *CreateDevice, *CreateDeviceFromSurface;
        void *CreateDeviceFromD3D, *CreateDeviceFromClipper, *CreateTextureFromSurface, *CreateShadow, *CreateViewport;
        void *CreateWrap, *CreateUserVisual, *LoadTexture, *LoadTextureFromResource, *SetSearchPath, *AddSearchPath;
        void *GetSearchPath, *SetDefaultTextureColors, *SetDefaultTextureShades, *GetDevices, *GetNamedObject;
        void *EnumerateObjects;
        HRESULT (WINAPI *Load)(ID3DRM3_t *, void *, void *, const GUID **, DWORD, DWORD, void *, void *, void *, void *, void *);
    } ID3DRM3Vtbl_t;
    struct ID3DRM3_t { const ID3DRM3Vtbl_t *lpVtbl; };

    ID3DRM3_t *drm3 = NULL;
    hr = IUnknown_QueryInterface(drm1, &kIID_ID3DRM3, (void **)&drm3);
    if (hr == S_OK && drm3) {
        const char xdata[] = "xof 0302txt 0032\nMesh m { 3; 0.0;0.0;0.0;, 1.0;0.0;0.0;, 0.0;1.0;0.0;; 1; 3;0,1,2;; }\n";
        struct { const void *ptr; DWORD size; } mem = { xdata, (DWORD)(sizeof(xdata) - 1) };
        const GUID *iids[1] = { &kIID_ID3DRMMeshBuilder3 };
        /* Non-executable load_cb must be rejected cleanly */
        hr = drm3->lpVtbl->Load(drm3, &mem, NULL, iids, 1, 2 /* D3DRMLOAD_FROMMEMORY */, nx_buf, NULL, NULL, NULL, NULL);
        CHECK(FAILED(hr), "H14P6B-31 d3drm Load must reject NX load_cb hr=%#lx", (unsigned long)hr);
        /* Non-executable tex_cb must be rejected cleanly */
        hr = drm3->lpVtbl->Load(drm3, &mem, NULL, iids, 1, 2 /* D3DRMLOAD_FROMMEMORY */, NULL, NULL, nx_buf, NULL, NULL);
        CHECK(FAILED(hr), "H14P6B-31 d3drm Load must reject NX tex_cb hr=%#lx", (unsigned long)hr);

        /* Review fix: SEH unwind out of IStream::Read & tex_cb must unwind roots/named/load_xnode cleanly */
        PVOID veh = AddVectoredExceptionHandler(1, d3drm_veh);
        if (veh) {
            UnwindStream_t us = { &g_us_vtbl, 1, 0 };
            int unwound = 0;
            g_d3drm_exc = 0;
            if (setjmp(g_d3drm_jb) == 0) {
                g_d3drm_armed = 1;
                (void)drm3->lpVtbl->Load(drm3, &us, NULL, iids, 1, 4 /* D3DRMLOAD_FROMSTREAM */, NULL, NULL, NULL, NULL, NULL);
                g_d3drm_armed = 0;
            } else {
                unwound = 1;
            }
            CHECK(unwound && g_d3drm_exc == 0xE0140001u && us.read_calls == 1,
                  "d3drm Load FROMSTREAM unwind: u=%d exc=%#lx calls=%d", unwound, (unsigned long)g_d3drm_exc, us.read_calls);

            const char xmat[] =
                "xof 0302txt 0032\n"
                "Frame f { Mesh m { 3; 0.0;0.0;0.0;, 1.0;0.0;0.0;, 0.0;1.0;0.0;; 1; 3;0,1,2;; "
                "MeshMaterialList { 1; 1; 0; Material { 1.0;1.0;1.0;1.0;; 0.0; 0.0;0.0;0.0;; 0.0;0.0;0.0;; "
                "TextureFilename { \"tex.bmp\"; } } } } }\n";
            struct { const void *ptr; DWORD size; } mem2 = { xmat, (DWORD)(sizeof(xmat) - 1) };
            unwound = 0;
            g_d3drm_exc = 0;
            g_d3drm_texcb_calls = 0;
            if (setjmp(g_d3drm_jb) == 0) {
                g_d3drm_armed = 1;
                (void)drm3->lpVtbl->Load(drm3, &mem2, NULL, iids, 1, 2 /* D3DRMLOAD_FROMMEMORY */,
                                         NULL, NULL, (void *)d3drm_unwind_tex_cb, NULL, NULL);
                g_d3drm_armed = 0;
            } else {
                unwound = 1;
            }
            CHECK(unwound && g_d3drm_exc == 0xE0140002u && g_d3drm_texcb_calls == 1,
                  "d3drm Load tex_cb unwind: u=%d exc=%#lx calls=%d", unwound, (unsigned long)g_d3drm_exc, g_d3drm_texcb_calls);
            RemoveVectoredExceptionHandler(veh);
        }
        drm3->lpVtbl->Release(drm3);
    }
    IUnknown_Release(drm1);
}

/* ================================================================== H14P6B-37 (icu) */

static void test_icu(void)
{
    HMODULE hm = LoadLibraryA("icu.dll");
    if (!hm) return;
    typedef int32_t (__cdecl *pFmtMsg)(const char *, const WCHAR *, int32_t, WCHAR *, int32_t, int32_t *, ...);
    pFmtMsg fmt = (pFmtMsg)GetProcAddress(hm, "u_formatMessage");
    if (!fmt) return;
    WCHAR pat[] = L"Val={0,number,integer}";
    WCHAR out[64] = { 0 };
    int32_t err = 0;
    int32_t n = fmt("en_US", pat, (int32_t)lstrlenW(pat), out, 64, &err, 42);
    CHECK(err <= 0 && n > 0 && lstrcmpW(out, L"Val=42") == 0,
          "icu u_formatMessage len>0 err=%d n=%d", (int)err, (int)n);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    BYTE *gp = alloc_guard_pair();
    BYTE *nx = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(gp != NULL && nx != NULL, "VirtualAlloc helpers");
    if (gp && nx) {
        memset(nx, 0xC3, 64); /* ret bytes in NX page */
        test_dmusic();
        test_avifil32();
        test_t2embed(gp);
        test_mscms(gp, nx);
        test_msacm_choose(gp);
        test_msdmo(gp);
        test_wintab32(nx);
        test_mmio(gp);
        test_avicap32();
        test_mlang();
        test_dplay();
        test_d3drm(nx);
        test_icu();
    }
    if (nx) VirtualFree(nx, 0, MEM_RELEASE);
    free_guard_pair(gp);
    CoUninitialize();
    if (g_fail) {
        printf("TEST_H14_P6B_MED_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H14_P6B_MED_1440 OK\n");
    return 0;
}
