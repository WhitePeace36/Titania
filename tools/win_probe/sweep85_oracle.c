/*
 * sweep85_oracle.c - Sweep Pack 85: D2D1-ImageSource-Orientation/NTFS-Reparse-Sparse/WER-TDH/MF-ByteStream-IStream/
 *                    Shell-Ordinals-UI Fuzzer #51
 *
 * Five stateful domains (200 x 5 = 1,000 steps):
 *   1. fuzz.d2d_imgsrc  (200 steps): Direct2D 1.3 on a WARP D3D11 device: ID2D1DeviceContext2::CreateImageSourceFromDxgi
 *                                    over BGRA/RGBA/NV12 textures (surface counts, color spaces, options) and
 *                                    CreateTransformedImageSource with every D2D1_ORIENTATION (incl. 0/9), scales,
 *                                    interpolation modes and options; GetSource/GetProperties, Offer/TryReclaim,
 *                                    GetImageLocalBounds, QI, and DrawImage onto a 16x16 target read back through a
 *                                    CPU_READ bitmap (pixel hash + covered pixel count)
 *   2. fuzz.reparse_sp  (200 steps): NTFS junctions (FSCTL_SET/GET/DELETE_REPARSE_POINT), CreateSymbolicLinkW file/dir/
 *                                    unprivileged, attribute/tag queries (GetFileAttributesExW, FindFirstFileW
 *                                    dwReserved0, FileAttributeTagInfo/FileStandardInfo), GetFinalPathNameByHandleW
 *                                    (all flag kinds, short buffers), invalid reparse buffers, sparse files
 *                                    (FSCTL_SET_SPARSE, SET_ZERO_DATA, QUERY_ALLOCATED_RANGES), GetCompressedFileSizeW
 *                                    and volume flags, all inside a fresh pack directory under %TEMP%
 *   3. fuzz.wer_tdh     (200 steps): wer.dll report handles (create/parameters/UI options/files/close, never submitted),
 *                                    report stores (open/count/keys/metadata V1-V3 two-call file names), kernel32
 *                                    WerRegister/UnregisterMemoryBlock/File and WerGet/SetFlags; tdh.dll provider
 *                                    enumeration, provider field information, manifests from memory and
 *                                    TdhGetEventInformation/TdhGetManifestEventInformation error paths
 *   4. fuzz.mf_bstr     (200 steps): Media Foundation byte streams (MFCreateTempFile, MFCreateMFByteStreamOnStream over
 *                                    an HGLOBAL stream) and IStream wrappers (MFCreateStreamOnMFByteStream(Ex)):
 *                                    Read/Write/Seek/SetSize/Stat/Clone/CopyTo/Commit/LockRegion and the raw
 *                                    IMFByteStream methods, Close, MFCreateAttributes/MFCreateMediaType item edge
 *                                    cases, GetRepresentation, MFValidateMediaTypeSize, local handler registration
 *   5. fuzz.sh_ord_ui   (200 steps): shlwapi #186 SHSimulateDrop (pack IDropTarget), #190 IUnknown_HandleIRestrict (pack
 *                                    service provider), #261/#262 SHCreate/DeleteTimerQueue, PathIsTemporaryW,
 *                                    shell32 SheRemoveQuotesW/SheShortenPathW, comctl32 #382 SmoothScrollWindow (pack
 *                                    scroll callback) and #414 MirrorIcon, oleaut32 SysAddRefString/SysReleaseString,
 *                                    urlmon #111 IsProtectedModeURL / #108 IsInternetESCEnabledLocal, uxtheme
 *                                    #1 QueryThemeServices / #29 CheckThemeSignature
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "noapi" rows so the pack always emits exactly 1,000 rows. Only deterministic fields
 * are logged: never pointers, handles, PIDs, temp paths (paths are logged as prefix class + the part below the pack
 * directory), volume serials, report keys, store contents, provider counts or the current time. No step writes
 * through a link and nothing is ever deleted recursively: cleanup removes the pack's own names one by one.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <ole2.h>
#include <propidl.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static uint64_t g_rng = 0x5357383553574545ULL;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

/* Each step reseeds from (domain seed, step): a result that differs from Windows changes later slot
 * state at most, never the random inputs of later steps. */
static void step_seed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
    (void)rng_next();
    (void)rng_next();
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

static uint32_t fnv_acc(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h;
}

static uint32_t wfnv(const WCHAR *s) { return s ? fnv_acc(2166136261u, s, wcslen(s) * sizeof(WCHAR)) : 0; }

/* Per-step guard: an exception the API leaves unhandled becomes an "exc:<code>" row instead of ending
 * the pack. Only error-severity system codes are caught. MSVC (the Windows CI build) uses SEH; MinGW
 * uses a first-chance VEH + longjmp limited to the main thread. */
static int step_catch(DWORD c)
{
    return (c & 0xE0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW;
}

static void step_exc(const char *key, DWORD code)
{
    char v[24];
    snprintf(v, sizeof(v), "exc:%08lX", (unsigned long)code);
    emit(key, v, "0", "-");
}

#ifdef _MSC_VER
#define STEP_TRY __try { for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) \
    { step_exc(k, GetExceptionCode()); }
#else
static volatile LONG g_step_armed;
static volatile DWORD g_step_code;
static DWORD g_main_tid;
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c) || GetCurrentThreadId() != g_main_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#endif

/* Typed function pointers are filled through memcpy so no FARPROC cast warnings appear. */
#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)

#define H(x) ((unsigned long)(x))
#define LOADORD(mod, var, ord) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), (LPCSTR)(ULONG_PTR)(ord)) : NULL; \
                                    memcpy(&(var), &fp_, sizeof(fp_)); } while (0)

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef HRESULT (STDMETHODCALLTYPE *PFN_QI)(void *, const GUID *, void **);
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }
static void com_clear(void **o) { com_rel(*o); *o = NULL; }
static HRESULT com_qi(void *o, const GUID *iid, void **out) { *out = NULL; return VCALL(o, 0, PFN_QI)(o, iid, out); }

static uint32_t afnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }

/* Round to an integer after scaling: float results are logged only quantized. */
static long qn(double x, double s)
{
    double y = x * s;
    if (y != y) return -2147483647L;
    if (y > 2e9) return 2000000000L;
    if (y < -2e9) return -2000000000L;
    return (long)(y < 0 ? y - 0.5 : y + 0.5);
}

/* Printable ASCII copy of a wide string (non-ASCII becomes '?'), for tag names and short values. */
static void w2a(const WCHAR *s, size_t n, char *o, size_t on)
{
    size_t i = 0;
    for (; s && i < n && s[i] && i + 1 < on; i++) o[i] = (s[i] >= 0x20 && s[i] < 0x7F) ? (char)s[i] : '?';
    o[i] = 0;
}

static const GUID SW_IID_Unknown = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };

/* =========================================================================
 * DOMAIN 1: d2d1 image sources from DXGI surfaces and transformed image sources on WARP (200 steps)
 * ========================================================================= */
static const GUID SW_IID_D2DFactory4 = { 0xbd4ec2d2, 0x0662, 0x4bee, { 0xba, 0x8e, 0x6f, 0x29, 0xf0, 0x32, 0xe0, 0x96 } };
static const GUID SW_IID_DXGIDevice = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
static const GUID SW_IID_DXGISurface = { 0xcafcb56c, 0x6ac3, 0x4889, { 0xbf, 0x47, 0x9e, 0x23, 0xbb, 0xd2, 0x60, 0xec } };
static const GUID SW_IID_D2DImage = { 0x65019f75, 0x8da2, 0x497c, { 0xb3, 0x2c, 0xdf, 0xa3, 0x4e, 0x48, 0xed, 0xe6 } };
static const GUID SW_IID_D2DBitmap = { 0xa2296057, 0xea42, 0x4099, { 0x98, 0x3b, 0x53, 0x9f, 0xb6, 0x50, 0x54, 0x26 } };

typedef struct { UINT32 w, h; } SW_SIZEU;
typedef struct { int fmt, alpha; float dpix, dpiy; int opts; void *cc; } SW_BMPPROPS1;
typedef struct { float x, y; } SW_PT2F;
typedef struct { float l, t, r, b; } SW_RECTF;
typedef struct { float r, g, b, a; } SW_COLF;
typedef struct { UINT32 pitch; BYTE *bits; } SW_MAPPED;
typedef struct { int orient; float sx, sy; int interp, opts; } SW_TISPROPS;
typedef struct { float m[6]; } SW_MAT32;
typedef struct { UINT Width, Height, MipLevels, ArraySize, Format, SampleCount, SampleQuality, Usage, BindFlags,
                 CPUAccessFlags, MiscFlags; } SW_TEX2D;
typedef struct { const void *mem; UINT pitch, slice; } SW_SUBRES;

static HRESULT (WINAPI *p_D2D1CreateFactory)(int, const GUID *, const void *, void **);
static HRESULT (WINAPI *p_D3D11CreateDevice)(void *, int, HMODULE, UINT, const int *, UINT, UINT, void **, int *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DMakeDevice)(void *, void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DMakeDC)(void *, int, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DMakeBitmap)(void *, SW_SIZEU, const void *, UINT32, const SW_BMPPROPS1 *, void **);
typedef void (STDMETHODCALLTYPE *PFN_SetPtr)(void *, void *);
typedef void (STDMETHODCALLTYPE *PFN_Void)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Hr)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_EndDraw)(void *, UINT64 *, UINT64 *);
typedef void (STDMETHODCALLTYPE *PFN_Clear)(void *, const SW_COLF *);
typedef void (STDMETHODCALLTYPE *PFN_SetXf)(void *, const SW_MAT32 *);
typedef void (STDMETHODCALLTYPE *PFN_DrawImage)(void *, void *, const SW_PT2F *, const SW_RECTF *, int, int);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Bounds)(void *, void *, SW_RECTF *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_FromDxgi)(void *, void **, UINT32, int, int, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_MakeTis)(void *, void *, const SW_TISPROPS *, void **);
typedef void (STDMETHODCALLTYPE *PFN_GetPtr)(void *, void **);
typedef void (STDMETHODCALLTYPE *PFN_GetTisProps)(void *, SW_TISPROPS *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_HrBool)(void *, BOOL *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_CopyBmp)(void *, const void *, void *, const void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Map)(void *, int, SW_MAPPED *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_MakeTex)(void *, const SW_TEX2D *, const SW_SUBRES *, void **);

/* vtable slots: ID2D1RenderTarget 4..56, ID2D1DeviceContext 57..91, DeviceContext1 92..94, DeviceContext2 95..105
 * (CreateImageSourceFromDxgi 100, CreateTransformedImageSource 105); ID2D1Bitmap1 CopyFromBitmap 8, Map 14,
 * Unmap 15; ID2D1ImageSource OfferResources 4, TryReclaimResources 5; ID2D1TransformedImageSource GetSource 4,
 * GetProperties 5; ID3D11Device CreateTexture2D 5. */
enum { F3_DEVICE = 28, DV2_DC = 12, RT_SETXF = 30, RT_CLEAR = 47, RT_BEGIN = 48, RT_END = 49, DC_BITMAP = 57,
       DC_LBOUNDS = 70, DC_TARGET = 74, DC_DRAWIMAGE = 83, DC2_FROMDXGI = 100, DC2_TIS = 105, BMP_COPY = 8,
       BMP_MAP = 14, BMP_UNMAP = 15, IS_OFFER = 4, IS_RECLAIM = 5, TIS_SOURCE = 4, TIS_PROPS = 5, D3D_TEX2D = 5 };

static struct {
    void *dev, *dxgi, *fac, *dev2, *dc, *target, *rb;
    void *tex[3], *surf[3];
    void *src[2];
    void *tis[2];
    int tis_src[2]; /* source slot a transformed source was built from (-1: none) */
} S1;

static const int kOrient[10] = { 1, 2, 3, 4, 5, 6, 7, 8, 0, 9 };
static const float kTisScale[6] = { 1.0f, 0.5f, 2.0f, 0.0f, -1.0f, 1.5f };

/* 8x4 source images: B/G/R ramps that make every flip and rotation distinguishable. */
static void imgsrc_textures(void)
{
    static BYTE px[8 * 4 * 4];
    static BYTE nv12[8 * 4 + 8 * 2];
    static const UINT kFmt[3] = { 87 /* B8G8R8A8_UNORM */, 28 /* R8G8B8A8_UNORM */, 103 /* NV12 */ };
    for (int y = 0; y < 4; y++) {
        for (int x = 0; x < 8; x++) {
            BYTE *p = px + (y * 8 + x) * 4;
            p[0] = (BYTE)(x * 32);
            p[1] = (BYTE)(y * 64);
            p[2] = (BYTE)((x ^ y) * 20 + 10);
            p[3] = 255;
            nv12[y * 8 + x] = (BYTE)(16 + x * 24 + y * 8);
        }
    }
    for (int i = 0; i < 16; i++) nv12[32 + i] = (BYTE)((i & 1) ? 96 + i * 4 : 160 - i * 4);
    for (int i = 0; i < 3; i++) {
        SW_TEX2D d = { 8, 4, 1, 1, kFmt[i], 1, 0, 0 /* DEFAULT */, 8 /* SHADER_RESOURCE */, 0, 0 };
        SW_SUBRES sr;
        sr.mem = i < 2 ? (const void *)px : (const void *)nv12;
        sr.pitch = i < 2 ? 32u : 8u;
        sr.slice = 0;
        if (SUCCEEDED(VCALL(S1.dev, D3D_TEX2D, PFN_MakeTex)(S1.dev, &d, &sr, &S1.tex[i])))
            com_qi(S1.tex[i], &SW_IID_DXGISurface, &S1.surf[i]);
    }
}

static void d2d_bounds(void *img, char *o, size_t on)
{
    SW_RECTF r;
    memset(&r, 0, sizeof(r));
    HRESULT hr = img ? VCALL(S1.dc, DC_LBOUNDS, PFN_Bounds)(S1.dc, img, &r) : E_POINTER;
    if (FAILED(hr)) snprintf(o, on, "b%08lX", H(hr));
    else snprintf(o, on, "%ld,%ld,%ld,%ld", qn(r.l, 1), qn(r.t, 1), qn(r.r, 1), qn(r.b, 1));
}

/* Draw img (or nothing) onto the cleared 16x16 target and hash the read-back pixels. */
static void d2d_draw(void *img, int interp, const SW_PT2F *off, const SW_MAT32 *xf, char *o, size_t on)
{
    static const SW_COLF bg = { 0.0f, 0.0f, 0.0f, 0.0f };
    static const SW_MAT32 ident = { { 1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f } };
    UINT64 t1 = 0, t2 = 0;
    SW_MAPPED m;
    VCALL(S1.dc, RT_BEGIN, PFN_Void)(S1.dc);
    VCALL(S1.dc, RT_SETXF, PFN_SetXf)(S1.dc, xf ? xf : &ident);
    VCALL(S1.dc, RT_CLEAR, PFN_Clear)(S1.dc, &bg);
    if (img) VCALL(S1.dc, DC_DRAWIMAGE, PFN_DrawImage)(S1.dc, img, off, NULL, interp, 0 /* SOURCE_OVER */);
    VCALL(S1.dc, RT_SETXF, PFN_SetXf)(S1.dc, &ident);
    HRESULT hr = VCALL(S1.dc, RT_END, PFN_EndDraw)(S1.dc, &t1, &t2);
    if (FAILED(hr)) { snprintf(o, on, "end%08lX", H(hr)); return; }
    hr = VCALL(S1.rb, BMP_COPY, PFN_CopyBmp)(S1.rb, NULL, S1.target, NULL);
    if (FAILED(hr)) { snprintf(o, on, "copy%08lX", H(hr)); return; }
    memset(&m, 0, sizeof(m));
    hr = VCALL(S1.rb, BMP_MAP, PFN_Map)(S1.rb, 1 /* READ */, &m);
    if (FAILED(hr) || !m.bits || m.pitch < 64) { snprintf(o, on, "map%08lX", H(hr)); return; }
    uint32_t h = 2166136261u;
    int cov = 0;
    for (int y = 0; y < 16; y++) {
        const BYTE *row = m.bits + (size_t)y * m.pitch;
        h = fnv_acc(h, row, 64);
        for (int x = 0; x < 16; x++) cov += row[x * 4 + 3] != 0;
    }
    VCALL(S1.rb, BMP_UNMAP, PFN_Hr)(S1.rb);
    snprintf(o, on, "%08lX/%d", H(h), cov);
}

static HRESULT tis_make(void *src, int orient, float sx, float sy, int interp, int opts, void **out)
{
    SW_TISPROPS p;
    p.orient = orient;
    p.sx = sx;
    p.sy = sy;
    p.interp = interp;
    p.opts = opts;
    *out = NULL;
    return VCALL(S1.dc, DC2_TIS, PFN_MakeTis)(S1.dc, src, &p, out);
}

static void imgsrc_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    int s = (int)(a & 1);
    char bo[64], dr[48];
    if (op == 0) {
        /* surface sets: BGRA, RGBA, NV12, none, BGRA+RGBA, NV12+NV12, BGRA x3 */
        static const int kSet[7][3] = { { 0, -1, -1 }, { 1, -1, -1 }, { 2, -1, -1 }, { -1, -1, -1 }, { 0, 1, -1 },
                                        { 2, 2, -1 }, { 0, 0, 0 } };
        static const int kCs[6] = { 0, 1, 2, 7, 6, -1 };
        int set = (int)(b % 7), cs = kCs[c % 6], opt = (int)(d % 3);
        void *arr[3] = { NULL, NULL, NULL };
        UINT32 n = 0;
        for (int i = 0; i < 3 && kSet[set][i] >= 0; i++) {
            arr[n] = S1.surf[kSet[set][i]];
            if (!arr[n]) { snprintf(v, vn, "fromdxgi:set%d:nosurf", set); return; }
            n++;
        }
        void *img = NULL;
        HRESULT hr = VCALL(S1.dc, DC2_FROMDXGI, PFN_FromDxgi)(S1.dc, arr, n, cs, opt, &img);
        if (SUCCEEDED(hr) && img) { com_clear(&S1.src[s]); S1.src[s] = img; }
        else com_rel(img);
        d2d_bounds(SUCCEEDED(hr) ? S1.src[s] : NULL, bo, sizeof(bo));
        snprintf(v, vn, "fromdxgi:s%d,set%d,cs%d,o%d:%08lX:%s", s, set, cs, opt, H(hr), SUCCEEDED(hr) ? bo : "-");
    } else if (op == 1 || op == 9) {
        static const float kBig[4] = { 0.001f, 10000.0f, 3.0f, 0.25f };
        int t = (int)((a >> 1) & 1), orient = op == 9 ? ((b & 1) ? 8 : 6) : kOrient[b % 10];
        float sx = op == 9 ? kBig[c % 4] : kTisScale[c % 6], sy = op == 9 ? kBig[(c >> 4) % 4] : kTisScale[(c >> 4) % 6];
        int interp = op == 9 ? 1 : (int)(d % 7), opts = op == 9 ? 0 : (int)((d >> 4) % 3);
        if (!S1.src[s] && !(b & 0x100)) { snprintf(v, vn, "tis:s%d:nosrc", s); return; }
        void *img = NULL;
        HRESULT hr = tis_make(S1.src[s], orient, sx, sy, interp, opts, &img);
        if (SUCCEEDED(hr) && img) { com_clear(&S1.tis[t]); S1.tis[t] = img; S1.tis_src[t] = s; }
        else com_rel(img);
        if (FAILED(hr)) {
            snprintf(v, vn, "tis:t%d,s%d%s,o%d,sx%ld,sy%ld,i%d,f%d:%08lX", t, s, S1.src[s] ? "" : "null", orient,
                     qn(sx, 1000), qn(sy, 1000), interp, opts, H(hr));
            return;
        }
        SW_TISPROPS p;
        memset(&p, 0, sizeof(p));
        VCALL(S1.tis[t], TIS_PROPS, PFN_GetTisProps)(S1.tis[t], &p);
        d2d_bounds(S1.tis[t], bo, sizeof(bo));
        snprintf(v, vn, "tis:t%d,s%d,o%d,sx%ld,sy%ld,i%d,f%d:ok:props%d,%ld,%ld,%d,%d:%s", t, s, orient, qn(sx, 1000),
                 qn(sy, 1000), interp, opts, p.orient, qn(p.sx, 1000), qn(p.sy, 1000), p.interp, p.opts, bo);
    } else if (op == 2 || op == 8 || op == 11) {
        static const SW_PT2F kOff[4] = { { 0.0f, 0.0f }, { 1.0f, 2.0f }, { -3.0f, 0.0f }, { 0.5f, 0.5f } };
        static const SW_MAT32 kRot = { { 0.0f, 1.0f, -1.0f, 0.0f, 16.0f, 0.0f } };
        int t = (int)((a >> 1) & 1), interp = (int)(c % 7), k = (int)(d % 5);
        void *img = op == 8 ? S1.src[s] : S1.tis[t];
        d2d_draw(img, interp, k < 4 ? &kOff[k] : NULL, op == 11 ? &kRot : NULL, dr, sizeof(dr));
        snprintf(v, vn, "%s:%c%d,i%d,off%d:%s:%s", op == 2 ? "draw" : op == 8 ? "drawsrc" : "drawrot", op == 8 ? 's' : 't',
                 op == 8 ? s : t, interp, k, img ? "img" : "none", dr);
    } else if (op == 3) {
        char b1[64], b2[64];
        d2d_bounds(S1.tis[s], bo, sizeof(bo));
        d2d_bounds(S1.src[s], b1, sizeof(b1));
        d2d_bounds(S1.target, b2, sizeof(b2));
        snprintf(v, vn, "bounds:%d:t%s:s%s:tg%s", s, bo, b1, b2);
    } else if (op == 4) {
        if (!S1.src[s]) { snprintf(v, vn, "offer:s%d:nosrc", s); return; }
        HRESULT h1 = (b & 1) ? VCALL(S1.src[s], IS_OFFER, PFN_Hr)(S1.src[s]) : S_FALSE;
        BOOL disc = 7;
        HRESULT h2 = (b & 2) ? VCALL(S1.src[s], IS_RECLAIM, PFN_HrBool)(S1.src[s], &disc) : S_FALSE;
        snprintf(v, vn, "offer:s%d,%lu:%08lX:%08lX,%d", s, H(b & 3), H(h1), H(h2), (b & 2) ? disc : -1);
    } else if (op == 5) {
        void *o1 = NULL, *o2 = NULL, *o3 = NULL;
        void *obj = (b & 1) ? S1.tis[s] : S1.src[s];
        if (!obj) { snprintf(v, vn, "qi:%c%d:none", (b & 1) ? 't' : 's', s); return; }
        HRESULT h1 = com_qi(obj, &SW_IID_D2DImage, &o1), h2 = com_qi(obj, &SW_IID_D2DBitmap, &o2);
        HRESULT h3 = com_qi(obj, &SW_IID_Unknown, &o3);
        snprintf(v, vn, "qi:%c%d:img%08lX,bmp%08lX,unk%08lX", (b & 1) ? 't' : 's', s, H(h1), H(h2), H(h3));
        com_rel(o1);
        com_rel(o2);
        com_rel(o3);
    } else if (op == 6) {
        /* every EXIF orientation on the same source: 6 (90 cw) and 8 (270 cw) must differ */
        if (!S1.src[s]) { snprintf(v, vn, "orients:s%d:nosrc", s); return; }
        size_t n = (size_t)snprintf(v, vn, "orients:s%d,i%lu", s, H(c % 6));
        for (int o = 1; o <= 8 && n < vn; o++) {
            void *img = NULL;
            HRESULT hr = tis_make(S1.src[s], o, 1.0f, 1.0f, (int)(c % 6), 0, &img);
            if (FAILED(hr) || !img) { n += (size_t)snprintf(v + n, vn - n, "|%d:%08lX", o, H(hr)); com_rel(img); continue; }
            SW_RECTF r;
            memset(&r, 0, sizeof(r));
            VCALL(S1.dc, DC_LBOUNDS, PFN_Bounds)(S1.dc, img, &r);
            d2d_draw(img, 0, NULL, NULL, dr, sizeof(dr));
            if (n < vn) n += (size_t)snprintf(v + n, vn - n, "|%d:%ldx%ld:%.4s", o, qn(r.r - r.l, 1), qn(r.b - r.t, 1), dr);
            com_rel(img);
        }
    } else if (op == 7) {
        int t = (b & 1) != 0;
        if (t) { com_clear(&S1.tis[s]); S1.tis_src[s] = -1; }
        else com_clear(&S1.src[s]);
        snprintf(v, vn, "release:%c%d", t ? 't' : 's', s);
    } else {
        /* op 10: GetSource/GetProperties, also after the creating slot was released or replaced */
        if (!S1.tis[s]) { snprintf(v, vn, "getsrc:t%d:none", s); return; }
        void *src = NULL;
        SW_TISPROPS p;
        memset(&p, 0, sizeof(p));
        VCALL(S1.tis[s], TIS_SOURCE, PFN_GetPtr)(S1.tis[s], &src);
        VCALL(S1.tis[s], TIS_PROPS, PFN_GetTisProps)(S1.tis[s], &p);
        int ts = S1.tis_src[s];
        d2d_bounds(src, bo, sizeof(bo));
        snprintf(v, vn, "getsrc:t%d:%s,same%d:%s:props%d,%ld,%ld,%d,%d", s, src ? "src" : "null",
                 ts >= 0 && src == S1.src[ts], bo, p.orient, qn(p.sx, 1000), qn(p.sy, 1000), p.interp, p.opts);
        com_rel(src);
    }
}

static void fuzz_d2d_imgsrc(void)
{
    const uint64_t seed = 0x8501D2D1150C0001ULL;
    HMODULE md = LoadLibraryA("d2d1.dll"), m3 = LoadLibraryA("d3d11.dll");
    char stage[48];
    LOAD(md, D2D1CreateFactory);
    LOAD(m3, D3D11CreateDevice);
    memset(&S1, 0, sizeof(S1));
    S1.tis_src[0] = S1.tis_src[1] = -1;
    snprintf(stage, sizeof(stage), "noapi:%d%d", p_D2D1CreateFactory != NULL, p_D3D11CreateDevice != NULL);
    int ok = 0;
    if (p_D2D1CreateFactory && p_D3D11CreateDevice) {
        SW_SIZEU sz = { 16, 16 };
        SW_BMPPROPS1 tp = { 87 /* B8G8R8A8_UNORM */, 1 /* PREMULTIPLIED */, 96.0f, 96.0f, 1 /* TARGET */, NULL };
        SW_BMPPROPS1 rp = { 87, 1, 96.0f, 96.0f, 6 /* CPU_READ | CANNOT_DRAW */, NULL };
        HRESULT hr = p_D3D11CreateDevice(NULL, 5 /* WARP */, NULL, 0x20 /* BGRA_SUPPORT */, NULL, 0, 7, &S1.dev, NULL, NULL);
        int st = 1;
        if (SUCCEEDED(hr)) { st++; hr = com_qi(S1.dev, &SW_IID_DXGIDevice, &S1.dxgi); }
        if (SUCCEEDED(hr)) { st++; hr = p_D2D1CreateFactory(0 /* SINGLE_THREADED */, &SW_IID_D2DFactory4, NULL, &S1.fac); }
        if (SUCCEEDED(hr)) { st++; hr = VCALL(S1.fac, F3_DEVICE, PFN_D2DMakeDevice)(S1.fac, S1.dxgi, &S1.dev2); }
        if (SUCCEEDED(hr)) { st++; hr = VCALL(S1.dev2, DV2_DC, PFN_D2DMakeDC)(S1.dev2, 0, &S1.dc); }
        if (SUCCEEDED(hr)) { st++; hr = VCALL(S1.dc, DC_BITMAP, PFN_D2DMakeBitmap)(S1.dc, sz, NULL, 0, &tp, &S1.target); }
        if (SUCCEEDED(hr)) { st++; hr = VCALL(S1.dc, DC_BITMAP, PFN_D2DMakeBitmap)(S1.dc, sz, NULL, 0, &rp, &S1.rb); }
        if (SUCCEEDED(hr)) {
            VCALL(S1.dc, DC_TARGET, PFN_SetPtr)(S1.dc, S1.target);
            imgsrc_textures();
        }
        ok = SUCCEEDED(hr) && S1.target && S1.rb;
        snprintf(stage, sizeof(stage), "nodev:%d:%08lX", st, H(hr));
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.d2d_imgsrc.%03d", step);
        step_seed(seed, step);
        uint32_t r0 = rng_u32(12), a0 = rng_u32(65536), b0 = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        /* start from a BGRA source in both slots */
        uint32_t op = step < 2 ? 0 : r0, b = step < 2 ? 0 : b0;
        volatile uint32_t a = step < 2 ? (uint32_t)step : a0; /* volatile: live across setjmp */
        STEP_TRY
        if (!ok) { emit(k, stage, "0", "-"); continue; }
        imgsrc_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (S1.dc) VCALL(S1.dc, DC_TARGET, PFN_SetPtr)(S1.dc, NULL);
    for (int i = 0; i < 2; i++) { com_clear(&S1.tis[i]); com_clear(&S1.src[i]); }
    for (int i = 0; i < 3; i++) { com_clear(&S1.surf[i]); com_clear(&S1.tex[i]); }
    com_clear(&S1.rb);
    com_clear(&S1.target);
    com_clear(&S1.dc);
    com_clear(&S1.dev2);
    com_clear(&S1.fac);
    com_clear(&S1.dxgi);
    com_clear(&S1.dev);
}

/* =========================================================================
 * DOMAIN 2: NTFS reparse points (junctions, symlinks) and sparse files in a pack directory (200 steps)
 * ========================================================================= */
#define SW_TAG_MOUNT 0xA0000003u
#define SW_TAG_SYMLINK 0xA000000Cu
#define SW_FSCTL_SET_RP 0x000900A4u
#define SW_FSCTL_GET_RP 0x000900A8u
#define SW_FSCTL_DEL_RP 0x000900ACu
#define SW_FSCTL_SET_SPARSE 0x000900C4u
#define SW_FSCTL_ZERO_DATA 0x000980C8u
#define SW_FSCTL_QUERY_RANGES 0x000940CFu
#define RP_PATH (MAX_PATH + 48)

static struct {
    WCHAR base[RP_PATH];
    WCHAR leaf[40];
    WCHAR root[8];
    int ok;
    union { ULONG align; BYTE b[16384]; } buf;
} S2;

static const WCHAR *const kRpSlot[3] = { L"l0", L"l1", L"l2" };

static void rp_full(WCHAR *o, const WCHAR *name)
{
    _snwprintf(o, RP_PATH, L"%ls\\%ls", S2.base, name);
    o[RP_PATH - 1] = 0;
}

static void put16(BYTE *p, size_t v) { USHORT x = (USHORT)v; memcpy(p, &x, 2); }
static void put32(BYTE *p, ULONG v) { memcpy(p, &v, 4); }
static USHORT get16(const BYTE *p) { USHORT x; memcpy(&x, p, 2); return x; }
static ULONG get32(const BYTE *p) { ULONG x; memcpy(&x, p, 4); return x; }

/* Mount point (16-byte header) or symlink (20-byte header with flags) reparse buffer; returns its size or 0. */
static DWORD rp_build(ULONG tag, const WCHAR *subst, const WCHAR *print, int symlink, ULONG flags)
{
    size_t sl = wcslen(subst) * 2, pl = wcslen(print) * 2, hdr = symlink ? 20 : 16;
    size_t total = hdr + sl + 2 + pl + 2;
    BYTE *b = S2.buf.b;
    if (total > sizeof(S2.buf.b)) return 0;
    memset(b, 0, total);
    put32(b, tag);
    put16(b + 4, total - 8);
    put16(b + 8, 0);
    put16(b + 10, sl);
    put16(b + 12, sl + 2);
    put16(b + 14, pl);
    if (symlink) put32(b + 16, flags);
    memcpy(b + hdr, subst, sl);
    memcpy(b + hdr + sl + 2, print, pl);
    return (DWORD)total;
}

/* Shape of a path the system returned: prefix class + the part below the pack directory (relative targets as-is). */
static void rp_shape(const WCHAR *s, size_t n, char *o, size_t on)
{
    char cls = 'r', tail[64];
    size_t ll = wcslen(S2.leaf);
    const WCHAR *t = NULL;
    if (n >= 4 && !wcsncmp(s, L"\\\\?\\", 4))
        cls = (n >= 11 && !_wcsnicmp(s + 4, L"Volume{", 7)) ? 'V' : (n >= 8 && !_wcsnicmp(s + 4, L"UNC\\", 4)) ? 'U' : 'D';
    else if (n >= 4 && !wcsncmp(s, L"\\??\\", 4)) cls = 'N';
    else if (n >= 8 && !_wcsnicmp(s, L"\\Device\\", 8)) cls = 'K';
    else if (n >= 1 && s[0] == L'\\') cls = 'R';
    else if (n >= 3 && s[1] == L':' && s[2] == L'\\') cls = 'A';
    for (size_t i = 0; i + ll <= n; i++) if (!_wcsnicmp(s + i, S2.leaf, ll)) t = s + i + ll;
    if (t) w2a(t, n - (size_t)(t - s), tail, sizeof(tail));
    else if (cls == 'r') w2a(s, n, tail, sizeof(tail));
    else snprintf(tail, sizeof(tail), "~");
    snprintf(o, on, "%c%s", cls, tail);
}

static HANDLE rp_open(const WCHAR *p, DWORD access, int no_follow)
{
    return CreateFileW(p, access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                       FILE_FLAG_BACKUP_SEMANTICS | (no_follow ? FILE_FLAG_OPEN_REPARSE_POINT : 0), NULL);
}

static void rp_unlink(const WCHAR *p)
{
    if (!RemoveDirectoryW(p)) DeleteFileW(p);
}

static void rp_write_file(const WCHAR *name, const char *text)
{
    WCHAR p[RP_PATH];
    DWORD w = 0;
    rp_full(p, name);
    HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    WriteFile(h, text, (DWORD)strlen(text), &w, NULL);
    CloseHandle(h);
}

static const char *rp_ok(BOOL r, DWORD e, char *o, size_t on)
{
    if (r) snprintf(o, on, "1");
    else snprintf(o, on, "0/%lu", H(e));
    return o;
}

static void rp_target(int k, WCHAR *subst, WCHAR *print)
{
    static const WCHAR *const kT[4] = { L"t", L"nx", L"f.txt", L"t" };
    WCHAR p[RP_PATH];
    rp_full(p, kT[k & 3]);
    if (k == 3) { wcscpy(subst, L"t"); wcscpy(print, L"t"); return; } /* not an NT path */
    _snwprintf(subst, RP_PATH + 8, L"\\??\\%ls", p);
    subst[RP_PATH + 7] = 0;
    wcscpy(print, p);
}

static void rp_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    WCHAR p[RP_PATH], subst[RP_PATH + 8], print[RP_PATH + 8];
    char r1[24], r2[24], r3[24];
    int s = (int)(a % 3);
    DWORD br = 0;
    rp_full(p, kRpSlot[s]);
    if (op == 0) {
        int k = (int)(b % 4);
        BOOL mk = CreateDirectoryW(p, NULL);
        DWORD e0 = GetLastError();
        HANDLE h = rp_open(p, GENERIC_WRITE, 1);
        if (h == INVALID_HANDLE_VALUE) {
            snprintf(v, vn, "junc:l%d,t%d:mk%s:open%lu", s, k, rp_ok(mk, e0, r1, sizeof(r1)), H(GetLastError()));
            return;
        }
        rp_target(k, subst, print);
        DWORD n = rp_build(SW_TAG_MOUNT, subst, print, 0, 0);
        BOOL r = DeviceIoControl(h, SW_FSCTL_SET_RP, S2.buf.b, n, NULL, 0, &br, NULL);
        DWORD e = GetLastError();
        CloseHandle(h);
        snprintf(v, vn, "junc:l%d,t%d:mk%s:set%s:attr%lX", s, k, rp_ok(mk, e0, r1, sizeof(r1)), rp_ok(r, e, r2, sizeof(r2)),
                 H(GetFileAttributesW(p)));
    } else if (op == 1) {
        static const DWORD kFl[4] = { 0, 1 /* DIRECTORY */, 2 /* ALLOW_UNPRIVILEGED_CREATE */, 3 };
        int k = (int)(b % 6);
        WCHAR tgt[RP_PATH];
        if (k == 0) wcscpy(tgt, L"t");
        else if (k == 1) wcscpy(tgt, L"f.txt");
        else if (k == 2) rp_full(tgt, L"t");
        else if (k == 3) rp_full(tgt, L"f.txt");
        else if (k == 4) wcscpy(tgt, L"nx");
        else wcscpy(tgt, L"..\\nope\\x");
        rp_unlink(p);
        SetLastError(0);
        BOOLEAN r = CreateSymbolicLinkW(p, tgt, kFl[c % 4]);
        DWORD e = GetLastError();
        snprintf(v, vn, "symlink:l%d,t%d,f%lu:%s:attr%lX", s, k, H(kFl[c % 4]), rp_ok(r != 0, e, r1, sizeof(r1)),
                 H(GetFileAttributesW(p)));
    } else if (op == 2) {
        static const DWORD kOut[4] = { 4, 8, 20, sizeof(S2.buf.b) };
        DWORD on = kOut[b % 4];
        HANDLE h = rp_open(p, FILE_READ_ATTRIBUTES, 1);
        if (h == INVALID_HANDLE_VALUE) { snprintf(v, vn, "getrp:l%d:open%lu", s, H(GetLastError())); return; }
        memset(S2.buf.b, 0xCC, 64);
        BOOL r = DeviceIoControl(h, SW_FSCTL_GET_RP, NULL, 0, S2.buf.b, on, &br, NULL);
        DWORD e = GetLastError();
        CloseHandle(h);
        ULONG tag = br >= 4 ? get32(S2.buf.b) : 0;
        char brs[16], sn[80] = "-", pn[80] = "-";
        if (br <= 24) snprintf(brs, sizeof(brs), "%lu", H(br));
        else snprintf(brs, sizeof(brs), "L");
        if (r && (tag == SW_TAG_MOUNT || tag == SW_TAG_SYMLINK)) {
            size_t hdr = tag == SW_TAG_SYMLINK ? 20 : 16;
            const BYTE *pb = S2.buf.b + hdr;
            USHORT so = get16(S2.buf.b + 8), sl = get16(S2.buf.b + 10), po = get16(S2.buf.b + 12), pl = get16(S2.buf.b + 14);
            if (hdr + so + sl <= br && hdr + po + pl <= br) {
                WCHAR tmp[RP_PATH + 8];
                size_t n1 = sl / 2 < RP_PATH ? sl / 2 : RP_PATH, n2 = pl / 2 < RP_PATH ? pl / 2 : RP_PATH;
                memcpy(tmp, pb + so, n1 * 2);
                rp_shape(tmp, n1, sn, sizeof(sn));
                memcpy(tmp, pb + po, n2 * 2);
                rp_shape(tmp, n2, pn, sizeof(pn));
            }
            if (tag == SW_TAG_SYMLINK) snprintf(sn + strlen(sn), sizeof(sn) - strlen(sn), "/f%lu", H(get32(S2.buf.b + 16)));
        }
        snprintf(v, vn, "getrp:l%d,o%lu:%s:br%s:tag%08lX:%s|%s", s, H(on), rp_ok(r, e, r1, sizeof(r1)), brs, H(tag), sn, pn);
    } else if (op == 3) {
        static const ULONG kTag[4] = { 0, SW_TAG_MOUNT, SW_TAG_SYMLINK, 0x80000099u };
        static const DWORD kLen[4] = { 8, 12, 4, 24 };
        ULONG tag = kTag[b % 4];
        DWORD ln = kLen[c % 4];
        HANDLE h = rp_open(p, GENERIC_WRITE, 1);
        if (h == INVALID_HANDLE_VALUE) { snprintf(v, vn, "delrp:l%d:open%lu", s, H(GetLastError())); return; }
        if (!tag) {
            /* the slot's own tag */
            DeviceIoControl(h, SW_FSCTL_GET_RP, NULL, 0, S2.buf.b, sizeof(S2.buf.b), &br, NULL);
            tag = br >= 4 ? get32(S2.buf.b) : SW_TAG_MOUNT;
        }
        memset(S2.buf.b, 0, 32);
        put32(S2.buf.b, tag);
        BOOL r = DeviceIoControl(h, SW_FSCTL_DEL_RP, S2.buf.b, ln, NULL, 0, &br, NULL);
        DWORD e = GetLastError();
        CloseHandle(h);
        snprintf(v, vn, "delrp:l%d,tag%08lX,len%lu:%s:attr%lX", s, H(tag), H(ln), rp_ok(r, e, r1, sizeof(r1)),
                 H(GetFileAttributesW(p)));
    } else if (op == 4) {
        WIN32_FILE_ATTRIBUTE_DATA fad;
        WIN32_FIND_DATAW fd;
        memset(&fad, 0, sizeof(fad));
        memset(&fd, 0, sizeof(fd));
        DWORD at = GetFileAttributesW(p), ea = GetLastError();
        BOOL r = GetFileAttributesExW(p, GetFileExInfoStandard, &fad);
        DWORD e = GetLastError();
        HANDLE f = FindFirstFileW(p, &fd);
        DWORD ef = GetLastError();
        if (f != INVALID_HANDLE_VALUE) FindClose(f);
        snprintf(v, vn, "attrs:l%d:%lX/%lu:ex%s:%lX,sz%lu:find%s:%lX,tag%08lX", s, H(at), H(at == INVALID_FILE_ATTRIBUTES ? ea : 0),
                 rp_ok(r, e, r1, sizeof(r1)), H(fad.dwFileAttributes), H(fad.nFileSizeLow),
                 rp_ok(f != INVALID_HANDLE_VALUE, ef, r2, sizeof(r2)), H(fd.dwFileAttributes),
                 H((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ? fd.dwReserved0 : 0));
    } else if (op == 5) {
        int nf = (int)(b & 1);
        HANDLE h = rp_open(p, FILE_READ_ATTRIBUTES, nf);
        if (h == INVALID_HANDLE_VALUE) { snprintf(v, vn, "hinfo:l%d,nf%d:open%lu", s, nf, H(GetLastError())); return; }
        FILE_ATTRIBUTE_TAG_INFO ti;
        FILE_STANDARD_INFO si;
        memset(&ti, 0, sizeof(ti));
        memset(&si, 0, sizeof(si));
        BOOL r = GetFileInformationByHandleEx(h, (FILE_INFO_BY_HANDLE_CLASS)9 /* FileAttributeTagInfo */, &ti, sizeof(ti));
        DWORD e = GetLastError();
        BOOL r2b = GetFileInformationByHandleEx(h, (FILE_INFO_BY_HANDLE_CLASS)1 /* FileStandardInfo */, &si, sizeof(si));
        DWORD e2 = GetLastError();
        BOOL r3b = GetFileInformationByHandleEx(h, (FILE_INFO_BY_HANDLE_CLASS)9, &ti, 4); /* short buffer */
        DWORD e3 = GetLastError();
        CloseHandle(h);
        snprintf(v, vn, "hinfo:l%d,nf%d:tag%s:%lX,%08lX:std%s:dir%d,eof%lu,links%lu:short%s", s, nf, rp_ok(r, e, r1, sizeof(r1)),
                 H(ti.FileAttributes), H(ti.ReparseTag), rp_ok(r2b, e2, r2, sizeof(r2)), si.Directory,
                 H(si.EndOfFile.LowPart), H(si.NumberOfLinks), rp_ok(r3b, e3, r3, sizeof(r3)));
    } else if (op == 6) {
        static const DWORD kFl[8] = { 0, 1, 2, 4, 8, 0xA, 16, 3 };
        static const DWORD kLen[3] = { 0, 4, RP_PATH };
        DWORD fl = kFl[b % 8], ln = kLen[c % 3];
        int nf = (int)(d & 1);
        WCHAR out[RP_PATH];
        HANDLE h = rp_open(p, FILE_READ_ATTRIBUTES, nf);
        if (h == INVALID_HANDLE_VALUE) { snprintf(v, vn, "final:l%d,nf%d:open%lu", s, nf, H(GetLastError())); return; }
        memset(out, 0, sizeof(out));
        SetLastError(0);
        DWORD r = GetFinalPathNameByHandleW(h, ln ? out : NULL, ln, fl);
        DWORD e = GetLastError();
        CloseHandle(h);
        char sh[96] = "-";
        if (r && r < ln) rp_shape(out, r, sh, sizeof(sh));
        snprintf(v, vn, "final:l%d,nf%d,f%lX,len%lu:%s:e%lu:%s", s, nf, H(fl), H(ln), !r ? "0" : r >= ln ? "need" : "ok",
                 H(r && r < ln ? 0 : e), sh);
    } else if (op == 7) {
        static const DWORD kSize[4] = { 0x40000, 0x100000, 0x20000, 0 };
        static const DWORD kOff[4] = { 0, 0x10000, 0x30000, 0x80000 };
        rp_full(p, L"s.bin");
        HANDLE h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                               (b & 1) ? CREATE_ALWAYS : OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) { snprintf(v, vn, "sparse:open%lu", H(GetLastError())); return; }
        BYTE in[4] = { 1, 0, 0, 0 };
        uint32_t m = c % 4;
        if (m == 2) in[0] = 0;
        BOOL r = DeviceIoControl(h, SW_FSCTL_SET_SPARSE, m == 0 ? NULL : in, m == 0 ? 0 : m == 3 ? 0 : 1, NULL, 0, &br, NULL);
        DWORD e = GetLastError();
        LARGE_INTEGER li;
        li.QuadPart = kSize[(c >> 4) % 4];
        BOOL rs = SetFilePointerEx(h, li, NULL, FILE_BEGIN) && SetEndOfFile(h);
        DWORD es = GetLastError();
        static BYTE blk[4096];
        for (int i = 0; i < 4096; i++) blk[i] = (BYTE)(i * 7 + 1);
        li.QuadPart = kOff[d % 4];
        DWORD w = 0;
        BOOL rw = (d & 0x10) ? (SetFilePointerEx(h, li, NULL, FILE_BEGIN) && WriteFile(h, blk, sizeof(blk), &w, NULL)) : TRUE;
        DWORD ew = GetLastError();
        CloseHandle(h);
        snprintf(v, vn, "sparse:new%lu,m%lu,sz%lX,w%s%lX:set%s:size%s:write%s:attr%lX", H(b & 1), H(m), H(kSize[(c >> 4) % 4]),
                 (d & 0x10) ? "@" : "-", H(kOff[d % 4]), rp_ok(r, e, r1, sizeof(r1)), rp_ok(rs, es, r2, sizeof(r2)),
                 rp_ok(rw, ew, r3, sizeof(r3)), H(GetFileAttributesW(p)));
    } else if (op == 8) {
        static const LONGLONG kZ[5][2] = { { 0, 0x10000 }, { 0x10000, 0x20000 }, { 0x1000, 0x3000 }, { 0x20000, 0x10000 },
                                           { 0, 0x100000 } };
        rp_full(p, L"s.bin");
        HANDLE h = CreateFileW(p, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) { snprintf(v, vn, "ranges:open%lu", H(GetLastError())); return; }
        int z = (int)(b % 6);
        BOOL rz = TRUE;
        DWORD ez = 0;
        if (z < 5) {
            LONGLONG zi[2];
            zi[0] = kZ[z][0];
            zi[1] = kZ[z][1];
            rz = DeviceIoControl(h, SW_FSCTL_ZERO_DATA, zi, sizeof(zi), NULL, 0, &br, NULL);
            ez = GetLastError();
        }
        LONGLONG q[2], out[32];
        q[0] = 0;
        q[1] = (c & 1) ? 0x100000 : 0x40000;
        DWORD on = (c & 2) ? 16 : 16 * 16;
        memset(out, 0, sizeof(out));
        BOOL rq = DeviceIoControl(h, SW_FSCTL_QUERY_RANGES, q, sizeof(q), out, on, &br, NULL);
        DWORD eq = GetLastError();
        CloseHandle(h);
        size_t n = (size_t)snprintf(v, vn, "ranges:z%d,q%lX,o%lu:zero%s:q%s:n%lu", z, H(q[1]), H(on), rp_ok(rz, ez, r1, sizeof(r1)),
                                    rp_ok(rq, eq, r2, sizeof(r2)), H(br / 16));
        for (DWORD i = 0; i < br / 16 && i < 8 && n < vn; i++)
            n += (size_t)snprintf(v + n, vn - n, "|%lX+%lX", H(out[i * 2] >> 12), H(out[i * 2 + 1] >> 12));
    } else if (op == 9) {
        static const WCHAR *const kN[4] = { L"s.bin", L"f.txt", L"nx", L"t" };
        int k = (int)(b % 4);
        DWORD hi = 0;
        rp_full(p, kN[k]);
        SetLastError(0);
        DWORD lo = GetCompressedFileSizeW(p, &hi);
        DWORD e = GetLastError();
        snprintf(v, vn, "csize:%d:%lX,%lX:e%lu:attr%lX", k, H(lo), H(hi), H(lo == INVALID_FILE_SIZE ? e : 0), H(GetFileAttributesW(p)));
    } else if (op == 10) {
        WCHAR fs[32], fs2[32];
        DWORD flags = 0, maxc = 0, flags2 = 0, maxc2 = 0;
        memset(fs, 0, sizeof(fs));
        memset(fs2, 0, sizeof(fs2));
        BOOL r = GetVolumeInformationW(S2.root, NULL, 0, NULL, &maxc, &flags, (b & 1) ? fs : NULL, (b & 1) ? 32 : 0);
        DWORD e = GetLastError();
        rp_full(p, L"f.txt");
        HANDLE h = rp_open(p, FILE_READ_ATTRIBUTES, 0);
        BOOL r2v = h != INVALID_HANDLE_VALUE && GetVolumeInformationByHandleW(h, NULL, 0, NULL, &maxc2, &flags2, fs2, (c & 1) ? 2 : 32);
        DWORD e2 = GetLastError();
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        char a1[32], a2[32];
        w2a(fs, 32, a1, sizeof(a1));
        w2a(fs2, 32, a2, sizeof(a2));
        snprintf(v, vn, "vol:%s:%s,%lu,%lX:h%s:%s,%lu,%lX", rp_ok(r, e, r1, sizeof(r1)), a1, H(maxc), H(flags),
                 rp_ok(r2v, e2, r2, sizeof(r2)), a2, H(maxc2), H(flags2));
    } else if (op == 11) {
        int k = (int)(b % 6);
        WCHAR q[RP_PATH];
        rp_full(q, k == 0 ? L"t" : k == 1 ? L"f.txt" : L"e");
        if (k >= 2) CreateDirectoryW(q, NULL);
        HANDLE h = rp_open(q, GENERIC_WRITE, 1);
        if (h == INVALID_HANDLE_VALUE) { snprintf(v, vn, "badrp:%d:open%lu", k, H(GetLastError())); return; }
        rp_target(0, subst, print);
        DWORD n = rp_build(SW_TAG_MOUNT, subst, print, 0, 0);
        if (k == 2) put16(S2.buf.b + 4, (size_t)get16(S2.buf.b + 4) + 2);
        if (k == 3) put32(S2.buf.b, 0);
        if (k == 4) n = 4;
        if (k == 5) { put32(S2.buf.b, 0x00000099u); n = 8; put16(S2.buf.b + 4, 0); }
        BOOL r = DeviceIoControl(h, SW_FSCTL_SET_RP, S2.buf.b, n, NULL, 0, &br, NULL);
        DWORD e = GetLastError();
        if (r) DeviceIoControl(h, SW_FSCTL_GET_RP, NULL, 0, S2.buf.b, sizeof(S2.buf.b), &br, NULL);
        CloseHandle(h);
        snprintf(v, vn, "badrp:%d:%s:attr%lX", k, rp_ok(r, e, r1, sizeof(r1)), H(GetFileAttributesW(q)));
    } else if (op == 12) {
        BOOL rd = RemoveDirectoryW(p);
        DWORD ed = GetLastError();
        BOOL rf = DeleteFileW(p);
        DWORD ef = GetLastError();
        snprintf(v, vn, "unlink:l%d:rd%s:del%s", s, rp_ok(rd, ed, r1, sizeof(r1)), rp_ok(rf, ef, r2, sizeof(r2)));
    } else {
        /* read through the link (never write) */
        DWORD at = GetFileAttributesW(p);
        if (at != INVALID_FILE_ATTRIBUTES && (at & FILE_ATTRIBUTE_DIRECTORY)) {
            WCHAR pat[RP_PATH + 4];
            WIN32_FIND_DATAW fd;
            _snwprintf(pat, RP_PATH + 4, L"%ls\\*", p);
            pat[RP_PATH + 3] = 0;
            HANDLE f = FindFirstFileW(pat, &fd);
            if (f == INVALID_HANDLE_VALUE) { snprintf(v, vn, "via:l%d:dir:find%lu", s, H(GetLastError())); return; }
            size_t n = (size_t)snprintf(v, vn, "via:l%d:dir", s);
            int cnt = 0;
            do {
                char nm[40];
                w2a(fd.cFileName, MAX_PATH, nm, sizeof(nm));
                if (n < vn) n += (size_t)snprintf(v + n, vn - n, "|%s", nm);
                cnt++;
            } while (cnt < 8 && FindNextFileW(f, &fd));
            FindClose(f);
            return;
        }
        HANDLE h = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) { snprintf(v, vn, "via:l%d:attr%lX:open%lu", s, H(at), H(GetLastError())); return; }
        char buf[40];
        DWORD rd = 0;
        BOOL r = ReadFile(h, buf, sizeof(buf), &rd, NULL);
        CloseHandle(h);
        snprintf(v, vn, "via:l%d:file:%d,%lu,%08lX", s, r, H(rd), H(afnv(buf, rd)));
    }
}

static void fuzz_reparse_sp(void)
{
    const uint64_t seed = 0x8502E9A45E0A0001ULL;
    WCHAR tmp[MAX_PATH + 1], p[RP_PATH];
    memset(&S2, 0, sizeof(S2));
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    if (tn && tn < MAX_PATH - 40) {
        _snwprintf(S2.leaf, 40, L"sw85rp_%lu", (unsigned long)GetCurrentProcessId());
        S2.leaf[39] = 0;
        _snwprintf(S2.base, RP_PATH, L"%ls%ls", tmp, S2.leaf);
        S2.base[RP_PATH - 1] = 0;
        if (tmp[1] == L':') { S2.root[0] = tmp[0]; S2.root[1] = L':'; S2.root[2] = L'\\'; }
        S2.ok = CreateDirectoryW(S2.base, NULL) && S2.root[0];
    }
    if (S2.ok) {
        rp_full(p, L"t");
        CreateDirectoryW(p, NULL);
        rp_write_file(L"t\\in.txt", "inner file\n");
        rp_write_file(L"f.txt", "sw85 reparse file payload\n");
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.reparse_sp.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(14), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!S2.ok) { emit(k, "noapi", "0", "-"); continue; }
        rp_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (S2.ok) {
        /* the pack's own names only, links first (removing a link never touches its target) */
        static const WCHAR *const kAll[7] = { L"l0", L"l1", L"l2", L"e", L"s.bin", L"f.txt", L"t\\in.txt" };
        for (int i = 0; i < 7; i++) { rp_full(p, kAll[i]); rp_unlink(p); }
        rp_full(p, L"t");
        RemoveDirectoryW(p);
        RemoveDirectoryW(S2.base);
    }
}

/* =========================================================================
 * DOMAIN 3: wer.dll report handles and stores (never submitted) + kernel32 WER registration + tdh.dll (200 steps)
 * ========================================================================= */
typedef struct { DWORD dwSize; HANDLE hProcess; WCHAR wzConsentKey[64]; WCHAR wzFriendlyEventName[128];
                 WCHAR wzApplicationName[128]; WCHAR wzApplicationPath[MAX_PATH]; WCHAR wzDescription[512];
                 HWND hwndParent; } SW_WERINFO;
typedef struct { WCHAR Name[129]; WCHAR Value[260]; } SW_WERPARAM;
typedef struct { WCHAR EventName[65]; SW_WERPARAM Parameters[10]; } SW_WERSIG;
/* WER_REPORT_METADATA_V3; V1 and V2 are prefixes of it. */
typedef struct {
    SW_WERSIG Signature;
    GUID BucketId, ReportId;
    FILETIME CreationTime;
    ULONGLONG SizeInBytes;
    WCHAR CabId[MAX_PATH];
    DWORD ReportStatus;
    GUID ReportIntegratorId;
    DWORD NumberOfFiles, SizeOfFileNames;
    WCHAR *FileNames;
    WCHAR FriendlyEventName[128], ApplicationName[128], ApplicationPath[MAX_PATH], Description[512], BucketIdString[260];
    ULONGLONG LegacyBucketId;
} SW_WERMD;
typedef struct { USHORT Id; UCHAR Version, Channel, Level, Opcode; USHORT Task; ULONGLONG Keyword; } SW_EVDESC;
typedef struct {
    USHORT Size, HeaderType, Flags, EventProperty;
    ULONG ThreadId, ProcessId;
    LARGE_INTEGER TimeStamp;
    GUID ProviderId;
    SW_EVDESC Desc;
    ULONG64 ProcessorTime;
    GUID ActivityId;
} SW_EVHDR;
typedef struct { SW_EVHDR Header; UCHAR ProcNum, Align; USHORT LoggerId; USHORT ExtCount, UserDataLength;
                 void *ExtData, *UserData, *UserContext; } SW_EVREC;
typedef char sw_assert_evhdr[sizeof(SW_EVHDR) == 80 ? 1 : -1];
typedef char sw_assert_evdesc[sizeof(SW_EVDESC) == 16 ? 1 : -1];

static HRESULT (WINAPI *p_WerReportCreate)(PCWSTR, int, SW_WERINFO *, HANDLE *);
static HRESULT (WINAPI *p_WerReportSetParameter)(HANDLE, DWORD, PCWSTR, PCWSTR);
static HRESULT (WINAPI *p_WerReportSetUIOption)(HANDLE, int, PCWSTR);
static HRESULT (WINAPI *p_WerReportAddFile)(HANDLE, PCWSTR, int, DWORD);
static HRESULT (WINAPI *p_WerReportCloseHandle)(HANDLE);
static HRESULT (WINAPI *p_WerStoreOpen)(int, HANDLE *);
static void (WINAPI *p_WerStoreClose)(HANDLE);
static HRESULT (WINAPI *p_WerStoreGetReportCount)(HANDLE, DWORD *);
static HRESULT (WINAPI *p_WerStoreGetFirstReportKey)(HANDLE, PCWSTR *);
static HRESULT (WINAPI *p_WerStoreGetNextReportKey)(HANDLE, PCWSTR *);
static HRESULT (WINAPI *p_WerStoreQueryReportMetadataV1)(HANDLE, PCWSTR, SW_WERMD *);
static HRESULT (WINAPI *p_WerStoreQueryReportMetadataV2)(HANDLE, PCWSTR, SW_WERMD *);
static HRESULT (WINAPI *p_WerStoreQueryReportMetadataV3)(HANDLE, PCWSTR, SW_WERMD *);
static void (WINAPI *p_WerFreeString)(PCWSTR);
static HRESULT (WINAPI *p_WerRegisterMemoryBlock)(PVOID, DWORD);
static HRESULT (WINAPI *p_WerUnregisterMemoryBlock)(PVOID);
static HRESULT (WINAPI *p_WerRegisterFile)(PCWSTR, int, DWORD);
static HRESULT (WINAPI *p_WerUnregisterFile)(PCWSTR);
static HRESULT (WINAPI *p_WerGetFlags)(HANDLE, PDWORD);
static HRESULT (WINAPI *p_WerSetFlags)(DWORD);
static ULONG (WINAPI *p_TdhEnumerateProviders)(void *, ULONG *);
static ULONG (WINAPI *p_TdhEnumerateProvidersForDecodingSource)(int, void *, ULONG, ULONG *);
static ULONG (WINAPI *p_TdhEnumerateProviderFieldInformation)(GUID *, int, void *, ULONG *);
static ULONG (WINAPI *p_TdhLoadManifestFromMemory)(const void *, ULONG);
static ULONG (WINAPI *p_TdhUnloadManifestFromMemory)(const void *, ULONG);
static ULONG (WINAPI *p_TdhGetEventInformation)(SW_EVREC *, ULONG, void *, void *, ULONG *);
static ULONG (WINAPI *p_TdhGetManifestEventInformation)(GUID *, SW_EVDESC *, void *, ULONG *);

static const GUID kProvKProc = { 0x22fb2cd6, 0x0e7b, 0x422b, { 0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16 } };
static const GUID kProvKFile = { 0xedd08927, 0x9cc4, 0x4e65, { 0xb9, 0x70, 0xc2, 0x56, 0x0f, 0xb5, 0xc2, 0x89 } };
static const GUID kProvPack = { 0x5357385a, 0x7e57, 0x4d0e, { 0x85, 0x85, 0x85, 0x85, 0x00, 0x00, 0x00, 0x01 } };

static const char kManifestXml[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><instrumentationManifest "
    "xmlns=\"http://schemas.microsoft.com/win/2004/08/events\" xmlns:win=\"http://manifests.microsoft.com/win/2004/08/"
    "windows/events\"><instrumentation><events><provider name=\"SW85-Pack\" guid=\"{5357385A-7E57-4D0E-8585-858500000001}\" "
    "symbol=\"SW85\" resourceFileName=\"sw85.dll\" messageFileName=\"sw85.dll\"><events><event value=\"1\" version=\"0\" "
    "level=\"win:Informational\" symbol=\"E1\"/></events></provider></events></instrumentation></instrumentationManifest>";
static const BYTE kManifestBin[32] = { 'C', 'R', 'I', 'M', 0x20, 0, 0, 0, 3, 0, 1, 0, 1, 0, 0, 0,
                                       0x5A, 0x38, 0x57, 0x53, 0x57, 0x7E, 0x0E, 0x4D, 0x85, 0x85, 0x85, 0x85, 0, 0, 0, 1 };

static struct {
    HANDLE rep, store;
    WCHAR key[512];
    int has_key, man_loaded[2], mem_reg[4], file_reg[3];
    BYTE mem[4][64];
    union { SW_WERMD md; BYTE pad[65536]; } md;
    union { ULONG64 align; BYTE b[65536]; } tdh;
    WCHAR names[4096];
} S3;

static const WCHAR *wer_long(int n)
{
    static WCHAR s[400];
    int i = 0;
    for (; i < n && i < 399; i++) s[i] = (WCHAR)(L'a' + i % 26);
    s[i] = 0;
    return s;
}

static void wer_key_free(PCWSTR k) { if (k) p_WerFreeString(k); }

static void wer_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    if (op == 0) {
        static const int kEvLen[5] = { 0, -1, 9, 64, 70 };
        int ek = (int)(a % 5), type = (int)(b % 6), ik = (int)(c % 3);
        PCWSTR ev = ek == 0 ? NULL : ek == 1 ? L"" : ek == 2 ? L"SW85Event" : wer_long(kEvLen[ek]);
        SW_WERINFO info;
        memset(&info, 0, sizeof(info));
        info.dwSize = ik == 2 ? 12 : (DWORD)sizeof(info);
        wcscpy(info.wzFriendlyEventName, L"SW85 friendly");
        wcscpy(info.wzApplicationName, L"sw85_oracle");
        HANDLE h = NULL;
        HRESULT hr = p_WerReportCreate(ev, type, ik ? &info : NULL, &h);
        if (SUCCEEDED(hr) && h) {
            if (S3.rep) p_WerReportCloseHandle(S3.rep);
            S3.rep = h;
        }
        snprintf(v, vn, "create:ev%d,t%d,i%d:%08lX:%d", ek, type, ik, H(hr), h != NULL);
    } else if (op == 1) {
        static const DWORD kIdx[6] = { 0, 3, 9, 10, 0xFFFF, 1 };
        int nk = (int)(b % 3), vk = (int)(c % 4);
        DWORD idx = kIdx[a % 6];
        WCHAR nmb[200], val[300];
        wcscpy(nmb, wer_long(130));
        PCWSTR nm = nk == 0 ? NULL : nk == 1 ? L"P" : nmb;
        wcscpy(val, vk == 3 ? wer_long(290) : L"v");
        PCWSTR pv = vk == 0 ? NULL : vk == 1 ? L"" : val;
        HANDLE h = (d & 7) ? S3.rep : NULL;
        HRESULT hr = p_WerReportSetParameter(h, idx, nm, pv);
        snprintf(v, vn, "param:h%d,i%lu,n%d,v%d:%08lX", h != NULL, H(idx), nk, vk, H(hr));
    } else if (op == 2) {
        int ui = (int)(a % 12);
        HANDLE h = (d & 7) ? S3.rep : NULL;
        HRESULT hr = p_WerReportSetUIOption(h, ui, (b & 1) ? L"SW85 text" : (b & 2) ? NULL : L"");
        snprintf(v, vn, "ui:h%d,o%d,v%lu:%08lX", h != NULL, ui, H(b & 3), H(hr));
    } else if (op == 3) {
        WCHAR self[MAX_PATH + 1];
        int pk = (int)(a % 4), ft = (int)(b % 11);
        DWORD fl = (DWORD)(c % 4);
        if (pk == 3) fl &= ~1u; /* never WER_FILE_DELETE_WHEN_DONE on the running oracle exe */
        DWORD gn = GetModuleFileNameW(NULL, self, MAX_PATH);
        self[gn < MAX_PATH ? gn : MAX_PATH] = 0;
        PCWSTR path = pk == 0 ? NULL : pk == 1 ? L"" : pk == 2 ? L"C:\\sw85_no_such_dir\\wer.txt" : self;
        HANDLE h = (d & 7) ? S3.rep : NULL;
        HRESULT hr = p_WerReportAddFile(h, path, ft, fl);
        snprintf(v, vn, "addfile:h%d,p%d,t%d,f%lu:%08lX", h != NULL, pk, ft, H(fl), H(hr));
    } else if (op == 4) {
        int null = (a & 3) == 0;
        HRESULT hr = p_WerReportCloseHandle(null ? NULL : S3.rep);
        int had = S3.rep != NULL;
        if (!null) S3.rep = NULL;
        snprintf(v, vn, "close:%s:%08lX", null ? "null" : had ? "rep" : "none", H(hr));
    } else if (op == 5) {
        int type = (int)(a % 6);
        HANDLE h = NULL;
        HRESULT hr = p_WerStoreOpen(type, (b & 7) ? &h : NULL);
        if (SUCCEEDED(hr) && h) {
            if (S3.store) p_WerStoreClose(S3.store);
            S3.store = h;
            S3.has_key = 0;
        }
        snprintf(v, vn, "store:t%d,out%d:%08lX:%d", type, (b & 7) != 0, H(hr), h != NULL);
    } else if (op == 6) {
        DWORD cnt = 0xDEAD;
        HANDLE h = (a & 7) ? S3.store : NULL;
        HRESULT hr = p_WerStoreGetReportCount(h, (b & 7) ? &cnt : NULL);
        snprintf(v, vn, "count:h%d,out%d:%08lX:set%d", h != NULL, (b & 7) != 0, H(hr), cnt != 0xDEAD);
    } else if (op == 7) {
        PCWSTR key = NULL;
        HANDLE h = (a & 7) ? S3.store : NULL;
        int next = (b & 1) && S3.has_key;
        HRESULT hr = next ? p_WerStoreGetNextReportKey(h, &key) : p_WerStoreGetFirstReportKey(h, &key);
        if (SUCCEEDED(hr) && key) {
            size_t n = wcslen(key);
            if (n < 511) { memcpy(S3.key, key, (n + 1) * sizeof(WCHAR)); S3.has_key = 1; }
        }
        snprintf(v, vn, "key:%s,h%d:%08lX:%d", next ? "next" : "first", h != NULL, H(hr), key != NULL);
        wer_key_free(key);
    } else if (op == 8 || op == 9 || op == 10) {
        /* metadata V1/V2/V3: valid key (if any), bogus, empty, NULL; V2/V3 file names by the two-call pattern */
        int kk = (int)(a % 4), ver = op == 8 ? 1 : op == 9 ? 2 : 3;
        PCWSTR key = kk == 0 ? (S3.has_key ? S3.key : L"SW85-no-such-key") : kk == 1 ? L"SW85-no-such-key" : kk == 2 ? L"" : NULL;
        HANDLE h = (b & 7) ? S3.store : NULL;
        memset(&S3.md, 0, sizeof(S3.md));
        HRESULT (WINAPI *q)(HANDLE, PCWSTR, SW_WERMD *) = ver == 1 ? p_WerStoreQueryReportMetadataV1 :
            ver == 2 ? p_WerStoreQueryReportMetadataV2 : p_WerStoreQueryReportMetadataV3;
        if (!q) { snprintf(v, vn, "md%d:noapi", ver); return; }
        HRESULT hr = q(h, key, &S3.md.md);
        HRESULT hr2 = S_FALSE;
        DWORD need = S3.md.md.SizeOfFileNames;
        if (ver > 1 && (c & 1)) {
            /* second call with a buffer of the reported WCHAR count (or one short) */
            DWORD n = need > 4096 ? 4096 : need;
            if ((c & 2) && n) n--;
            memset(&S3.md, 0, sizeof(S3.md));
            S3.md.md.SizeOfFileNames = n;
            S3.md.md.FileNames = n ? S3.names : NULL;
            hr2 = q(h, key, &S3.md.md);
        }
        snprintf(v, vn, "md%d:k%d,h%d:%08lX:need%d:2nd%lu:%08lX", ver, kk == 0 && S3.has_key ? 9 : kk, h != NULL, H(hr),
                 need != 0, H(c & 3), H(hr2));
    } else if (op == 11) {
        static const DWORD kSz[5] = { 16, 0, 64, 0x10001, 1 };
        int i = (int)(a % 4);
        int un = (b & 1) != 0;
        HRESULT hr;
        if (un) {
            hr = p_WerUnregisterMemoryBlock((c & 7) ? S3.mem[i] : NULL);
            if (SUCCEEDED(hr)) S3.mem_reg[i] = 0;
        } else {
            hr = p_WerRegisterMemoryBlock(S3.mem[i], kSz[c % 5]);
            if (SUCCEEDED(hr)) S3.mem_reg[i] = 1;
        }
        snprintf(v, vn, "memblk:%s,%d,%lu:%08lX:reg%d%d%d%d", un ? "unreg" : "reg", i, H(un ? (c & 7) != 0 : kSz[c % 5]), H(hr),
                 S3.mem_reg[0], S3.mem_reg[1], S3.mem_reg[2], S3.mem_reg[3]);
    } else if (op == 12) {
        static const WCHAR *const kF[3] = { L"C:\\sw85_no_such_dir\\wer_a.txt", L"C:\\sw85_no_such_dir\\wer_b.log", L"" };
        int i = (int)(a % 3), un = (b & 1) != 0, rt = (int)(c % 4);
        DWORD fl = (DWORD)((d % 3) == 2 ? 0x100 : d % 3);
        HRESULT hr = un ? p_WerUnregisterFile(kF[i]) : p_WerRegisterFile(kF[i], rt, fl);
        if (SUCCEEDED(hr)) S3.file_reg[i] = !un;
        snprintf(v, vn, "regfile:%s,%d,t%d,f%lX:%08lX:reg%d%d%d", un ? "unreg" : "reg", i, rt, H(fl), H(hr), S3.file_reg[0],
                 S3.file_reg[1], S3.file_reg[2]);
    } else if (op == 13) {
        /* WER_FAULT_REPORTING_NO_UI (0x20) stays set: a crash must never wait on a dialog */
        static const DWORD kFl[4] = { 0x20, 0x21, 0x24, 0x28 };
        DWORD f0 = 0xDEAD, f1 = 0xDEAD;
        HRESULT h0 = p_WerGetFlags(GetCurrentProcess(), &f0);
        HRESULT hs = p_WerSetFlags(kFl[a % 4]);
        HRESULT h1 = p_WerGetFlags((b & 1) ? GetCurrentProcess() : NULL, &f1);
        snprintf(v, vn, "flags:%08lX,%lX:set%lX:%08lX:%08lX,%lX", H(h0), H(f0), H(kFl[a % 4]), H(hs), H(h1), H(f1));
    } else if (op == 14) {
        ULONG sz = (a & 1) ? 16 : 0, req = 0;
        int src = (int)(b % 5);
        memset(S3.tdh.b, 0, 64);
        ULONG st1 = p_TdhEnumerateProviders ? p_TdhEnumerateProviders(sz ? S3.tdh.b : NULL, &sz) : 0xFFFF;
        ULONG st2 = p_TdhEnumerateProvidersForDecodingSource ?
            p_TdhEnumerateProvidersForDecodingSource(src, (c & 1) ? S3.tdh.b : NULL, (c & 1) ? 16 : 0, &req) : 0xFFFF;
        snprintf(v, vn, "enumprov:%lu:%lu,need%d:src%d,%lu:%lu,need%d", H(a & 1), H(st1), sz > 16, src, H(c & 1), H(st2), req > 16);
    } else if (op == 15) {
        const GUID *g = (a % 3) == 0 ? &kProvKProc : (a % 3) == 1 ? &kProvKFile : &kProvPack;
        GUID gg = *g;
        int ft = (int)(b % 4);
        ULONG sz = (c & 1) ? 8 : sizeof(S3.tdh.b);
        memset(S3.tdh.b, 0, sizeof(S3.tdh.b));
        ULONG st = p_TdhEnumerateProviderFieldInformation ? p_TdhEnumerateProviderFieldInformation(&gg, ft, S3.tdh.b, &sz) : 0xFFFF;
        ULONG cnt = sz >= 4 && st == 0 ? get32(S3.tdh.b) : 0;
        snprintf(v, vn, "fields:g%lu,t%d,s%lu:%lu:sz%lu:n%lu:%08lX", H(a % 3), ft, H(c & 1), H(st), H(sz), H(cnt),
                 H(st == 0 ? afnv(S3.tdh.b, sz < sizeof(S3.tdh.b) ? sz : sizeof(S3.tdh.b)) : 0));
    } else if (op == 16) {
        int m = (int)(a % 4);
        const void *pd = m == 0 ? (const void *)kManifestXml : m == 1 ? (const void *)kManifestBin : m == 2 ? NULL : (const void *)kManifestXml;
        ULONG cb = m == 0 ? (ULONG)sizeof(kManifestXml) - 1 : m == 1 ? (ULONG)sizeof(kManifestBin) : m == 2 ? 0 : 3;
        int slot = m == 1;
        if (!p_TdhLoadManifestFromMemory || !p_TdhUnloadManifestFromMemory) { snprintf(v, vn, "manifest:noapi"); return; }
        int un = (b & 1) && m < 2;
        ULONG st = un ? p_TdhUnloadManifestFromMemory(pd, cb) : p_TdhLoadManifestFromMemory(pd, cb);
        if (st == 0 && m < 2) S3.man_loaded[slot] = !un;
        snprintf(v, vn, "manifest:%s,m%d:%lu:loaded%d%d", un ? "unload" : "load", m, H(st), S3.man_loaded[0], S3.man_loaded[1]);
    } else {
        /* op 17: event information for synthetic records / manifest descriptors */
        static const UCHAR kVer[3] = { 0, 3, 200 };
        const GUID *g = (a % 3) == 0 ? &kProvKProc : (a % 3) == 1 ? &kProvPack : &kProvKFile;
        SW_EVREC rec;
        SW_EVDESC desc;
        GUID gg = *g;
        memset(&rec, 0, sizeof(rec));
        memset(&desc, 0, sizeof(desc));
        desc.Id = (USHORT)((b % 3) == 2 ? 0xFFFF : 1 + b % 3);
        desc.Version = kVer[c % 3];
        rec.Header.Size = sizeof(SW_EVHDR);
        rec.Header.Flags = (USHORT)((d & 1) ? 0x0200 /* TRACE_MESSAGE */ : (d & 2) ? 0x0040 /* 64_BIT_HEADER */ : 0);
        rec.Header.ProviderId = gg;
        rec.Header.Desc = desc;
        ULONG sz = (d & 4) ? 0 : sizeof(S3.tdh.b);
        ULONG st = 0xFFFF;
        if (d & 8) {
            if (p_TdhGetManifestEventInformation)
                st = p_TdhGetManifestEventInformation(&gg, &desc, sz ? S3.tdh.b : NULL, &sz);
        } else if (p_TdhGetEventInformation) {
            st = p_TdhGetEventInformation(&rec, 0, NULL, sz ? S3.tdh.b : NULL, &sz);
        }
        snprintf(v, vn, "evinfo:%s,g%lu,id%u,v%u,fl%X,s%lu:%lu:sz%lu", (d & 8) ? "man" : "rec", H(a % 3), desc.Id, desc.Version,
                 rec.Header.Flags, H((d & 4) != 0), H(st), H(st == 0 || st == ERROR_INSUFFICIENT_BUFFER ? sz : 0));
    }
}

static void fuzz_wer_tdh(void)
{
    const uint64_t seed = 0x8503E4E7D4000001ULL;
    HMODULE mw = LoadLibraryA("wer.dll"), mt = LoadLibraryA("tdh.dll"), mk = GetModuleHandleW(L"kernel32.dll");
    LOAD(mw, WerReportCreate); LOAD(mw, WerReportSetParameter); LOAD(mw, WerReportSetUIOption); LOAD(mw, WerReportAddFile);
    LOAD(mw, WerReportCloseHandle); LOAD(mw, WerStoreOpen); LOAD(mw, WerStoreClose); LOAD(mw, WerStoreGetReportCount);
    LOAD(mw, WerStoreGetFirstReportKey); LOAD(mw, WerStoreGetNextReportKey); LOAD(mw, WerStoreQueryReportMetadataV1);
    LOAD(mw, WerStoreQueryReportMetadataV2); LOAD(mw, WerStoreQueryReportMetadataV3); LOAD(mw, WerFreeString);
    LOAD(mk, WerRegisterMemoryBlock); LOAD(mk, WerUnregisterMemoryBlock); LOAD(mk, WerRegisterFile); LOAD(mk, WerUnregisterFile);
    LOAD(mk, WerGetFlags); LOAD(mk, WerSetFlags);
    LOAD(mt, TdhEnumerateProviders); LOAD(mt, TdhEnumerateProvidersForDecodingSource);
    LOAD(mt, TdhEnumerateProviderFieldInformation); LOAD(mt, TdhLoadManifestFromMemory); LOAD(mt, TdhUnloadManifestFromMemory);
    LOAD(mt, TdhGetEventInformation); LOAD(mt, TdhGetManifestEventInformation);
    int ok_wer = p_WerReportCreate && p_WerReportSetParameter && p_WerReportSetUIOption && p_WerReportAddFile &&
                 p_WerReportCloseHandle && p_WerStoreOpen && p_WerStoreClose && p_WerStoreGetReportCount &&
                 p_WerStoreGetFirstReportKey && p_WerStoreGetNextReportKey && p_WerFreeString;
    int ok_k32 = p_WerRegisterMemoryBlock && p_WerUnregisterMemoryBlock && p_WerRegisterFile && p_WerUnregisterFile &&
                 p_WerGetFlags && p_WerSetFlags;
    memset(&S3, 0, sizeof(S3));

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.wer_tdh.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(18), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        int need = op <= 10 ? ok_wer : op <= 13 ? ok_k32 : 1;
        if (!need) { emit(k, "noapi", "0", "-"); continue; }
        wer_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (S3.rep) p_WerReportCloseHandle(S3.rep);
    if (S3.store) p_WerStoreClose(S3.store);
    for (int i = 0; i < 4; i++) if (S3.mem_reg[i]) p_WerUnregisterMemoryBlock(S3.mem[i]);
    if (ok_k32) {
        static const WCHAR *const kF[3] = { L"C:\\sw85_no_such_dir\\wer_a.txt", L"C:\\sw85_no_such_dir\\wer_b.log", L"" };
        for (int i = 0; i < 3; i++) if (S3.file_reg[i]) p_WerUnregisterFile(kF[i]);
        p_WerSetFlags(0x20 /* WER_FAULT_REPORTING_NO_UI */);
    }
    if (S3.man_loaded[0]) p_TdhUnloadManifestFromMemory(kManifestXml, (ULONG)sizeof(kManifestXml) - 1);
    if (S3.man_loaded[1]) p_TdhUnloadManifestFromMemory(kManifestBin, (ULONG)sizeof(kManifestBin));
}

/* =========================================================================
 * DOMAIN 4: Media Foundation byte streams, IStream wrappers, attributes and media types (200 steps)
 * ========================================================================= */
static const GUID SW_IID_IStream = { 0x0000000c, 0x0000, 0x0000, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID SW_IID_IPersistStream = { 0x00000109, 0x0000, 0x0000, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID SW_IID_MFByteStream = { 0xad4c1b00, 0x4bf7, 0x422f, { 0x91, 0x75, 0x75, 0x66, 0x93, 0xd9, 0x13, 0x0d } };
static const GUID SW_IID_MFAttributes = { 0x2cd2d921, 0xc447, 0x44a7, { 0xa1, 0x3c, 0x4a, 0xda, 0xbf, 0xc2, 0x47, 0xe3 } };
static const GUID kMT_Major = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
static const GUID kMT_Sub = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5 } };
static const GUID kMT_Indep = { 0xc9173739, 0x5e56, 0x461c, { 0xb7, 0x13, 0x46, 0xfb, 0x99, 0x5c, 0xb9, 0x5f } };
static const GUID kMT_Chans = { 0x37e48bf5, 0x645e, 0x4c5b, { 0x89, 0xde, 0xad, 0xa9, 0xe2, 0x9b, 0x69, 0x6a } };
static const GUID kMT_Rate = { 0x5faeeae7, 0x0290, 0x4c31, { 0x9e, 0x8a, 0xc5, 0x34, 0xf6, 0x8d, 0x9d, 0xba } };
static const GUID kMT_Bits = { 0xf2deb57f, 0x40fa, 0x4764, { 0xaa, 0x33, 0xed, 0x4f, 0x2d, 0x1f, 0xf6, 0x69 } };
static const GUID kMT_Align = { 0x322de230, 0x9eeb, 0x43bd, { 0xab, 0x7a, 0xff, 0x41, 0x22, 0x51, 0x54, 0x1d } };
static const GUID kMT_Avg = { 0x1aab75c8, 0xcfef, 0x451c, { 0xab, 0x95, 0xac, 0x03, 0x4b, 0x8e, 0x17, 0x31 } };
static const GUID kMT_FrameSize = { 0x1652c33d, 0xd6b2, 0x4012, { 0xb8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xa3, 0x7d } };
static const GUID kMFAudio = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMFVideo = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMFPcm = { 0x00000001, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMFFloat = { 0x00000003, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMFRgb32 = { 0x00000016, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kFmtWave = { 0x05589f81, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
static const GUID kFmtVih = { 0x05589f80, 0xc356, 0x11ce, { 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a } };
static const GUID kFmtVih2 = { 0xf72a76a0, 0xeb0a, 0x11d0, { 0xac, 0xe4, 0x00, 0x00, 0xc0, 0xcc, 0x16, 0xba } };
static const GUID kFmtMFVideo = { 0xaed4ab2d, 0x7326, 0x43cb, { 0x94, 0x64, 0xc8, 0x79, 0xca, 0xb9, 0xc4, 0x3d } };
static const GUID kAmRepr = { 0xe2e42ad2, 0x132c, 0x491e, { 0xa2, 0x68, 0x3c, 0x7c, 0x2d, 0xca, 0x18, 0x1f } };
static const GUID kKeyA = { 0x5357385a, 0x0001, 0x4000, { 0x80, 0, 0, 0, 0, 0, 0, 1 } };
static const GUID kKeyB = { 0x5357385a, 0x0002, 0x4000, { 0x80, 0, 0, 0, 0, 0, 0, 2 } };
static const GUID kKeyC = { 0x5357385a, 0x0003, 0x4000, { 0x80, 0, 0, 0, 0, 0, 0, 3 } };
static const GUID kGuidNull = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };

static HRESULT (WINAPI *p_MFStartup)(ULONG, DWORD);
static HRESULT (WINAPI *p_MFShutdown)(void);
static HRESULT (WINAPI *p_MFCreateTempFile)(int, int, int, void **);
static HRESULT (WINAPI *p_MFCreateMFByteStreamOnStream)(void *, void **);
static HRESULT (WINAPI *p_MFCreateStreamOnMFByteStream)(void *, void **);
static HRESULT (WINAPI *p_MFCreateStreamOnMFByteStreamEx)(void *, const GUID *, void **);
static HRESULT (WINAPI *p_MFCreateAttributes)(void **, UINT32);
static HRESULT (WINAPI *p_MFCreateMediaType)(void **);
static HRESULT (WINAPI *p_MFValidateMediaTypeSize)(GUID, UINT8 *, UINT32);
static HRESULT (WINAPI *p_MFRegisterLocalSchemeHandler)(PCWSTR, void *);
static HRESULT (WINAPI *p_MFRegisterLocalByteStreamHandler)(PCWSTR, PCWSTR, void *);
static HRESULT (WINAPI *p_CreateStreamOnHGlobal)(HGLOBAL, BOOL, void **);
static void (WINAPI *p_CoTaskMemFree)(void *);
static HRESULT (WINAPI *p_CoInitializeEx)(void *, DWORD);
static void (WINAPI *p_CoUninitialize)(void);

typedef HRESULT (STDMETHODCALLTYPE *PFN_StmIo)(void *, void *, ULONG, ULONG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_StmSeek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_StmSetSize)(void *, ULARGE_INTEGER);
typedef HRESULT (STDMETHODCALLTYPE *PFN_StmCopyTo)(void *, void *, ULARGE_INTEGER, ULARGE_INTEGER *, ULARGE_INTEGER *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_StmCommit)(void *, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_StmLock)(void *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_StmStat)(void *, STATSTG *, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_StmClone)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_BsDword)(void *, DWORD *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_BsQGet)(void *, UINT64 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_BsQSet)(void *, UINT64);
typedef HRESULT (STDMETHODCALLTYPE *PFN_BsBool)(void *, BOOL *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_BsSeek)(void *, int, LONGLONG, DWORD, UINT64 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtGetU32)(void *, const GUID *, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtGetU64)(void *, const GUID *, UINT64 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtGetGuid)(void *, const GUID *, GUID *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtGetType)(void *, const GUID *, int *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtGetItem)(void *, const GUID *, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtGetStrLen)(void *, const GUID *, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtGetStr)(void *, const GUID *, WCHAR *, UINT32, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtGetAllocStr)(void *, const GUID *, WCHAR **, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtGetBlob)(void *, const GUID *, UINT8 *, UINT32, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtKey)(void *, const GUID *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtSetU32)(void *, const GUID *, UINT32);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtSetU64)(void *, const GUID *, UINT64);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtSetDbl)(void *, const GUID *, double);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtSetGuid)(void *, const GUID *, const GUID *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtSetStr)(void *, const GUID *, const WCHAR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtSetBlob)(void *, const GUID *, const UINT8 *, UINT32);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtCount)(void *, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtByIndex)(void *, UINT32, GUID *, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtCopy)(void *, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtCompare)(void *, void *, int, BOOL *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_MtIsEqual)(void *, void *, DWORD *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_MtRepr)(void *, GUID, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_MtFreeRepr)(void *, GUID, void *);

/* IStream 3..13; IMFByteStream GetCapabilities 3 .. Close 17; IMFAttributes 3..32; IMFMediaType 33..37 */
enum { ST_READ = 3, ST_WRITE = 4, ST_SEEK = 5, ST_SETSIZE = 6, ST_COPYTO = 7, ST_COMMIT = 8, ST_REVERT = 9, ST_LOCK = 10,
       ST_STAT = 12, ST_CLONE = 13, BS_CAPS = 3, BS_GETLEN = 4, BS_SETLEN = 5, BS_GETPOS = 6, BS_SETPOS = 7, BS_EOS = 8,
       BS_READ = 9, BS_WRITE = 12, BS_SEEK = 15, BS_FLUSH = 16, BS_CLOSE = 17, AT_GETITEM = 3, AT_GETTYPE = 4,
       AT_COMPARE = 6, AT_GETU32 = 7, AT_GETU64 = 8, AT_GETGUID = 10, AT_GETSTRLEN = 11, AT_GETSTR = 12,
       AT_GETALLOCSTR = 13, AT_GETBLOBSIZE = 14, AT_GETBLOB = 15, AT_DELETE = 19, AT_DELALL = 20, AT_SETU32 = 21,
       AT_SETU64 = 22, AT_SETDBL = 23, AT_SETGUID = 24, AT_SETSTR = 25, AT_SETBLOB = 26, AT_LOCK = 28, AT_UNLOCK = 29,
       AT_COUNT = 30, AT_BYINDEX = 31, AT_COPYALL = 32, MT_MAJOR = 33, MT_COMPRESSED = 34, MT_ISEQUAL = 35,
       MT_REPR = 36, MT_FREEREPR = 37 };

static struct {
    void *bs[2], *st[2], *attr, *mt[2];
    int bs_kind[2];
    BYTE buf[8192];
} S4;

static const LONGLONG kMfOff[8] = { 0, 5, -1, -100, 0x10000, 0x100000, 17, 4096 };
static const ULONG kMfLen[6] = { 0, 1, 7, 100, 4096, 8192 };

static void mf_pat(BYTE *p, size_t n, BYTE seed) { for (size_t i = 0; i < n; i++) p[i] = (BYTE)(seed + i * 3); }

static HRESULT mf_new_bs(int slot, uint32_t b, uint32_t c)
{
    void *bs = NULL;
    HRESULT hr;
    int kind = (int)(b & 1);
    if (kind == 0) {
        hr = p_MFCreateTempFile((int)(1 + c % 3), (int)((c >> 2) % 5), (int)((c >> 5) % 3), &bs);
    } else {
        void *stm = NULL;
        hr = p_CreateStreamOnHGlobal(NULL, TRUE, &stm);
        if (SUCCEEDED(hr)) hr = p_MFCreateMFByteStreamOnStream(stm, &bs);
        com_rel(stm);
    }
    if (SUCCEEDED(hr) && bs) {
        com_clear(&S4.bs[slot]);
        S4.bs[slot] = bs;
        S4.bs_kind[slot] = kind;
    } else {
        com_rel(bs);
    }
    return hr;
}

static void mf_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    int s = (int)(a & 1);
    void *st = S4.st[s], *bs = S4.bs[s];
    if (op == 0) {
        HRESULT hr = mf_new_bs(s, b, c);
        snprintf(v, vn, "newbs:%d,k%lu,c%lu:%08lX", s, H(b & 1), H(c % 128), H(hr));
    } else if (op == 1) {
        void *o = NULL;
        static const GUID *const kWrapIid[4] = { &SW_IID_IStream, &SW_IID_IPersistStream, &SW_IID_MFByteStream, &SW_IID_MFAttributes };
        int ex = (int)(b % 5);
        HRESULT hr;
        if (!bs && !(c & 1)) { snprintf(v, vn, "wrap:%d:nobs", s); return; }
        if (ex == 0) hr = p_MFCreateStreamOnMFByteStream ? p_MFCreateStreamOnMFByteStream(bs, &o) : E_NOTIMPL;
        else hr = p_MFCreateStreamOnMFByteStreamEx ? p_MFCreateStreamOnMFByteStreamEx(bs, kWrapIid[ex - 1], &o) : E_NOTIMPL;
        if (SUCCEEDED(hr) && o && ex < 2) { com_clear(&S4.st[s]); S4.st[s] = o; }
        else com_rel(o);
        snprintf(v, vn, "wrap:%d,ex%d,bs%d:%08lX:%d", s, ex, bs != NULL, H(hr), o != NULL);
    } else if (!st && op >= 2 && op <= 9) {
        snprintf(v, vn, "st%d:none:op%lu", s, H(op));
    } else if (op == 2) {
        ULONG n = kMfLen[b % 6], w = 0xDEAD;
        mf_pat(S4.buf, n, (BYTE)c);
        HRESULT hr = VCALL(st, ST_WRITE, PFN_StmIo)(st, S4.buf, n, (d & 1) ? &w : NULL);
        snprintf(v, vn, "write:%d,%lu:%08lX:%lu", s, H(n), H(hr), H((d & 1) ? w : 0));
    } else if (op == 3) {
        ULONG n = kMfLen[b % 6], r = 0xDEAD;
        memset(S4.buf, 0, sizeof(S4.buf));
        HRESULT hr = VCALL(st, ST_READ, PFN_StmIo)(st, S4.buf, n, &r);
        snprintf(v, vn, "read:%d,%lu:%08lX:%lu:%08lX", s, H(n), H(hr), H(r), H(r <= n ? afnv(S4.buf, r) : 0));
    } else if (op == 4) {
        LARGE_INTEGER off;
        ULARGE_INTEGER np;
        off.QuadPart = kMfOff[b % 8];
        np.QuadPart = 0xDEAD;
        DWORD org = (DWORD)(c % 4);
        HRESULT hr = VCALL(st, ST_SEEK, PFN_StmSeek)(st, off, org, (d & 1) ? &np : NULL);
        snprintf(v, vn, "seek:%d,%ld,o%lu:%08lX:%lX", s, (long)kMfOff[b % 8], H(org), H(hr), H((d & 1) ? np.LowPart : 0));
    } else if (op == 5) {
        ULARGE_INTEGER sz;
        STATSTG ss;
        sz.QuadPart = (ULONGLONG)(kMfOff[b % 8] < 0 ? 0 : kMfOff[b % 8]);
        HRESULT hr = VCALL(st, ST_SETSIZE, PFN_StmSetSize)(st, sz);
        memset(&ss, 0, sizeof(ss));
        HRESULT h2 = VCALL(st, ST_STAT, PFN_StmStat)(st, &ss, STATFLAG_NONAME);
        snprintf(v, vn, "setsize:%d,%lX:%08lX:stat%08lX,%lX", s, H(sz.LowPart), H(hr), H(h2), H(ss.cbSize.LowPart));
    } else if (op == 6) {
        STATSTG ss;
        DWORD fl = (b & 1) ? STATFLAG_NONAME : (b & 2) ? STATFLAG_DEFAULT : 7;
        memset(&ss, 0, sizeof(ss));
        HRESULT hr = VCALL(st, ST_STAT, PFN_StmStat)(st, &ss, fl);
        int named = ss.pwcsName != NULL;
        if (ss.pwcsName && p_CoTaskMemFree) p_CoTaskMemFree(ss.pwcsName);
        snprintf(v, vn, "stat:%d,f%lu:%08lX:type%lu,sz%lX,mode%lX,named%d,clsid%08lX", s, H(fl), H(hr), H(ss.type),
                 H(ss.cbSize.LowPart), H(ss.grfMode), named, H(afnv(&ss.clsid, sizeof(ss.clsid))));
    } else if (op == 7) {
        void *cl = NULL;
        HRESULT hr = VCALL(st, ST_CLONE, PFN_StmClone)(st, &cl);
        char extra[48] = "-";
        if (SUCCEEDED(hr) && cl) {
            LARGE_INTEGER z;
            ULARGE_INTEGER p1, p2;
            ULONG r = 0;
            z.QuadPart = 0;
            p1.QuadPart = p2.QuadPart = 0;
            VCALL(cl, ST_SEEK, PFN_StmSeek)(cl, z, STREAM_SEEK_SET, &p1);
            VCALL(cl, ST_READ, PFN_StmIo)(cl, S4.buf, 16, &r);
            VCALL(st, ST_SEEK, PFN_StmSeek)(st, z, STREAM_SEEK_CUR, &p2);
            snprintf(extra, sizeof(extra), "r%lu,%08lX,orig%lX", H(r), H(afnv(S4.buf, r <= 16 ? r : 0)), H(p2.LowPart));
        }
        com_rel(cl);
        snprintf(v, vn, "clone:%d:%08lX:%s", s, H(hr), extra);
    } else if (op == 8) {
        void *dst = S4.st[1 - s];
        ULARGE_INTEGER n, rd, wr;
        n.QuadPart = kMfLen[b % 6];
        rd.QuadPart = wr.QuadPart = 0xDEAD;
        if (!dst) { snprintf(v, vn, "copyto:%d:nodst", s); return; }
        HRESULT hr = VCALL(st, ST_COPYTO, PFN_StmCopyTo)(st, dst, n, &rd, &wr);
        snprintf(v, vn, "copyto:%d,%lu:%08lX:%lX,%lX", s, H(n.LowPart), H(hr), H(rd.LowPart), H(wr.LowPart));
    } else if (op == 9) {
        ULARGE_INTEGER o, n;
        o.QuadPart = 0;
        n.QuadPart = 16;
        HRESULT h1 = VCALL(st, ST_COMMIT, PFN_StmCommit)(st, (DWORD)(b % 4));
        HRESULT h2 = VCALL(st, ST_REVERT, PFN_Hr)(st);
        HRESULT h3 = VCALL(st, ST_LOCK, PFN_StmLock)(st, o, n, (DWORD)(1u << (c % 3)));
        snprintf(v, vn, "commit:%d,%lu:%08lX:rev%08lX:lock%lu,%08lX", s, H(b % 4), H(h1), H(h2), H(1u << (c % 3)), H(h3));
    } else if (!bs && op >= 10 && op <= 12) {
        snprintf(v, vn, "bs%d:none:op%lu", s, H(op));
    } else if (op == 10) {
        DWORD caps = 0xDEAD;
        UINT64 len = 0xDEAD, pos = 0xDEAD;
        BOOL eos = 7;
        HRESULT h1 = VCALL(bs, BS_CAPS, PFN_BsDword)(bs, &caps), h2 = VCALL(bs, BS_GETLEN, PFN_BsQGet)(bs, &len);
        HRESULT h3 = VCALL(bs, BS_GETPOS, PFN_BsQGet)(bs, &pos), h4 = VCALL(bs, BS_EOS, PFN_BsBool)(bs, &eos);
        snprintf(v, vn, "bsinfo:%d,k%d:%08lX,%lX:%08lX,%lX:%08lX,%lX:%08lX,%d", s, S4.bs_kind[s], H(h1), H(caps), H(h2),
                 H((unsigned long)len), H(h3), H((unsigned long)pos), H(h4), eos);
    } else if (op == 11) {
        uint32_t m = b % 7;
        HRESULT hr;
        ULONG n = kMfLen[c % 6], io = 0xDEAD;
        UINT64 np = 0xDEAD;
        LONGLONG off = kMfOff[d % 8];
        if (m == 0) { mf_pat(S4.buf, n, (BYTE)d); hr = VCALL(bs, BS_WRITE, PFN_StmIo)(bs, S4.buf, n, &io); }
        else if (m == 1) { memset(S4.buf, 0, n); hr = VCALL(bs, BS_READ, PFN_StmIo)(bs, S4.buf, n, &io); }
        else if (m == 2) hr = VCALL(bs, BS_SEEK, PFN_BsSeek)(bs, (int)((d >> 4) % 3), off, (DWORD)((d >> 6) & 1), &np);
        else if (m == 3) hr = VCALL(bs, BS_SETLEN, PFN_BsQSet)(bs, (UINT64)(off < 0 ? 0 : off));
        else if (m == 4) hr = VCALL(bs, BS_SETPOS, PFN_BsQSet)(bs, (UINT64)(off < 0 ? 0x200000 : off));
        else if (m == 5) hr = VCALL(bs, BS_FLUSH, PFN_Hr)(bs);
        else { mf_pat(S4.buf, 32, 9); hr = VCALL(bs, BS_WRITE, PFN_StmIo)(bs, S4.buf, 0, &io); }
        snprintf(v, vn, "bsop:%d,m%lu,n%lu,off%ld:%08lX:io%lX:np%lX:%08lX", s, H(m), H(n), (long)off, H(hr), H(io),
                 H((unsigned long)np), H(m == 1 && io <= n ? afnv(S4.buf, io) : 0));
    } else if (op == 12) {
        HRESULT hr = VCALL(bs, BS_CLOSE, PFN_Hr)(bs);
        UINT64 len = 0xDEAD;
        HRESULT h2 = VCALL(bs, BS_GETLEN, PFN_BsQGet)(bs, &len);
        snprintf(v, vn, "bsclose:%d:%08lX:len%08lX,%lX", s, H(hr), H(h2), H((unsigned long)len));
    } else if (op == 13) {
        /* IMFAttributes item edge cases on the carried store */
        static const UINT32 kInit[3] = { 0, 1, 100 };
        uint32_t m = b % 12;
        const GUID *key = (c % 3) == 0 ? &kKeyA : (c % 3) == 1 ? &kKeyB : &kKeyC;
        HRESULT hr = S_OK;
        char ex[64] = "-";
        if (!S4.attr || m == 0) {
            void *at = NULL;
            hr = p_MFCreateAttributes(&at, kInit[d % 3]);
            if (SUCCEEDED(hr) && at) { com_clear(&S4.attr); S4.attr = at; } else com_rel(at);
            snprintf(v, vn, "attr:new,%lu:%08lX", H(kInit[d % 3]), H(hr));
            return;
        }
        void *at = S4.attr;
        if (m == 1) hr = VCALL(at, AT_SETU32, PFN_AtSetU32)(at, key, d);
        else if (m == 2) hr = VCALL(at, AT_SETSTR, PFN_AtSetStr)(at, key, (d & 1) ? L"sw85 attribute string" : L"");
        else if (m == 3) { BYTE blob[24]; mf_pat(blob, sizeof(blob), (BYTE)d); hr = VCALL(at, AT_SETBLOB, PFN_AtSetBlob)(at, key, blob, (UINT32)(d % 25)); }
        else if (m == 4) hr = VCALL(at, AT_SETDBL, PFN_AtSetDbl)(at, key, (double)d / 7.0);
        else if (m == 5) { UINT32 x = 0xDEAD; hr = VCALL(at, AT_GETU32, PFN_AtGetU32)(at, key, &x); snprintf(ex, sizeof(ex), "%lX", H(x)); }
        else if (m == 6) { UINT64 x = 0xDEAD; hr = VCALL(at, AT_GETU64, PFN_AtGetU64)(at, key, &x); snprintf(ex, sizeof(ex), "%lX", H((unsigned long)x)); }
        else if (m == 7) {
            WCHAR s2[32];
            UINT32 ln = 0xDEAD, ln2 = 0xDEAD;
            HRESULT h0 = VCALL(at, AT_GETSTRLEN, PFN_AtGetStrLen)(at, key, &ln);
            memset(s2, 0, sizeof(s2));
            hr = VCALL(at, AT_GETSTR, PFN_AtGetStr)(at, key, s2, (UINT32)(d % 2 ? 4 : 32), &ln2);
            char sa[32];
            w2a(s2, 32, sa, sizeof(sa));
            snprintf(ex, sizeof(ex), "len%08lX,%lX:%lX:%s", H(h0), H(ln), H(ln2), sa);
        } else if (m == 8) {
            WCHAR *as = NULL;
            UINT32 ln = 0xDEAD;
            hr = VCALL(at, AT_GETALLOCSTR, PFN_AtGetAllocStr)(at, key, &as, &ln);
            snprintf(ex, sizeof(ex), "%lX,%08lX", H(ln), H(as ? wfnv(as) : 0));
            if (as && p_CoTaskMemFree) p_CoTaskMemFree(as);
        } else if (m == 9) {
            UINT8 bb[32];
            UINT32 bs2 = 0xDEAD, got = 0xDEAD;
            HRESULT h0 = VCALL(at, AT_GETBLOBSIZE, PFN_AtGetStrLen)(at, key, &bs2);
            memset(bb, 0, sizeof(bb));
            hr = VCALL(at, AT_GETBLOB, PFN_AtGetBlob)(at, key, bb, (UINT32)(d % 2 ? 4 : 32), &got);
            snprintf(ex, sizeof(ex), "size%08lX,%lX:%lX,%08lX", H(h0), H(bs2), H(got), H(got <= 32 ? afnv(bb, got) : 0));
        } else if (m == 10) {
            int ty = -1;
            UINT32 cnt = 0xDEAD;
            GUID g;
            HRESULT h0 = VCALL(at, AT_GETTYPE, PFN_AtGetType)(at, key, &ty);
            HRESULT h1 = VCALL(at, AT_GETITEM, PFN_AtGetItem)(at, key, NULL);
            VCALL(at, AT_COUNT, PFN_AtCount)(at, &cnt);
            memset(&g, 0, sizeof(g));
            hr = VCALL(at, AT_BYINDEX, PFN_AtByIndex)(at, (UINT32)(d % 4), &g, NULL);
            snprintf(ex, sizeof(ex), "type%08lX,%d:item%08lX:n%lu:idx%lu,%08lX", H(h0), ty, H(h1), H(cnt), H(d % 4), H(afnv(&g, sizeof(g))));
        } else {
            int sub = (int)(d % 5);
            if (sub == 0) hr = VCALL(at, AT_DELETE, PFN_AtKey)(at, key);
            else if (sub == 1) hr = VCALL(at, AT_DELALL, PFN_Hr)(at);
            else if (sub == 2) { hr = VCALL(at, AT_LOCK, PFN_Hr)(at); VCALL(at, AT_UNLOCK, PFN_Hr)(at); }
            else if (sub == 3 && S4.mt[0]) hr = VCALL(at, AT_COPYALL, PFN_AtCopy)(at, S4.mt[0]);
            else if (sub == 4 && S4.mt[0]) { BOOL eq = 7; hr = VCALL(at, AT_COMPARE, PFN_AtCompare)(at, S4.mt[0], (int)(d % 3), &eq); snprintf(ex, sizeof(ex), "eq%d", eq); }
            else hr = S_FALSE;
            if (sub != 4) snprintf(ex, sizeof(ex), "sub%d", sub);
        }
        snprintf(v, vn, "attr:m%lu,k%lu:%08lX:%s", H(m), H(c % 3), H(hr), ex);
    } else if (op == 14) {
        uint32_t m = b % 8;
        int t = (int)((a >> 1) & 1);
        HRESULT hr = S_OK;
        char ex[64] = "-";
        if (!S4.mt[t] || m == 0) {
            void *mt = NULL;
            hr = p_MFCreateMediaType(&mt);
            if (SUCCEEDED(hr) && mt) { com_clear(&S4.mt[t]); S4.mt[t] = mt; } else com_rel(mt);
            snprintf(v, vn, "mt:new%d:%08lX", t, H(hr));
            return;
        }
        void *mt = S4.mt[t];
        if (m == 1) {
            /* complete PCM/float audio or RGB32 video */
            int vid = (d & 3) == 3;
            VCALL(mt, AT_SETGUID, PFN_AtSetGuid)(mt, &kMT_Major, vid ? &kMFVideo : &kMFAudio);
            hr = VCALL(mt, AT_SETGUID, PFN_AtSetGuid)(mt, &kMT_Sub, vid ? &kMFRgb32 : (d & 1) ? &kMFFloat : &kMFPcm);
            if (vid) {
                VCALL(mt, AT_SETU64, PFN_AtSetU64)(mt, &kMT_FrameSize, ((UINT64)64 << 32) | 48);
            } else {
                UINT32 ch = 1 + (c % 2), bits = (d & 1) ? 32 : 16;
                VCALL(mt, AT_SETU32, PFN_AtSetU32)(mt, &kMT_Chans, ch);
                VCALL(mt, AT_SETU32, PFN_AtSetU32)(mt, &kMT_Rate, 44100);
                VCALL(mt, AT_SETU32, PFN_AtSetU32)(mt, &kMT_Bits, bits);
                VCALL(mt, AT_SETU32, PFN_AtSetU32)(mt, &kMT_Align, ch * bits / 8);
                VCALL(mt, AT_SETU32, PFN_AtSetU32)(mt, &kMT_Avg, 44100 * ch * bits / 8);
            }
            snprintf(ex, sizeof(ex), "fill%s", vid ? "vid" : (d & 1) ? "flt" : "pcm");
        } else if (m == 2) {
            GUID g;
            memset(&g, 0, sizeof(g));
            hr = VCALL(mt, MT_MAJOR, PFN_AtCopy)(mt, &g);
            snprintf(ex, sizeof(ex), "%08lX", H(g.Data1));
        } else if (m == 3) {
            BOOL cmp = 7;
            if (d & 1) VCALL(mt, AT_SETU32, PFN_AtSetU32)(mt, &kMT_Indep, (d >> 1) & 1);
            hr = VCALL(mt, MT_COMPRESSED, PFN_BsBool)(mt, &cmp);
            snprintf(ex, sizeof(ex), "c%d", cmp);
        } else if (m == 4) {
            DWORD fl = 0xDEAD;
            void *o = S4.mt[1 - t];
            hr = VCALL(mt, MT_ISEQUAL, PFN_MtIsEqual)(mt, o ? o : mt, &fl);
            snprintf(ex, sizeof(ex), "o%d,fl%lX", o != NULL, H(fl));
        } else if (m == 5) {
            void *rep = NULL;
            const GUID *rg = (d % 3) == 0 ? &kAmRepr : (d % 3) == 1 ? &kFmtWave : &kGuidNull;
            hr = VCALL(mt, MT_REPR, PFN_MtRepr)(mt, *rg, &rep);
            if (SUCCEEDED(hr) && rep) {
                /* AM_MEDIA_TYPE: majortype, subtype, bFixed, bTemporal, lSampleSize, formattype, pUnk, cbFormat */
                ULONG cbf = 0;
                memcpy(&cbf, (BYTE *)rep + 16 + 16 + 12 + 16 + sizeof(void *) + (sizeof(void *) == 8 ? 4 : 0), 4);
                snprintf(ex, sizeof(ex), "r%lu,cb%lu", H(d % 3), H(cbf));
                VCALL(mt, MT_FREEREPR, PFN_MtFreeRepr)(mt, *rg, rep);
            } else {
                snprintf(ex, sizeof(ex), "r%lu", H(d % 3));
            }
        } else if (m == 6) {
            UINT32 x = 0xDEAD;
            hr = VCALL(mt, AT_GETU32, PFN_AtGetU32)(mt, &kMT_Major, &x); /* GUID item read as UINT32 */
            snprintf(ex, sizeof(ex), "x%lX", H(x));
        } else {
            hr = VCALL(mt, AT_DELALL, PFN_Hr)(mt);
            snprintf(ex, sizeof(ex), "clear");
        }
        snprintf(v, vn, "mt:%d,m%lu:%08lX:%s", t, H(m), H(hr), ex);
    } else {
        /* op 15: MFValidateMediaTypeSize and local registration argument checks */
        static const UINT32 kSz[6] = { 0, 17, 18, 87, 88, 1000 };
        static UINT8 blk[1024];
        int g = (int)(b % 7);
        const GUID *fmt = g == 0 ? &kFmtWave : g == 1 ? &kFmtVih : g == 2 ? &kFmtVih2 : g == 3 ? &kFmtMFVideo : g == 4 ? &kGuidNull :
                          g == 5 ? &kMFAudio : &kKeyA;
        memset(blk, 0, sizeof(blk));
        if (c & 1) { blk[16] = (BYTE)(c >> 1); blk[17] = 0; } /* WAVEFORMATEX.cbSize */
        HRESULT hr = p_MFValidateMediaTypeSize ? p_MFValidateMediaTypeSize(*fmt, (d & 7) ? blk : NULL, kSz[d % 6]) : E_NOTIMPL;
        HRESULT h1 = p_MFRegisterLocalSchemeHandler ? p_MFRegisterLocalSchemeHandler((a & 2) ? L"sw85" : NULL, NULL) : E_NOTIMPL;
        HRESULT h2 = p_MFRegisterLocalByteStreamHandler ? p_MFRegisterLocalByteStreamHandler((a & 4) ? L".sw85" : NULL, NULL, NULL) : E_NOTIMPL;
        HMODULE mp = GetModuleHandleW(L"mfplat.dll");
        int has = (mp && GetProcAddress(mp, "MFHasLocallyRegisteredByteStreamHandlers")) |
                  ((mp && GetProcAddress(mp, "MFHasLocallyRegisteredSchemeHandlers")) ? 2 : 0) |
                  ((mp && GetProcAddress(mp, "MFIsLocallyRegisteredMimeType")) ? 4 : 0);
        snprintf(v, vn, "validate:g%d,c%lu,sz%lu,p%d:%08lX:reg%08lX,%08lX:has%d", g, H(c & 0xFF), H(kSz[d % 6]), (d & 7) != 0,
                 H(hr), H(h1), H(h2), has);
    }
}

static void fuzz_mf_bstr(void)
{
    const uint64_t seed = 0x8504F0B5E7A00001ULL;
    HMODULE mp = LoadLibraryA("mfplat.dll"), mo = LoadLibraryA("ole32.dll");
    LOAD(mp, MFStartup); LOAD(mp, MFShutdown); LOAD(mp, MFCreateTempFile); LOAD(mp, MFCreateMFByteStreamOnStream);
    LOAD(mp, MFCreateStreamOnMFByteStream); LOAD(mp, MFCreateStreamOnMFByteStreamEx); LOAD(mp, MFCreateAttributes);
    LOAD(mp, MFCreateMediaType); LOAD(mp, MFValidateMediaTypeSize); LOAD(mp, MFRegisterLocalSchemeHandler);
    LOAD(mp, MFRegisterLocalByteStreamHandler);
    LOAD(mo, CreateStreamOnHGlobal); LOAD(mo, CoTaskMemFree);
    int ok = p_MFStartup && p_MFShutdown && p_MFCreateTempFile && p_MFCreateMFByteStreamOnStream && p_MFCreateAttributes &&
             p_MFCreateMediaType && p_CreateStreamOnHGlobal;
    int started = 0;
    memset(&S4, 0, sizeof(S4));
    if (ok) {
        started = SUCCEEDED(p_MFStartup(0x00020070 /* MF_VERSION */, 1 /* MFSTARTUP_LITE */));
        ok = started;
    }
    if (ok) {
        mf_new_bs(0, 1, 0); /* slot 0: HGLOBAL stream; slot 1: temp file (read/write, delete-if-exist) */
        mf_new_bs(1, 0, 2 | (4 << 2));
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.mf_bstr.%03d", step);
        step_seed(seed, step);
        uint32_t r0 = rng_u32(16), a0 = rng_u32(65536), b0 = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        /* wrap both byte streams first */
        uint32_t op = step < 2 ? 1 : r0, b = step < 2 ? 0 : b0;
        volatile uint32_t a = step < 2 ? (uint32_t)step : a0; /* volatile: live across setjmp */
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        mf_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    for (int i = 0; i < 2; i++) { com_clear(&S4.st[i]); com_clear(&S4.bs[i]); com_clear(&S4.mt[i]); }
    com_clear(&S4.attr);
    if (started) p_MFShutdown();
}

/* =========================================================================
 * DOMAIN 5: shell/comctl32/oleaut32/urlmon/uxtheme ordinals and odd named exports (200 steps)
 * ========================================================================= */
typedef struct SW_DTVT {
    HRESULT (STDMETHODCALLTYPE *qi)(void *, const GUID *, void **);
    ULONG (STDMETHODCALLTYPE *addref)(void *);
    ULONG (STDMETHODCALLTYPE *release)(void *);
    HRESULT (STDMETHODCALLTYPE *enter)(void *, void *, DWORD, POINTL, DWORD *);
    HRESULT (STDMETHODCALLTYPE *over)(void *, DWORD, POINTL, DWORD *);
    HRESULT (STDMETHODCALLTYPE *leave)(void *);
    HRESULT (STDMETHODCALLTYPE *drop)(void *, void *, DWORD, POINTL, DWORD *);
} SW_DTVT;
typedef struct SW_SPVT {
    HRESULT (STDMETHODCALLTYPE *qi)(void *, const GUID *, void **);
    ULONG (STDMETHODCALLTYPE *addref)(void *);
    ULONG (STDMETHODCALLTYPE *release)(void *);
    HRESULT (STDMETHODCALLTYPE *qs)(void *, const GUID *, const GUID *, void **);
} SW_SPVT;
typedef struct SW_INVT {
    HRESULT (STDMETHODCALLTYPE *qi)(void *, const GUID *, void **);
    ULONG (STDMETHODCALLTYPE *addref)(void *);
    ULONG (STDMETHODCALLTYPE *release)(void *);
    HRESULT (STDMETHODCALLTYPE *first)(void *, void *, void *, void *, void *);
} SW_INVT;
typedef struct { const SW_DTVT *vt; } SW_DT;
typedef struct { const SW_SPVT *vt; } SW_SP;
typedef struct { const SW_INVT *vt; } SW_IN;
typedef struct { DWORD dwSize, x2; HWND hwnd; DWORD dx, dy; LPRECT scroll, clip; HRGN rgn; LPRECT update; DWORD flags,
                 interval, dx_step, dy_step;
                 INT (WINAPI *fn)(HWND, INT, INT, const RECT *, const RECT *, HRGN, LPRECT, UINT); } SW_SMOOTH;

static const GUID SW_IID_ServiceProvider = { 0x6d5140c1, 0x7436, 0x11ce, { 0x80, 0x34, 0x00, 0xaa, 0x00, 0x60, 0x09, 0xfa } };

static struct {
    /* drop target script and trace */
    HRESULT enter_hr, drop_hr;
    int eff_mode;
    char trace[32];
    int ntrace;
    DWORD keys, eff_in;
    LONG px, py;
    /* service provider script and trace */
    int sp_mode, qi_sp, qs_calls;
    uint32_t qs_hash;
    int inner_calls, inner_args_ok;
    HRESULT inner_hr;
    /* smooth scroll trace */
    int sc_calls;
    long sc_dx, sc_dy;
    /* carried state */
    HANDLE tq[2];
    HWND wnd;
    BSTR bstr;
    int bstr_refs;
} S5;

static int g_ir_args[4];

static HRESULT STDMETHODCALLTYPE ob_qi(void *t, const GUID *iid, void **o) { (void)t; (void)iid; *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE ob_addref(void *t) { (void)t; return 2; }
static ULONG STDMETHODCALLTYPE ob_release(void *t) { (void)t; return 1; }
static void dt_note(char ch) { if (S5.ntrace < 30) { S5.trace[S5.ntrace++] = ch; S5.trace[S5.ntrace] = 0; } }
static HRESULT STDMETHODCALLTYPE dt_enter(void *t, void *obj, DWORD keys, POINTL pt, DWORD *eff)
{
    (void)t; (void)obj;
    dt_note('E');
    S5.keys = keys;
    S5.px = pt.x;
    S5.py = pt.y;
    S5.eff_in = eff ? *eff : 0xDEAD;
    if (eff && S5.eff_mode == 0) *eff = 0;
    else if (eff && S5.eff_mode == 1) *eff = 1 /* DROPEFFECT_COPY */;
    return S5.enter_hr;
}
static HRESULT STDMETHODCALLTYPE dt_over(void *t, DWORD keys, POINTL pt, DWORD *eff) { (void)t; (void)keys; (void)pt; (void)eff; dt_note('O'); return S_OK; }
static HRESULT STDMETHODCALLTYPE dt_leave(void *t) { (void)t; dt_note('L'); return S_OK; }
static HRESULT STDMETHODCALLTYPE dt_drop(void *t, void *obj, DWORD keys, POINTL pt, DWORD *eff)
{
    (void)t; (void)obj; (void)keys; (void)pt;
    dt_note('D');
    if (eff) dt_note(*eff == 1 ? '1' : *eff == 0 ? '0' : '*');
    return S5.drop_hr;
}
static const SW_DTVT g_dt_vt = { ob_qi, ob_addref, ob_release, dt_enter, dt_over, dt_leave, dt_drop };
static const SW_DTVT g_do_vt = { ob_qi, ob_addref, ob_release, NULL, NULL, NULL, NULL }; /* IDataObject stand-in */
static SW_DT g_dt = { &g_dt_vt }, g_do = { &g_do_vt };

static HRESULT STDMETHODCALLTYPE in_first(void *t, void *a1, void *a2, void *a3, void *a4)
{
    (void)t;
    S5.inner_calls++;
    S5.inner_args_ok = a1 == &g_ir_args[0] && a2 == &g_ir_args[1] && a3 == &g_ir_args[2] && a4 == &g_ir_args[3];
    return S5.inner_hr;
}
static const SW_INVT g_in_vt = { ob_qi, ob_addref, ob_release, in_first };
static SW_IN g_in = { &g_in_vt };

static HRESULT STDMETHODCALLTYPE sp_qi(void *t, const GUID *iid, void **o)
{
    *o = NULL;
    if (!memcmp(iid, &SW_IID_ServiceProvider, sizeof(GUID))) {
        S5.qi_sp++;
        if (S5.sp_mode > 0) { *o = t; return S_OK; }
    }
    return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE sp_qs(void *t, const GUID *svc, const GUID *riid, void **o)
{
    (void)t;
    S5.qs_calls++;
    S5.qs_hash = fnv_acc(afnv(svc, sizeof(GUID)), riid, sizeof(GUID));
    *o = NULL;
    if (S5.sp_mode == 2) { *o = &g_in; return S_OK; }
    return E_FAIL;
}
static const SW_SPVT g_sp_vt = { sp_qi, ob_addref, ob_release, sp_qs };
static SW_SP g_sp = { &g_sp_vt };

static INT WINAPI sc_fn(HWND h, INT dx, INT dy, const RECT *sr, const RECT *cr, HRGN rg, LPRECT ur, UINT fl)
{
    (void)h; (void)sr; (void)cr; (void)rg; (void)ur; (void)fl;
    S5.sc_calls++;
    S5.sc_dx += dx;
    S5.sc_dy += dy;
    return 1 /* NULLREGION */;
}

static BOOL (WINAPI *p_SHSimulateDrop)(void *, void *, DWORD, POINTL *, DWORD *);
static HRESULT (WINAPI *p_IUnknown_HandleIRestrict)(void *, void *, void *, void *, void *);
static HANDLE (WINAPI *p_SHCreateTimerQueue)(void);
static BOOL (WINAPI *p_SHDeleteTimerQueue)(HANDLE);
static BOOL (WINAPI *p_PathIsTemporaryW)(LPCWSTR);
static LPWSTR (WINAPI *p_SheRemoveQuotesW)(LPWSTR);
static BOOL (WINAPI *p_SheShortenPathW)(LPWSTR, BOOL);
static BOOL (WINAPI *p_SmoothScrollWindow)(const SW_SMOOTH *);
static BOOL (WINAPI *p_MirrorIcon)(HICON *, HICON *);
static HRESULT (WINAPI *p_SysAddRefString)(BSTR);
static void (WINAPI *p_SysReleaseString)(BSTR);
static BSTR (WINAPI *p_SysAllocString)(const OLECHAR *);
static void (WINAPI *p_SysFreeString)(BSTR);
static UINT (WINAPI *p_SysStringLen)(BSTR);
static HRESULT (WINAPI *p_IsProtectedModeURL)(LPCWSTR);
static BOOL (WINAPI *p_IsInternetESCEnabledLocal)(void);
/* Win11 urlmon #111 is a stub that ignores its URL (x64: 1 for every input, NULL too) and on x86 does not pop the
 * stdcall argument: ESP drifted by 4 in sh_step's FPO frame and its /GS cookie check failed with 0xC0000409 at
 * fuzz.sh_ord_ui.005. The call runs on a throwaway thread that ends with ExitThread instead of returning, so any
 * stack-cleanup mismatch never reaches a checked frame; x64 rows are unchanged. */
static LPCWSTR g_pm_url;
static volatile HRESULT g_pm_hr;
static DWORD WINAPI pm_thread(LPVOID unused)
{
    (void)unused;
    g_pm_hr = p_IsProtectedModeURL(g_pm_url);
    ExitThread(0);
}
static DWORD (WINAPI *p_QueryThemeServices)(void);
static HRESULT (WINAPI *p_CheckThemeSignature)(LPCWSTR);
static HWND (WINAPI *p_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
static BOOL (WINAPI *p_DestroyWindow)(HWND);
static HICON (WINAPI *p_CreateIconIndirect)(ICONINFO *);
static BOOL (WINAPI *p_GetIconInfo)(HICON, ICONINFO *);
static BOOL (WINAPI *p_DestroyIcon)(HICON);
static HBITMAP (WINAPI *p_CreateBitmap)(int, int, UINT, UINT, const void *);
static int (WINAPI *p_GetDIBits)(HDC, HBITMAP, UINT, UINT, void *, BITMAPINFO *, UINT);
static BOOL (WINAPI *p_DeleteObject)(HGDIOBJ);
static HDC (WINAPI *p_CreateCompatibleDC)(HDC);
static BOOL (WINAPI *p_DeleteDC)(HDC);

/* 32bpp icon with a left/right asymmetric color image and mask. */
static HICON sh_icon(int sz, BYTE seed)
{
    static DWORD bits[32 * 32];
    static BYTE mask[32 * 4];
    for (int y = 0; y < sz; y++)
        for (int x = 0; x < sz; x++) bits[y * sz + x] = 0xFF000000u | (DWORD)((x * 255 / sz) << 16) | (DWORD)((y * 7 + seed) & 0xFF) << 8 | (DWORD)(x < sz / 3 ? 0xFF : 0);
    memset(mask, 0, sizeof(mask));
    int ms = ((sz + 15) / 16) * 2; /* 1bpp rows are WORD aligned */
    for (int y = 0; y < sz; y++) mask[y * ms] = (BYTE)(y & 1 ? 0xF0 : 0x80); /* left columns transparent on odd rows */
    ICONINFO ii;
    ii.fIcon = TRUE;
    ii.xHotspot = ii.yHotspot = 0;
    ii.hbmColor = p_CreateBitmap(sz, sz, 1, 32, bits);
    ii.hbmMask = p_CreateBitmap(sz, sz, 1, 1, mask);
    HICON h = (ii.hbmColor && ii.hbmMask) ? p_CreateIconIndirect(&ii) : NULL;
    if (ii.hbmColor) p_DeleteObject(ii.hbmColor);
    if (ii.hbmMask) p_DeleteObject(ii.hbmMask);
    return h;
}

/* Hash of an icon's color and mask bits read back as 32bpp top-down DIBs. */
static uint32_t sh_icon_hash(HICON h, int *w)
{
    ICONINFO ii;
    uint32_t hh = 0;
    *w = -1;
    if (!h || !p_GetIconInfo(h, &ii)) return 0;
    HDC dc = p_CreateCompatibleDC(NULL);
    static DWORD px[64 * 64];
    HBITMAP bm[2];
    bm[0] = ii.hbmColor;
    bm[1] = ii.hbmMask;
    hh = 2166136261u;
    for (int i = 0; i < 2; i++) {
        if (!bm[i]) continue;
        BITMAPINFO bi;
        memset(&bi, 0, sizeof(bi));
        bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
        if (!p_GetDIBits(dc, bm[i], 0, 0, NULL, &bi, DIB_RGB_COLORS)) continue;
        int bw = bi.bmiHeader.biWidth, bh = bi.bmiHeader.biHeight < 0 ? -bi.bmiHeader.biHeight : bi.bmiHeader.biHeight;
        if (i == 0) *w = bw;
        if (bw <= 0 || bw > 64 || bh <= 0 || bh > 64) continue;
        memset(&bi, 0, sizeof(bi));
        bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
        bi.bmiHeader.biWidth = bw;
        bi.bmiHeader.biHeight = -bh;
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        bi.bmiHeader.biCompression = BI_RGB;
        memset(px, 0, sizeof(px));
        int lines = p_GetDIBits(dc, bm[i], 0, (UINT)bh, px, &bi, DIB_RGB_COLORS);
        hh = fnv_acc(hh, px, (size_t)bw * (size_t)bh * 4);
        hh = fnv_acc(hh, &lines, sizeof(lines));
    }
    p_DeleteDC(dc);
    if (ii.hbmColor) p_DeleteObject(ii.hbmColor);
    if (ii.hbmMask) p_DeleteObject(ii.hbmMask);
    return hh;
}

static void sh_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    if (op == 0 || op == 1) {
        if (!p_SHSimulateDrop) { snprintf(v, vn, "simdrop:noapi"); return; }
        static const HRESULT kHr[4] = { S_OK, E_FAIL, S_FALSE, (HRESULT)0x80040100L /* DRAGDROP_E_NOTREGISTERED */ };
        POINTL pt;
        DWORD eff = (c & 4) ? 7 : 0;
        pt.x = (LONG)(a % 100) - 20;
        pt.y = (LONG)(b % 50);
        S5.enter_hr = kHr[a % 4];
        S5.drop_hr = kHr[(b >> 3) % 4];
        S5.eff_mode = (int)(c % 3);
        S5.ntrace = 0;
        S5.trace[0] = 0;
        S5.keys = S5.eff_in = 0xDEAD;
        S5.px = S5.py = -999;
        DWORD keys = d & 0x3F;
        BOOL r = p_SHSimulateDrop(&g_dt, &g_do, keys, (c & 8) ? &pt : NULL, (c & 16) ? &eff : NULL);
        snprintf(v, vn, "simdrop:e%08lX,d%08lX,m%d,pt%d,ef%d:%ld:%s:k%lX,pt%ld,%ld,in%lX:out%lX", H(S5.enter_hr), H(S5.drop_hr),
                 S5.eff_mode, (c & 8) != 0, (c & 16) != 0, (long)r, S5.trace, H(S5.keys), (long)S5.px, (long)S5.py,
                 H(S5.eff_in), H((c & 16) ? eff : 0));
    } else if (op == 2) {
        if (!p_IUnknown_HandleIRestrict) { snprintf(v, vn, "irestrict:noapi"); return; }
        static const HRESULT kHr[3] = { S_OK, S_FALSE, (HRESULT)0x80070005L };
        int uk = (int)(a % 4);
        S5.sp_mode = uk == 1 ? 0 : uk == 2 ? 1 : 2;
        S5.qi_sp = S5.qs_calls = S5.inner_calls = S5.inner_args_ok = 0;
        S5.qs_hash = 0;
        S5.inner_hr = kHr[b % 3];
        void *unk = uk == 0 ? NULL : (void *)&g_sp;
        HRESULT hr = p_IUnknown_HandleIRestrict(unk, &g_ir_args[0], &g_ir_args[1], &g_ir_args[2], (c & 3) ? &g_ir_args[3] : NULL);
        snprintf(v, vn, "irestrict:u%d,a4%d,in%08lX:%08lX:qi%d,qs%d,%08lX,inner%d,%d", uk, (c & 3) != 0, H(S5.inner_hr), H(hr),
                 S5.qi_sp, S5.qs_calls, H(S5.qs_hash), S5.inner_calls, S5.inner_args_ok);
    } else if (op == 3) {
        if (!p_SHCreateTimerQueue || !p_SHDeleteTimerQueue) { snprintf(v, vn, "tq:noapi"); return; }
        int i = (int)(a & 1), del = (b & 1) && S5.tq[i];
        if (del) {
            /* a queue is deleted once even if both slots hold it */
            HANDLE h = S5.tq[i];
            S5.tq[i] = NULL;
            if (S5.tq[1 - i] == h) S5.tq[1 - i] = NULL;
            SetLastError(0);
            BOOL r = p_SHDeleteTimerQueue(h);
            DWORD e = GetLastError();
            snprintf(v, vn, "tq:del%d:%d:%lu", i, r, H(r ? 0 : e));
        } else {
            HANDLE h = p_SHCreateTimerQueue(), old = S5.tq[i];
            int same = h && h == S5.tq[1 - i];
            if (h) {
                S5.tq[i] = h;
                if (old && old != h && old != S5.tq[1 - i]) p_SHDeleteTimerQueue(old);
            }
            snprintf(v, vn, "tq:new%d:%d:repl%d:same%d", i, h != NULL, old != NULL, same);
        }
    } else if (op == 4) {
        if (!p_PathIsTemporaryW) { snprintf(v, vn, "pathtemp:noapi"); return; }
        WCHAR tmp[MAX_PATH + 16];
        int k = (int)(a % 6);
        DWORD n = GetTempPathW(MAX_PATH, tmp);
        if (k == 1 && n && n < MAX_PATH) wcscat(tmp, L"sw85_missing.tmp");
        const WCHAR *p = k <= 1 ? tmp : k == 2 ? L"C:\\Windows" : k == 3 ? L"C:\\sw85_no_such_dir\\x.tmp" : k == 4 ? L"" : NULL;
        SetLastError(0);
        BOOL r = p_PathIsTemporaryW(p);
        snprintf(v, vn, "pathtemp:%d:%d", k, r != 0);
    } else if (op == 5 || op == 6) {
        static const WCHAR *const kS[8] = { L"\"C:\\Program Files\\x.exe\"", L"\"abc", L"abc\"", L"\"\"", L"", L"\"a\"b\"",
                                            L"no quotes", L"\"C:\\Windows\\System32\"" };
        WCHAR buf[MAX_PATH];
        int k = (int)(a % 8);
        wcscpy(buf, kS[k]);
        char out[80];
        if (op == 5) {
            if (!p_SheRemoveQuotesW) { snprintf(v, vn, "shequotes:noapi"); return; }
            LPWSTR r = p_SheRemoveQuotesW(buf);
            w2a(buf, MAX_PATH, out, sizeof(out));
            snprintf(v, vn, "shequotes:%d:ret%s:%s", k, r == buf ? "buf" : r ? "other" : "null", out);
        } else {
            static const WCHAR *const kP[4] = { L"C:\\Program Files", L"C:\\Windows\\System32", L"C:\\sw85_no_such_dir\\long name x",
                                                L"C:\\PROGRA~1" };
            if (!p_SheShortenPathW) { snprintf(v, vn, "sheshorten:noapi"); return; }
            int pk = (int)(b % 4);
            wcscpy(buf, kP[pk]);
            BOOL r = p_SheShortenPathW(buf, (BOOL)(c & 1));
            w2a(buf, MAX_PATH, out, sizeof(out));
            snprintf(v, vn, "sheshorten:%d,s%lu:%d:%s", pk, H(c & 1), r != 0, out);
        }
    } else if (op == 7) {
        if (!p_SmoothScrollWindow) { snprintf(v, vn, "smooth:noapi"); return; }
        static const DWORD kFl[4] = { 0x60000, 0x60002, 0x40000 | 0x20000 | 0x4, 0x20000 };
        SW_SMOOTH ss;
        RECT rc = { 0, 0, 40, 30 }, upd = { 1, 2, 3, 4 };
        memset(&ss, 0, sizeof(ss));
        int sk = (int)(a % 4);
        ss.dwSize = sk == 1 ? 0 : sk == 2 ? (DWORD)sizeof(ss) + 4 : (DWORD)sizeof(ss);
        ss.x2 = (b & 1) ? 1 : 0;
        ss.hwnd = (b & 2) ? S5.wnd : NULL;
        ss.dx = (DWORD)((int)(c % 21) - 10);
        ss.dy = (DWORD)((int)((c >> 5) % 21) - 10);
        ss.scroll = (d & 1) ? &rc : NULL;
        ss.update = (d & 2) ? &upd : NULL;
        ss.flags = kFl[(d >> 2) % 4];
        ss.interval = 1;
        ss.fn = (b & 4) ? sc_fn : NULL;
        S5.sc_calls = 0;
        S5.sc_dx = S5.sc_dy = 0;
        SetLastError(0);
        BOOL r = p_SmoothScrollWindow(&ss);
        DWORD e = GetLastError();
        snprintf(v, vn, "smooth:sz%d,x2%lu,w%d,fn%d,fl%lX,dx%d,dy%d:%d:e%lu:cb%d,sum%ld,%ld:upd%ld,%ld,%ld,%ld", sk, H(ss.x2),
                 ss.hwnd != NULL, ss.fn != NULL, H(ss.flags), (int)ss.dx, (int)ss.dy, r != 0, H(e), S5.sc_calls > 0,
                 S5.sc_dx, S5.sc_dy, (long)upd.left, (long)upd.top, (long)upd.right, (long)upd.bottom);
    } else if (op == 8) {
        if (!p_MirrorIcon) { snprintf(v, vn, "mirroricon:noapi"); return; }
        HICON i1 = (a & 1) ? sh_icon(16, (BYTE)b) : NULL, i2 = (a & 2) ? sh_icon(32, (BYTE)c) : NULL;
        HICON o1 = i1, o2 = i2;
        int w1 = -1, w2 = -1;
        uint32_t h1 = sh_icon_hash(i1, &w1);
        BOOL r = p_MirrorIcon((d & 1) ? &i1 : NULL, (d & 2) ? &i2 : NULL);
        uint32_t m1 = sh_icon_hash(i1, &w1), m2 = sh_icon_hash(i2, &w2);
        int ch1 = i1 != o1, ch2 = i2 != o2;
        int d1 = ch1 && o1 ? p_DestroyIcon(o1) : -1, d2 = ch2 && o2 ? p_DestroyIcon(o2) : -1;
        if (i1) p_DestroyIcon(i1);
        if (i2) p_DestroyIcon(i2);
        snprintf(v, vn, "mirroricon:a%lu,p%lu:%d:ch%d%d:old%d,%d:%08lX,%08lX,w%d,%d:flip%d", H(a & 3), H(d & 3), r != 0, ch1, ch2,
                 d1, d2, H(m1), H(m2), w1, w2, i1 ? h1 != m1 : -1);
    } else if (op == 9) {
        if (!p_SysAddRefString || !p_SysReleaseString || !p_SysAllocString) { snprintf(v, vn, "bstrref:noapi"); return; }
        int k = (int)(a % 5);
        if (k == 0) {
            /* new carried string with one reference */
            if (S5.bstr) { while (S5.bstr_refs-- > 1) p_SysReleaseString(S5.bstr); p_SysFreeString(S5.bstr); }
            S5.bstr = p_SysAllocString((b & 1) ? L"sw85 bstr" : L"");
            S5.bstr_refs = S5.bstr ? 1 : 0;
            snprintf(v, vn, "bstrref:new:%d", S5.bstr != NULL);
        } else if (k == 1) {
            HRESULT hr = p_SysAddRefString((b & 7) ? S5.bstr : NULL);
            if (SUCCEEDED(hr) && (b & 7) && S5.bstr) S5.bstr_refs++;
            snprintf(v, vn, "bstrref:addref,%d:%08lX:refs%d:len%u", (b & 7) != 0, H(hr), S5.bstr_refs,
                     S5.bstr ? p_SysStringLen(S5.bstr) : 0);
        } else if (k == 2 && S5.bstr_refs > 1) {
            /* drop one reference while others remain: the string stays readable */
            if (b & 1) p_SysFreeString(S5.bstr);
            else p_SysReleaseString(S5.bstr);
            S5.bstr_refs--;
            snprintf(v, vn, "bstrref:%s:refs%d:len%u:%08lX", (b & 1) ? "free" : "release", S5.bstr_refs,
                     p_SysStringLen(S5.bstr), H(wfnv(S5.bstr)));
        } else if (k == 3) {
            p_SysReleaseString(NULL);
            p_SysFreeString(NULL);
            snprintf(v, vn, "bstrref:null:%08lX", H(p_SysAddRefString(NULL)));
        } else {
            snprintf(v, vn, "bstrref:keep:refs%d:len%u", S5.bstr_refs, S5.bstr ? p_SysStringLen(S5.bstr) : 0);
        }
    } else if (op == 10) {
        if (!p_IsProtectedModeURL) { snprintf(v, vn, "pmurl:noapi"); return; }
        static const WCHAR *const kU[7] = { L"http://www.example.com/", L"about:blank", L"file:///C:/Windows/",
                                            L"res://shell32.dll/1", L"", L"https://127.0.0.1/", L"sw85:opaque" };
        int k = (int)(a % 8);
        g_pm_url = k < 7 ? kU[k] : NULL;
        g_pm_hr = (HRESULT)0xDEAD;
        HANDLE t = CreateThread(NULL, 0, pm_thread, NULL, 0, NULL);
        DWORD w = t ? WaitForSingleObject(t, 10000) : WAIT_FAILED;
        if (t) CloseHandle(t);
        if (w == WAIT_OBJECT_0) snprintf(v, vn, "pmurl:%d:%08lX", k, H(g_pm_hr));
        else snprintf(v, vn, "pmurl:%d:%s", k, t ? "timeout" : "nothread");
    } else if (op == 11) {
        if (!p_IsInternetESCEnabledLocal) { snprintf(v, vn, "iesc:noapi"); return; }
        snprintf(v, vn, "iesc:%d", p_IsInternetESCEnabledLocal() != 0);
    } else if (op == 12) {
        if (!p_QueryThemeServices) { snprintf(v, vn, "themesvc:noapi"); return; }
        snprintf(v, vn, "themesvc:%lX", H(p_QueryThemeServices()));
    } else {
        if (!p_CheckThemeSignature) { snprintf(v, vn, "themesig:noapi"); return; }
        WCHAR p[MAX_PATH + 64];
        int k = (int)(a % 6);
        UINT n = GetWindowsDirectoryW(p, MAX_PATH);
        if (n == 0 || n >= MAX_PATH) p[0] = 0;
        if (k == 0) wcscat(p, L"\\Resources\\Themes\\aero\\aero.msstyles");
        else if (k == 1) wcscat(p, L"\\System32\\shell32.dll");
        else if (k == 2) wcscpy(p, L"C:\\sw85_no_such_dir\\x.msstyles");
        else if (k == 3) wcscpy(p, L"");
        else if (k == 4) wcscat(p, L"\\Resources\\Themes\\aero.theme");
        HRESULT hr = p_CheckThemeSignature(k == 5 ? NULL : p);
        snprintf(v, vn, "themesig:%d:%08lX", k, H(hr));
    }
}

static void fuzz_sh_ord_ui(void)
{
    const uint64_t seed = 0x8505D0A5E0D10001ULL;
    HMODULE ms = LoadLibraryA("shlwapi.dll"), m32 = LoadLibraryA("shell32.dll"), mc = LoadLibraryA("comctl32.dll");
    HMODULE mo = LoadLibraryA("oleaut32.dll"), mu = LoadLibraryA("urlmon.dll"), mx = LoadLibraryA("uxtheme.dll");
    HMODULE mus = LoadLibraryA("user32.dll"), mg = LoadLibraryA("gdi32.dll");
    LOADORD(ms, p_SHSimulateDrop, 186);
    LOADORD(ms, p_IUnknown_HandleIRestrict, 190);
    LOADORD(ms, p_SHCreateTimerQueue, 261);
    LOADORD(ms, p_SHDeleteTimerQueue, 262);
    LOAD(ms, PathIsTemporaryW);
    if (!p_PathIsTemporaryW) LOAD(m32, PathIsTemporaryW);
    LOAD(m32, SheRemoveQuotesW); LOAD(m32, SheShortenPathW);
    LOADORD(mc, p_SmoothScrollWindow, 382);
    LOADORD(mc, p_MirrorIcon, 414);
    LOAD(mo, SysAddRefString); LOAD(mo, SysReleaseString); LOAD(mo, SysAllocString); LOAD(mo, SysFreeString); LOAD(mo, SysStringLen);
    LOADORD(mu, p_IsProtectedModeURL, 111);
    LOADORD(mu, p_IsInternetESCEnabledLocal, 108);
    LOADORD(mx, p_QueryThemeServices, 1);
    LOADORD(mx, p_CheckThemeSignature, 29);
    LOAD(mus, CreateWindowExW); LOAD(mus, DestroyWindow); LOAD(mus, CreateIconIndirect); LOAD(mus, GetIconInfo); LOAD(mus, DestroyIcon);
    LOAD(mg, CreateBitmap); LOAD(mg, GetDIBits); LOAD(mg, DeleteObject); LOAD(mg, CreateCompatibleDC); LOAD(mg, DeleteDC);
    int ok = p_CreateWindowExW && p_DestroyWindow && p_CreateIconIndirect && p_GetIconInfo && p_DestroyIcon && p_CreateBitmap &&
             p_GetDIBits && p_DeleteObject && p_CreateCompatibleDC && p_DeleteDC && p_SysStringLen && p_SysFreeString;
    memset(&S5, 0, sizeof(S5));
    if (ok) S5.wnd = p_CreateWindowExW(0, L"STATIC", L"sw85", WS_POPUP, 0, 0, 80, 60, NULL, NULL, GetModuleHandleW(NULL), NULL);

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.sh_ord_ui.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(14), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        sh_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (S5.tq[0]) p_SHDeleteTimerQueue(S5.tq[0]);
    if (S5.tq[1] && S5.tq[1] != S5.tq[0]) p_SHDeleteTimerQueue(S5.tq[1]);
    if (S5.bstr) { while (S5.bstr_refs-- > 1) p_SysReleaseString(S5.bstr); p_SysFreeString(S5.bstr); }
    if (S5.wnd) p_DestroyWindow(S5.wnd);
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    PFN_WerSetFlags pWer = NULL;
    FARPROC fp = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags");
    HMODULE mo = LoadLibraryA("ole32.dll");
    int com = 0;
    setvbuf(stdout, NULL, _IONBF, 0); /* a crash must never lose buffered rows */
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    memcpy(&pWer, &fp, sizeof(fp));
    if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    LOAD(mo, CoInitializeEx);
    LOAD(mo, CoUninitialize);
    if (p_CoInitializeEx && p_CoUninitialize) com = SUCCEEDED(p_CoInitializeEx(NULL, 2 /* COINIT_APARTMENTTHREADED */));
    printf("# sweep85_oracle: 5 stateful D2D1-ImageSource-Orientation/NTFS-Reparse-Sparse/WER-TDH/MF-ByteStream-IStream/"
           "Shell-Ordinals-UI fuzzers x 200 steps = 1000 transitions\n");
    fuzz_d2d_imgsrc();
    fuzz_reparse_sp();
    fuzz_wer_tdh();
    fuzz_mf_bstr();
    fuzz_sh_ord_ui();
    if (com) p_CoUninitialize();
    fflush(stdout);
    return 0;
}
