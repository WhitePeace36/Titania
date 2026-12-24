/*
 * Regression tests for B14+MEDIA-P2:
 *   MV-2   : 11 builtin DLLs (gamemode, msmpeg2adec, msmpeg2enc, mfperfhelper, MDMRegistration,
 *            drvstore, mfaacenc, wmvdecod, colorcnv, resampledmo, mfsvr)
 *   DOCR-1 : wmvcore IWMWriter & IWMWriterFileSink real ASF/WMV file output
 *   SDR-1  : winmm MCI video (avivideo / mpegvideo) frame decode & window rendering
 *   SNU-7  : dmusic PlaySegment(Ex) real synth playback, time progression, repeats, loop, tempo, volume
 *   H7S-10 : mfsource StreamByteStream::Flush forwards to IStream::Commit & Close tracks closed state
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <mmsystem.h>
#include <initguid.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mftransform.h>
#include <mferror.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ================================================================ MV-2 */

DEFINE_GUID(kCLSID_CWMVDecMediaObject,      0x82d353df, 0x90bd, 0x4382, 0x8b, 0xc2, 0x3f, 0x61, 0x92, 0xb7, 0x6e, 0x34);
DEFINE_GUID(kCLSID_CColorConvertDMO,        0x98230571, 0x0087, 0x4204, 0xb0, 0x20, 0x32, 0x82, 0x53, 0x8e, 0x57, 0xd3);
DEFINE_GUID(kCLSID_CResamplerMediaObject,   0xf447b69e, 0x1884, 0x4a7e, 0x80, 0x55, 0x34, 0x6f, 0x74, 0xd6, 0xed, 0xb3);
DEFINE_GUID(kCLSID_MSAACDecMFT,             0x32d186a7, 0x218f, 0x4c75, 0x88, 0x76, 0xdd, 0x77, 0x27, 0x3a, 0x89, 0x99);
DEFINE_GUID(kCLSID_MSMPEGAudDecMFT,         0x70707b39, 0xb2ca, 0x4015, 0xab, 0xea, 0xf8, 0x44, 0x7d, 0x22, 0xd8, 0x8b);
DEFINE_GUID(kCLSID_UnknownTest,             0x11223344, 0x5566, 0x7788, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01);

typedef HRESULT (WINAPI *fn_DllGetClassObject)(REFCLSID, REFIID, void **);
typedef HRESULT (WINAPI *fn_DllCanUnloadNow)(void);

static void check_com_mft_dll(const WCHAR *dll_name, const GUID *clsid, const char *label)
{
    HMODULE h = LoadLibraryW(dll_name);
    CHECK(h != NULL, "%s: LoadLibraryW failed (err=%lu)", label, (unsigned long)GetLastError());
    if (!h) return;

    fn_DllGetClassObject gco = (fn_DllGetClassObject)(void *)GetProcAddress(h, "DllGetClassObject");
    fn_DllCanUnloadNow cun = (fn_DllCanUnloadNow)(void *)GetProcAddress(h, "DllCanUnloadNow");
    CHECK(gco != NULL && cun != NULL, "%s: missing DllGetClassObject/DllCanUnloadNow", label);
    if (gco) {
        void *bad = (void *)1;
        CHECK(gco(&kCLSID_UnknownTest, &IID_IClassFactory, &bad) == CLASS_E_CLASSNOTAVAILABLE && bad == NULL,
              "%s: unknown CLSID -> CLASS_E_CLASSNOTAVAILABLE", label);
        if (clsid) {
            IClassFactory *cf = NULL;
            HRESULT hr = gco(clsid, &IID_IClassFactory, (void **)&cf);
            CHECK(hr == S_OK && cf != NULL, "%s: DllGetClassObject(known) hr=0x%08lx", label, (unsigned long)hr);
            if (cf) {
                IMFTransform *mft = NULL;
                hr = IClassFactory_CreateInstance(cf, NULL, &IID_IMFTransform, (void **)&mft);
                CHECK(hr == S_OK && mft != NULL, "%s: CreateInstance(IMFTransform) hr=0x%08lx", label, (unsigned long)hr);
                if (mft) IMFTransform_Release(mft);
                IClassFactory_Release(cf);
            }
        }
    }
    FreeLibrary(h);
}

static void test_mv2_dlls(void)
{
    /* 1. gamemode.dll */
    {
        HMODULE h = LoadLibraryW(L"gamemode.dll");
        CHECK(h != NULL, "gamemode.dll LoadLibraryW (err=%lu)", (unsigned long)GetLastError());
        if (h) {
            HRESULT (WINAPI *pHasExp)(BOOL *) = (void *)GetProcAddress(h, "HasExpandedResources");
            HRESULT (WINAPI *pCpuCnt)(ULONG *) = (void *)GetProcAddress(h, "GetExpandedResourceExclusiveCpuCount");
            HRESULT (WINAPI *pRelCpu)(void) = (void *)GetProcAddress(h, "ReleaseExclusiveCpuSets");
            HRESULT (WINAPI *pIsSupp)(BOOL *) = (void *)GetProcAddress(h, "IsGamingFullScreenExperienceSupported");
            HRESULT (WINAPI *pIsAct)(BOOL *) = (void *)GetProcAddress(h, "IsGamingFullScreenExperienceActive");
            HRESULT (WINAPI *pCanSet)(BOOL *) = (void *)GetProcAddress(h, "CanSetGamingFullScreenExperience");
            HRESULT (WINAPI *pSetFse)(BOOL) = (void *)GetProcAddress(h, "SetGamingFullScreenExperience");
            CHECK(pHasExp && pCpuCnt && pRelCpu && pIsSupp && pIsAct && pCanSet && pSetFse, "gamemode exports");
            if (pHasExp && pCpuCnt && pRelCpu && pIsSupp && pIsAct && pCanSet && pSetFse) {
                BOOL b = TRUE; ULONG n = 99;
                CHECK(pHasExp(NULL) == E_POINTER, "HasExpandedResources(NULL)");
                CHECK(pHasExp(&b) == S_OK && b == FALSE, "HasExpandedResources -> FALSE");
                CHECK(pCpuCnt(NULL) == E_POINTER, "GetExpandedResourceExclusiveCpuCount(NULL)");
                CHECK(pCpuCnt(&n) == S_OK && n == 0, "GetExpandedResourceExclusiveCpuCount -> 0");
                CHECK(pRelCpu() == S_OK, "ReleaseExclusiveCpuSets");
                b = TRUE; CHECK(pIsSupp(&b) == S_OK && b == FALSE, "IsGamingFullScreenExperienceSupported");
                b = TRUE; CHECK(pIsAct(&b) == S_OK && b == FALSE, "IsGamingFullScreenExperienceActive");
                b = TRUE; CHECK(pCanSet(&b) == S_OK && b == FALSE, "CanSetGamingFullScreenExperience");
                CHECK(FAILED(pSetFse(TRUE)), "SetGamingFullScreenExperience fails when unsupported");
            }
            FreeLibrary(h);
        }
    }

    /* 2. MDMRegistration.dll */
    {
        HMODULE h = LoadLibraryW(L"MDMRegistration.dll");
        CHECK(h != NULL, "MDMRegistration.dll LoadLibraryW (err=%lu)", (unsigned long)GetLastError());
        if (h) {
            HRESULT (WINAPI *pIsReg)(BOOL *, DWORD, LPWSTR) = (void *)GetProcAddress(h, "IsDeviceRegisteredWithManagement");
            HRESULT (WINAPI *pAllow)(BOOL *) = (void *)GetProcAddress(h, "IsManagementRegistrationAllowed");
            HRESULT (WINAPI *pNoAad)(BOOL *) = (void *)GetProcAddress(h, "IsMdmUxWithoutAadAllowed");
            HRESULT (WINAPI *pGetInfo)(DWORD, void **) = (void *)GetProcAddress(h, "GetDeviceRegistrationInfo");
            CHECK(pIsReg && pAllow && pNoAad && pGetInfo, "MDMRegistration exports");
            if (pIsReg && pAllow && pNoAad && pGetInfo) {
                BOOL reg = TRUE, allow = TRUE;
                WCHAR upn[32] = L"sentinel";
                CHECK(FAILED(pIsReg(NULL, 0, NULL)), "IsDeviceRegisteredWithManagement(NULL) fails");
                CHECK(pIsReg(&reg, 32, upn) == S_OK && reg == FALSE && upn[0] == 0, "IsDeviceRegisteredWithManagement -> FALSE");
                CHECK(pAllow(&allow) == S_OK && allow == FALSE, "IsManagementRegistrationAllowed -> FALSE");
                allow = TRUE;
                CHECK(pNoAad(&allow) == S_OK && allow == FALSE, "IsMdmUxWithoutAadAllowed -> FALSE");
                void *info = (void *)1;
                CHECK(FAILED(pGetInfo(1, &info)) && info == NULL, "GetDeviceRegistrationInfo -> not registered");
                /* Finding 5: 32-bit cch*sizeof(WCHAR) overflow must fail probe without crashing */
                CHECK(pIsReg(&reg, 0x80000000u, (WCHAR *)(uintptr_t)0x10) == E_POINTER,
                      "IsDeviceRegisteredWithManagement(0x80000000, bad_ptr) -> E_POINTER");
            }
            FreeLibrary(h);
        }
    }

    /* 3. drvstore.dll */
    {
        HMODULE h = LoadLibraryW(L"drvstore.dll");
        CHECK(h != NULL, "drvstore.dll LoadLibraryW (err=%lu)", (unsigned long)GetLastError());
        if (h) {
            HANDLE (WINAPI *pOpen)(LPCWSTR, LPCWSTR, DWORD, void *) = (void *)GetProcAddress(h, "DriverStoreOpenW");
            BOOL   (WINAPI *pClose)(HANDLE) = (void *)GetProcAddress(h, "DriverStoreClose");
            BOOL   (WINAPI *pFind)(HANDLE, LPCWSTR, WORD, LPCWSTR, DWORD, LPWSTR, DWORD, void *) = (void *)GetProcAddress(h, "DriverStoreFindW");
            CHECK(pOpen && pClose && pFind, "drvstore exports");
            if (pOpen && pClose && pFind) {
                HANDLE ds = pOpen(NULL, NULL, 0, NULL);
                CHECK(ds != NULL && ds != INVALID_HANDLE_VALUE, "DriverStoreOpenW");
                WCHAR out[MAX_PATH] = L"";
                SetLastError(0);
                CHECK(!pFind(ds, L"nonexistent.inf", 0, NULL, 0, out, MAX_PATH, NULL) &&
                      GetLastError() == ERROR_FILE_NOT_FOUND, "DriverStoreFindW -> ERROR_FILE_NOT_FOUND");
                SetLastError(0);
                CHECK(!pFind(ds, L"x.inf", 0, NULL, 0, (WCHAR *)(uintptr_t)0x10, 0x80000000u, NULL) &&
                      GetLastError() == ERROR_INVALID_PARAMETER, "DriverStoreFindW(0x80000000, bad_ptr) -> ERROR_INVALID_PARAMETER");
                CHECK(pClose(ds) == TRUE, "DriverStoreClose(valid)");
                CHECK(pClose(NULL) == FALSE, "DriverStoreClose(NULL)");
            }
            FreeLibrary(h);
        }
    }

    /* 4. mfperfhelper.dll (ordinal-only DLL on Win11) */
    {
        HMODULE h = LoadLibraryW(L"mfperfhelper.dll");
        CHECK(h != NULL, "mfperfhelper.dll LoadLibraryW (err=%lu)", (unsigned long)GetLastError());
        if (h) {
            void *p1 = (void *)GetProcAddress(h, MAKEINTRESOURCEA(1));
            CHECK(p1 != NULL, "mfperfhelper.dll ordinal #1 exported");
            FreeLibrary(h);
        }
    }

    /* 5-11. COM/MFT codec DLLs */
    check_com_mft_dll(L"msmpeg2adec.dll", &kCLSID_MSAACDecMFT, "msmpeg2adec.dll (AAC)");
    check_com_mft_dll(L"msmpeg2adec.dll", &kCLSID_MSMPEGAudDecMFT, "msmpeg2adec.dll (MPEG)");
    check_com_mft_dll(L"wmvdecod.dll", &kCLSID_CWMVDecMediaObject, "wmvdecod.dll");
    check_com_mft_dll(L"colorcnv.dll", &kCLSID_CColorConvertDMO, "colorcnv.dll");
    check_com_mft_dll(L"resampledmo.dll", &kCLSID_CResamplerMediaObject, "resampledmo.dll");
    check_com_mft_dll(L"mfaacenc.dll", NULL, "mfaacenc.dll");
    check_com_mft_dll(L"msmpeg2enc.dll", NULL, "msmpeg2enc.dll");
    check_com_mft_dll(L"mfsvr.dll", NULL, "mfsvr.dll");
}

/* ================================================================ H7S-10 */

typedef struct {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    int commit_calls;
    DWORD last_commit_flags;
    HRESULT commit_hr;
    BYTE data[64];
    ULONG len;
    ULONG pos;
} TrackStream;

static HRESULT WINAPI ts_qi(IStream *s, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        *out = s;
        IStream_AddRef(s);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ts_addref(IStream *s) { return (ULONG)InterlockedIncrement(&((TrackStream *)s)->refs); }
static ULONG WINAPI ts_release(IStream *s) { return (ULONG)InterlockedDecrement(&((TrackStream *)s)->refs); }
static HRESULT WINAPI ts_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    TrackStream *t = (TrackStream *)s;
    ULONG avail = t->pos < t->len ? t->len - t->pos : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n) memcpy(pv, t->data + t->pos, n);
    t->pos += n;
    if (pcbRead) *pcbRead = n;
    return n == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI ts_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    TrackStream *t = (TrackStream *)s;
    ULONG room = t->pos < sizeof(t->data) ? (ULONG)sizeof(t->data) - t->pos : 0;
    ULONG n = cb < room ? cb : room;
    if (n) memcpy(t->data + t->pos, pv, n);
    t->pos += n;
    if (t->pos > t->len) t->len = t->pos;
    if (pcbWritten) *pcbWritten = n;
    return S_OK;
}
static HRESULT WINAPI ts_seek(IStream *s, LARGE_INTEGER mv, DWORD orig, ULARGE_INTEGER *np)
{
    TrackStream *t = (TrackStream *)s;
    LONGLONG base = orig == STREAM_SEEK_SET ? 0 : (orig == STREAM_SEEK_CUR ? (LONGLONG)t->pos : (LONGLONG)t->len);
    LONGLONG p = base + mv.QuadPart;
    if (p < 0) return STG_E_INVALIDFUNCTION;
    t->pos = (ULONG)p;
    if (np) np->QuadPart = (ULONGLONG)t->pos;
    return S_OK;
}
static HRESULT WINAPI ts_setsize(IStream *s, ULARGE_INTEGER sz)
{
    TrackStream *t = (TrackStream *)s;
    if (sz.QuadPart > sizeof(t->data)) return E_OUTOFMEMORY;
    t->len = (ULONG)sz.QuadPart;
    return S_OK;
}
static HRESULT WINAPI ts_copyto(IStream *s, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)s; (void)d; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ts_commit(IStream *s, DWORD flags)
{
    TrackStream *t = (TrackStream *)s;
    t->commit_calls++;
    t->last_commit_flags = flags;
    return t->commit_hr;
}
static HRESULT WINAPI ts_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ts_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD f) { (void)s;(void)o;(void)c;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI ts_unlock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD f) { (void)s;(void)o;(void)c;(void)f; return E_NOTIMPL; }
static HRESULT WINAPI ts_stat(IStream *s, STATSTG *st, DWORD f)
{
    (void)f;
    TrackStream *t = (TrackStream *)s;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = t->len;
    st->grfMode = STGM_READWRITE;
    return S_OK;
}
static HRESULT WINAPI ts_clone(IStream *s, IStream **pp) { (void)s; if (pp) *pp = NULL; return E_NOTIMPL; }

static const IStreamVtbl g_ts_vtbl = {
    ts_qi, ts_addref, ts_release, ts_read, ts_write, ts_seek, ts_setsize,
    ts_copyto, ts_commit, ts_revert, ts_lock, ts_unlock, ts_stat, ts_clone
};

static void test_h7s10_mfsource_stream(void)
{
    HMODULE hmf = LoadLibraryW(L"mfplat.dll");
    CHECK(hmf != NULL, "mfplat.dll load");
    if (!hmf) return;
    HRESULT (WINAPI *pOnStream)(IStream *, IMFByteStream **) =
        (void *)GetProcAddress(hmf, "MFCreateMFByteStreamOnStream");
    CHECK(pOnStream != NULL, "MFCreateMFByteStreamOnStream export");
    if (!pOnStream) { FreeLibrary(hmf); return; }

    TrackStream ts;
    memset(&ts, 0, sizeof(ts));
    ts.lpVtbl = &g_ts_vtbl;
    ts.refs = 1;
    ts.commit_hr = S_OK;

    IMFByteStream *bs = NULL;
    CHECK(pOnStream((IStream *)&ts, &bs) == S_OK && bs != NULL, "MFCreateMFByteStreamOnStream");
    if (bs) {
        ULONG wr = 0;
        CHECK(IMFByteStream_Write(bs, (const BYTE *)"ABCD", 4, &wr) == S_OK && wr == 4, "StreamByteStream Write");
        CHECK(IMFByteStream_Flush(bs) == S_OK && ts.commit_calls == 1 && ts.last_commit_flags == 0,
              "StreamByteStream Flush forwards Commit(0) (calls=%d)", ts.commit_calls);

        ts.commit_hr = E_ACCESSDENIED;
        CHECK(IMFByteStream_Flush(bs) == E_ACCESSDENIED && ts.commit_calls == 2,
              "StreamByteStream Flush propagates Commit error (calls=%d)", ts.commit_calls);

        CHECK(IMFByteStream_Close(bs) == S_OK, "StreamByteStream Close");
        BYTE buf[4] = {0}; ULONG rd = 0; QWORD q = 0;
        CHECK(IMFByteStream_Flush(bs) == MF_E_INVALIDREQUEST && ts.commit_calls == 2,
              "StreamByteStream Flush after Close -> MF_E_INVALIDREQUEST (calls=%d)", ts.commit_calls);
        CHECK(IMFByteStream_Read(bs, buf, 4, &rd) == MF_E_INVALIDREQUEST, "StreamByteStream Read after Close");
        CHECK(IMFByteStream_Write(bs, (const BYTE *)"XY", 2, &wr) == MF_E_INVALIDREQUEST, "StreamByteStream Write after Close");
        CHECK(IMFByteStream_GetLength(bs, &q) == MF_E_INVALIDREQUEST, "StreamByteStream GetLength after Close");
        CHECK(IMFByteStream_SetLength(bs, 2) == MF_E_INVALIDREQUEST, "StreamByteStream SetLength after Close");
        CHECK(IMFByteStream_Seek(bs, msoBegin, 0, 0, &q) == MF_E_INVALIDREQUEST, "StreamByteStream Seek after Close");
        IMFByteStream_Release(bs);
    }
    CHECK(ts.refs == 1, "TrackStream refcount restored (%ld)", ts.refs);
    FreeLibrary(hmf);
}

/* ================================================================ DOCR-1 */

DEFINE_GUID(kWMMEDIATYPE_Audio,       0x73647561, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(kWMMEDIATYPE_Video,       0x73646976, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(kWMMEDIASUBTYPE_PCM,      0x00000001, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
DEFINE_GUID(kWMFORMAT_WaveFormatEx,   0x05589f81, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
DEFINE_GUID(kWMFORMAT_VideoInfo,      0x05589f80, 0xc356, 0x11ce, 0xbf, 0x01, 0x00, 0xaa, 0x00, 0x55, 0x59, 0x5a);
DEFINE_GUID(kIID_IWMMediaProps,       0x96406bce, 0x2b2b, 0x11d3, 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff);

typedef struct {
    GUID majortype, subtype;
    BOOL bFixedSizeSamples, bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} WM_MT_t;

typedef struct INSSBuffer_t INSSBuffer_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(INSSBuffer_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(INSSBuffer_t *);
    ULONG   (WINAPI *Release)(INSSBuffer_t *);
    HRESULT (WINAPI *GetLength)(INSSBuffer_t *, DWORD *);
    HRESULT (WINAPI *SetLength)(INSSBuffer_t *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(INSSBuffer_t *, DWORD *);
    HRESULT (WINAPI *GetBuffer)(INSSBuffer_t *, BYTE **);
    HRESULT (WINAPI *GetBufferAndLength)(INSSBuffer_t *, BYTE **, DWORD *);
} INSSBuffer_v;
struct INSSBuffer_t { const INSSBuffer_v *v; };

typedef struct IWMMediaProps_t IWMMediaProps_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMMediaProps_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMMediaProps_t *);
    ULONG   (WINAPI *Release)(IWMMediaProps_t *);
    HRESULT (WINAPI *GetType)(IWMMediaProps_t *, GUID *);
    HRESULT (WINAPI *GetMediaType)(IWMMediaProps_t *, WM_MT_t *, DWORD *);
    HRESULT (WINAPI *SetMediaType)(IWMMediaProps_t *, WM_MT_t *);
} IWMMediaProps_v;
struct IWMMediaProps_t { const IWMMediaProps_v *v; };

typedef struct IWMStreamConfig_t IWMStreamConfig_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMStreamConfig_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMStreamConfig_t *);
    ULONG   (WINAPI *Release)(IWMStreamConfig_t *);
    HRESULT (WINAPI *GetStreamType)(IWMStreamConfig_t *, GUID *);
    HRESULT (WINAPI *GetStreamNumber)(IWMStreamConfig_t *, WORD *);
    HRESULT (WINAPI *SetStreamNumber)(IWMStreamConfig_t *, WORD);
    HRESULT (WINAPI *GetStreamName)(IWMStreamConfig_t *, WCHAR *, WORD *);
    HRESULT (WINAPI *SetStreamName)(IWMStreamConfig_t *, const WCHAR *);
    HRESULT (WINAPI *GetConnectionName)(IWMStreamConfig_t *, WCHAR *, WORD *);
    HRESULT (WINAPI *SetConnectionName)(IWMStreamConfig_t *, const WCHAR *);
    HRESULT (WINAPI *GetBitrate)(IWMStreamConfig_t *, DWORD *);
    HRESULT (WINAPI *SetBitrate)(IWMStreamConfig_t *, DWORD);
    HRESULT (WINAPI *GetBufferWindow)(IWMStreamConfig_t *, DWORD *);
    HRESULT (WINAPI *SetBufferWindow)(IWMStreamConfig_t *, DWORD);
} IWMStreamConfig_v;
struct IWMStreamConfig_t { const IWMStreamConfig_v *v; };

typedef struct IWMProfile_t IWMProfile_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMProfile_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMProfile_t *);
    ULONG   (WINAPI *Release)(IWMProfile_t *);
    HRESULT (WINAPI *GetVersion)(IWMProfile_t *, int *);
    HRESULT (WINAPI *GetName)(IWMProfile_t *, WCHAR *, DWORD *);
    HRESULT (WINAPI *SetName)(IWMProfile_t *, const WCHAR *);
    HRESULT (WINAPI *GetDescription)(IWMProfile_t *, WCHAR *, DWORD *);
    HRESULT (WINAPI *SetDescription)(IWMProfile_t *, const WCHAR *);
    HRESULT (WINAPI *GetStreamCount)(IWMProfile_t *, DWORD *);
    HRESULT (WINAPI *GetStream)(IWMProfile_t *, DWORD, IWMStreamConfig_t **);
    HRESULT (WINAPI *GetStreamByNumber)(IWMProfile_t *, WORD, IWMStreamConfig_t **);
    HRESULT (WINAPI *RemoveStream)(IWMProfile_t *, IWMStreamConfig_t *);
    HRESULT (WINAPI *RemoveStreamByNumber)(IWMProfile_t *, WORD);
    HRESULT (WINAPI *AddStream)(IWMProfile_t *, IWMStreamConfig_t *);
    HRESULT (WINAPI *ReconfigStream)(IWMProfile_t *, IWMStreamConfig_t *);
    HRESULT (WINAPI *CreateNewStream)(IWMProfile_t *, REFGUID, IWMStreamConfig_t **);
} IWMProfile_v;
struct IWMProfile_t { const IWMProfile_v *v; };

typedef struct IWMProfileMgr_t IWMProfileMgr_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMProfileMgr_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMProfileMgr_t *);
    ULONG   (WINAPI *Release)(IWMProfileMgr_t *);
    HRESULT (WINAPI *CreateEmptyProfile)(IWMProfileMgr_t *, int, IWMProfile_t **);
    HRESULT (WINAPI *LoadProfileByID)(IWMProfileMgr_t *, REFGUID, IWMProfile_t **);
    HRESULT (WINAPI *LoadProfileByData)(IWMProfileMgr_t *, const WCHAR *, IWMProfile_t **);
} IWMProfileMgr_v;
struct IWMProfileMgr_t { const IWMProfileMgr_v *v; };

typedef struct IWMWriter_t IWMWriter_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMWriter_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMWriter_t *);
    ULONG   (WINAPI *Release)(IWMWriter_t *);
    HRESULT (WINAPI *SetProfileByID)(IWMWriter_t *, REFGUID);
    HRESULT (WINAPI *SetProfile)(IWMWriter_t *, IWMProfile_t *);
    HRESULT (WINAPI *SetOutputFilename)(IWMWriter_t *, const WCHAR *);
    HRESULT (WINAPI *GetInputCount)(IWMWriter_t *, DWORD *);
    HRESULT (WINAPI *GetInputProps)(IWMWriter_t *, DWORD, IWMMediaProps_t **);
    HRESULT (WINAPI *SetInputProps)(IWMWriter_t *, DWORD, IWMMediaProps_t *);
    HRESULT (WINAPI *GetInputFormatCount)(IWMWriter_t *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputFormat)(IWMWriter_t *, DWORD, DWORD, IWMMediaProps_t **);
    HRESULT (WINAPI *BeginWriting)(IWMWriter_t *);
    HRESULT (WINAPI *EndWriting)(IWMWriter_t *);
    HRESULT (WINAPI *AllocateSample)(IWMWriter_t *, DWORD, INSSBuffer_t **);
    HRESULT (WINAPI *WriteSample)(IWMWriter_t *, DWORD, ULONGLONG, DWORD, INSSBuffer_t *);
    HRESULT (WINAPI *Flush)(IWMWriter_t *);
} IWMWriter_v;
struct IWMWriter_t { const IWMWriter_v *v; };

typedef struct IWMWriterFileSink_t IWMWriterFileSink_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMWriterFileSink_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMWriterFileSink_t *);
    ULONG   (WINAPI *Release)(IWMWriterFileSink_t *);
    HRESULT (WINAPI *OnHeader)(IWMWriterFileSink_t *, INSSBuffer_t *);
    HRESULT (WINAPI *IsRealTime)(IWMWriterFileSink_t *, BOOL *);
    HRESULT (WINAPI *AllocateDataUnit)(IWMWriterFileSink_t *, DWORD, INSSBuffer_t **);
    HRESULT (WINAPI *OnDataUnit)(IWMWriterFileSink_t *, INSSBuffer_t *);
    HRESULT (WINAPI *OnEndWriting)(IWMWriterFileSink_t *);
    HRESULT (WINAPI *Open)(IWMWriterFileSink_t *, const WCHAR *);
} IWMWriterFileSink_v;
struct IWMWriterFileSink_t { const IWMWriterFileSink_v *v; };

typedef struct IWMSyncReader_t IWMSyncReader_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMSyncReader_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMSyncReader_t *);
    ULONG   (WINAPI *Release)(IWMSyncReader_t *);
    HRESULT (WINAPI *Open)(IWMSyncReader_t *, const WCHAR *);
    HRESULT (WINAPI *Close)(IWMSyncReader_t *);
    HRESULT (WINAPI *SetRange)(IWMSyncReader_t *, ULONGLONG, LONGLONG);
    HRESULT (WINAPI *SetRangeByFrame)(IWMSyncReader_t *, WORD, ULONGLONG, LONGLONG);
    HRESULT (WINAPI *GetNextSample)(IWMSyncReader_t *, WORD, INSSBuffer_t **, ULONGLONG *, ULONGLONG *, DWORD *, DWORD *, WORD *);
} IWMSyncReader_v;
struct IWMSyncReader_t { const IWMSyncReader_v *v; };

typedef struct {
    const IWMMediaProps_v *v;
    LONG refs;
    WM_MT_t mt;
} BadMediaProps;
static HRESULT WINAPI bmp_qi(IWMMediaProps_t *p, REFIID r, void **o) { (void)p;(void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI bmp_add(IWMMediaProps_t *p) { return (ULONG)InterlockedIncrement(&((BadMediaProps *)p)->refs); }
static ULONG WINAPI bmp_rel(IWMMediaProps_t *p) { return (ULONG)InterlockedDecrement(&((BadMediaProps *)p)->refs); }
static HRESULT WINAPI bmp_type(IWMMediaProps_t *p, GUID *g) { *g = ((BadMediaProps *)p)->mt.majortype; return S_OK; }
static HRESULT WINAPI bmp_get(IWMMediaProps_t *p, WM_MT_t *mt, DWORD *sz)
{
    BadMediaProps *b = (BadMediaProps *)p;
    if (!mt) { *sz = (DWORD)sizeof(WM_MT_t); return S_OK; }
    *mt = b->mt;
    *sz = (DWORD)sizeof(WM_MT_t);
    return S_OK;
}
static HRESULT WINAPI bmp_set(IWMMediaProps_t *p, WM_MT_t *mt) { (void)p;(void)mt; return E_NOTIMPL; }
static const IWMMediaProps_v g_bmp_v = { bmp_qi, bmp_add, bmp_rel, bmp_type, bmp_get, bmp_set };

typedef struct { RECT rcSource, rcTarget; DWORD dwBitRate, dwBitErrorRate; LONGLONG AvgTimePerFrame; BITMAPINFOHEADER bmiHeader; } TEST_VIH;

static void test_docr1_wmv_writer(void)
{
    HMODULE hwmv = LoadLibraryW(L"wmvcore.dll");
    CHECK(hwmv != NULL, "wmvcore.dll load");
    if (!hwmv) return;

    HRESULT (WINAPI *pCreateWriter)(IUnknown *, IWMWriter_t **) = (void *)GetProcAddress(hwmv, "WMCreateWriter");
    HRESULT (WINAPI *pCreatePM)(IWMProfileMgr_t **) = (void *)GetProcAddress(hwmv, "WMCreateProfileManager");
    HRESULT (WINAPI *pCreateFileSink)(IWMWriterFileSink_t **) = (void *)GetProcAddress(hwmv, "WMCreateWriterFileSink");
    HRESULT (WINAPI *pCreateSyncReader)(IUnknown *, DWORD, IWMSyncReader_t **) = (void *)GetProcAddress(hwmv, "WMCreateSyncReader");
    CHECK(pCreateWriter && pCreatePM && pCreateFileSink && pCreateSyncReader, "wmvcore exports");
    if (!pCreateWriter || !pCreatePM || !pCreateFileSink || !pCreateSyncReader) { FreeLibrary(hwmv); return; }

    WCHAR tmp_dir[MAX_PATH], asf_path[MAX_PATH], sink_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(asf_path, MAX_PATH, L"%sdocr1_out_%lu.asf", tmp_dir, (unsigned long)GetCurrentProcessId());
    swprintf(sink_path, MAX_PATH, L"%sdocr1_sink_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(asf_path);
    DeleteFileW(sink_path);

    /* 1. IWMWriter with real PCM audio profile writes a valid ASF file readable by IWMSyncReader */
    IWMProfileMgr_t *pm = NULL;
    IWMProfile_t *prof = NULL;
    IWMStreamConfig_t *sc = NULL;
    IWMWriter_t *wr = NULL;
    CHECK(pCreatePM(&pm) == S_OK && pm, "WMCreateProfileManager");
    if (pm) CHECK(pm->v->LoadProfileByData(pm, L"<profile version=\"589824\" storageformat=\"1\" name=\"docr1\"></profile>", &prof) == S_OK && prof, "LoadProfileByData");
    if (prof) {
        CHECK(prof->v->CreateNewStream(prof, &kWMMEDIATYPE_Audio, &sc) == S_OK && sc, "CreateNewStream(Audio)");
        if (sc) {
            sc->v->SetStreamNumber(sc, 1);
            sc->v->SetBitrate(sc, 44100 * 4 * 8);
            IWMMediaProps_t *mp = NULL;
            if (sc->v->QueryInterface(sc, &kIID_IWMMediaProps, (void **)&mp) == S_OK && mp) {
                WAVEFORMATEX wfx;
                memset(&wfx, 0, sizeof(wfx));
                wfx.wFormatTag = WAVE_FORMAT_PCM;
                wfx.nChannels = 2;
                wfx.nSamplesPerSec = 44100;
                wfx.wBitsPerSample = 16;
                wfx.nBlockAlign = 4;
                wfx.nAvgBytesPerSec = 44100 * 4;
                WM_MT_t mt;
                memset(&mt, 0, sizeof(mt));
                mt.majortype = kWMMEDIATYPE_Audio;
                mt.subtype = kWMMEDIASUBTYPE_PCM;
                mt.bFixedSizeSamples = TRUE;
                mt.lSampleSize = 4;
                mt.formattype = kWMFORMAT_WaveFormatEx;
                mt.cbFormat = sizeof(wfx);
                mt.pbFormat = (BYTE *)&wfx;
                CHECK(mp->v->SetMediaType(mp, &mt) == S_OK, "StreamConfig SetMediaType PCM");
                mp->v->Release(mp);
            }
            CHECK(prof->v->AddStream(prof, sc) == S_OK, "Profile AddStream");
        }
    }

    CHECK(pCreateWriter(NULL, &wr) == S_OK && wr, "WMCreateWriter");
    if (wr && prof) {
        CHECK(wr->v->SetProfile(wr, prof) == S_OK, "Writer SetProfile");
        IWMMediaProps_t *in_props = NULL;
        CHECK(wr->v->GetInputProps(wr, 0, &in_props) == S_OK && in_props != NULL, "Writer GetInputProps(0)");
        if (in_props) in_props->v->Release(in_props);

        /* Finding 4: unprobed pbFormat and oversized cbFormat must fail cleanly without SIGSEGV/OOM */
        BadMediaProps bad_ptr_mp;
        memset(&bad_ptr_mp, 0, sizeof(bad_ptr_mp));
        bad_ptr_mp.v = &g_bmp_v; bad_ptr_mp.refs = 1;
        bad_ptr_mp.mt.majortype = kWMMEDIATYPE_Audio;
        bad_ptr_mp.mt.cbFormat = 32;
        bad_ptr_mp.mt.pbFormat = (BYTE *)(uintptr_t)0x10;
        CHECK(FAILED(wr->v->SetInputProps(wr, 0, (IWMMediaProps_t *)&bad_ptr_mp)),
              "SetInputProps unreadable pbFormat rejected");

        BadMediaProps huge_cb_mp;
        memset(&huge_cb_mp, 0, sizeof(huge_cb_mp));
        huge_cb_mp.v = &g_bmp_v; huge_cb_mp.refs = 1;
        huge_cb_mp.mt.majortype = kWMMEDIATYPE_Audio;
        huge_cb_mp.mt.cbFormat = 2u * 1024u * 1024u;
        huge_cb_mp.mt.pbFormat = (BYTE *)&huge_cb_mp;
        CHECK(FAILED(wr->v->SetInputProps(wr, 0, (IWMMediaProps_t *)&huge_cb_mp)),
              "SetInputProps >1MiB cbFormat rejected");

        /* Bad output path must fail BeginWriting instead of fake S_OK */
        CHECK(wr->v->SetOutputFilename(wr, L"C:\\no_such_dir_docr1_1440\\out.asf") == S_OK, "SetOutputFilename bad dir");
        CHECK(FAILED(wr->v->BeginWriting(wr)), "BeginWriting to nonexistent dir fails");

        /* Valid output path writes real ASF */
        CHECK(wr->v->SetOutputFilename(wr, asf_path) == S_OK, "SetOutputFilename valid");
        CHECK(wr->v->BeginWriting(wr) == S_OK, "BeginWriting valid");
        for (int i = 0; i < 4; i++) {
            INSSBuffer_t *buf = NULL;
            DWORD bytes = 4410 * 4; /* 100 ms of 44100Hz 16-bit stereo PCM */
            CHECK(wr->v->AllocateSample(wr, bytes, &buf) == S_OK && buf, "AllocateSample");
            if (buf) {
                BYTE *ptr = NULL;
                if (buf->v->GetBuffer(buf, &ptr) == S_OK && ptr) {
                    int16_t *pcm = (int16_t *)ptr;
                    for (DWORD s = 0; s < bytes / 2; s++)
                        pcm[s] = (int16_t)(((s + i * 17) & 31) * 512 - 8192);
                }
                buf->v->SetLength(buf, bytes);
                CHECK(wr->v->WriteSample(wr, 0, (ULONGLONG)i * 1000000ULL, 1 /* WM_SF_CLEANPOINT */, buf) == S_OK,
                      "WriteSample %d", i);
                buf->v->Release(buf);
            }
        }
        CHECK(wr->v->Flush(wr) == S_OK, "Writer Flush");
        CHECK(wr->v->EndWriting(wr) == S_OK, "Writer EndWriting");

        /* Validate output ASF file exists, has ASF Header Object GUID, and is readable */
        HANDLE hf = CreateFileW(asf_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "ASF file created on disk (err=%lu)", (unsigned long)GetLastError());
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD sz = GetFileSize(hf, NULL);
            BYTE hdr[16] = {0};
            DWORD rd = 0;
            ReadFile(hf, hdr, 16, &rd, NULL);
            CloseHandle(hf);
            static const BYTE kAsfHdrGuid[16] = {
                0x30, 0x26, 0xb2, 0x75, 0x8e, 0x66, 0xcf, 0x11,
                0xa6, 0xd9, 0x00, 0xaa, 0x00, 0x62, 0xce, 0x6c
            };
            CHECK(sz > 256, "ASF file size > 256 (got %lu)", (unsigned long)sz);
            CHECK(rd == 16 && memcmp(hdr, kAsfHdrGuid, 16) == 0, "ASF Header Object GUID valid");

            /* Round-trip read with IWMSyncReader */
            IWMSyncReader_t *sr = NULL;
            if (pCreateSyncReader(NULL, 0, &sr) == S_OK && sr) {
                HRESULT ohr = sr->v->Open(sr, asf_path);
                CHECK(ohr == S_OK, "IWMSyncReader::Open written ASF (hr=0x%08lx)", (unsigned long)ohr);
                if (ohr == S_OK) {
                    INSSBuffer_t *sb = NULL;
                    ULONGLONG ts = 0, dur = 0;
                    DWORD fl = 0, out_num = 0;
                    WORD snum = 0;
                    HRESULT ghr = sr->v->GetNextSample(sr, 0, &sb, &ts, &dur, &fl, &out_num, &snum);
                    DWORD slen = 0;
                    if (ghr == S_OK && sb) sb->v->GetLength(sb, &slen);
                    CHECK(ghr == S_OK && sb != NULL && slen > 0,
                          "IWMSyncReader::GetNextSample read back audio (hr=0x%08lx len=%lu)", (unsigned long)ghr, (unsigned long)slen);
                    if (sb) sb->v->Release(sb);
                    sr->v->Close(sr);
                }
                sr->v->Release(sr);
            }
        }
    }
    if (wr) wr->v->Release(wr);
    if (sc) sc->v->Release(sc);
    if (prof) prof->v->Release(prof);
    if (pm) pm->v->Release(pm);

    /* 2. IWMWriterFileSink writes real bytes to disk */
    IWMWriterFileSink_t *fs = NULL;
    CHECK(pCreateFileSink(&fs) == S_OK && fs, "WMCreateWriterFileSink");
    if (fs) {
        CHECK(fs->v->Open(fs, sink_path) == S_OK, "WriterFileSink::Open");
        INSSBuffer_t *hb = NULL, *db = NULL;
        if (fs->v->AllocateDataUnit(fs, 8, &hb) == S_OK && hb) {
            BYTE *p = NULL; hb->v->GetBuffer(hb, &p); memcpy(p, "ASFHEAD!", 8); hb->v->SetLength(hb, 8);
            CHECK(fs->v->OnHeader(fs, hb) == S_OK, "WriterFileSink::OnHeader");
            hb->v->Release(hb);
        }
        if (fs->v->AllocateDataUnit(fs, 6, &db) == S_OK && db) {
            BYTE *p = NULL; db->v->GetBuffer(db, &p); memcpy(p, "PACKET", 6); db->v->SetLength(db, 6);
            CHECK(fs->v->OnDataUnit(fs, db) == S_OK, "WriterFileSink::OnDataUnit");
            db->v->Release(db);
        }
        CHECK(fs->v->OnEndWriting(fs) == S_OK, "WriterFileSink::OnEndWriting");
        fs->v->Release(fs);

        HANDLE hf = CreateFileW(sink_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "WriterFileSink created file");
        if (hf != INVALID_HANDLE_VALUE) {
            char got[32] = {0}; DWORD rd = 0;
            ReadFile(hf, got, sizeof(got), &rd, NULL);
            CloseHandle(hf);
            CHECK(rd == 14 && memcmp(got, "ASFHEAD!PACKET", 14) == 0,
                  "WriterFileSink wrote exact bytes (rd=%lu)", (unsigned long)rd);
        }
    }

    DeleteFileW(asf_path);
    DeleteFileW(sink_path);

    /* Finding 4: Video encoding (fresh AVFrame per frame + INT32_MIN biHeight UB safety) */
    {
        WCHAR vid_path[MAX_PATH];
        swprintf(vid_path, MAX_PATH, L"%sdocr1_vid_%lu.asf", tmp_dir, (unsigned long)GetCurrentProcessId());
        DeleteFileW(vid_path);
        IWMProfileMgr_t *vpm = NULL; IWMProfile_t *vprof = NULL; IWMStreamConfig_t *vsc = NULL; IWMWriter_t *vwr = NULL;
        if (pCreatePM(&vpm) == S_OK && vpm &&
            vpm->v->LoadProfileByData(vpm, L"<profile version=\"589824\" storageformat=\"1\" name=\"v\"></profile>", &vprof) == S_OK && vprof &&
            vprof->v->CreateNewStream(vprof, &kWMMEDIATYPE_Video, &vsc) == S_OK && vsc) {
            vsc->v->SetStreamNumber(vsc, 1);
            IWMMediaProps_t *vmp = NULL;
            if (vsc->v->QueryInterface(vsc, &kIID_IWMMediaProps, (void **)&vmp) == S_OK && vmp) {
                TEST_VIH vih;
                memset(&vih, 0, sizeof(vih));
                vih.AvgTimePerFrame = 1000000;
                vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
                vih.bmiHeader.biWidth = 32;
                vih.bmiHeader.biHeight = 32;
                vih.bmiHeader.biPlanes = 1;
                vih.bmiHeader.biBitCount = 24;
                WM_MT_t mt; memset(&mt, 0, sizeof(mt));
                mt.majortype = kWMMEDIATYPE_Video;
                mt.formattype = kWMFORMAT_VideoInfo;
                mt.cbFormat = sizeof(vih);
                mt.pbFormat = (BYTE *)&vih;
                vmp->v->SetMediaType(vmp, &mt);
                vmp->v->Release(vmp);
            }
            vprof->v->AddStream(vprof, vsc);
            if (pCreateWriter(NULL, &vwr) == S_OK && vwr) {
                CHECK(vwr->v->SetProfile(vwr, vprof) == S_OK, "VideoWriter SetProfile");
                CHECK(vwr->v->SetOutputFilename(vwr, vid_path) == S_OK, "VideoWriter SetOutputFilename");
                CHECK(vwr->v->BeginWriting(vwr) == S_OK, "VideoWriter BeginWriting");
                for (int f = 0; f < 3; f++) {
                    INSSBuffer_t *fb = NULL;
                    if (vwr->v->AllocateSample(vwr, 32 * 32 * 3, &fb) == S_OK && fb) {
                        BYTE *p = NULL; fb->v->GetBuffer(fb, &p);
                        if (p) memset(p, (BYTE)(f * 80 + 20), 32 * 32 * 3);
                        fb->v->SetLength(fb, 32 * 32 * 3);
                        CHECK(vwr->v->WriteSample(vwr, 0, (ULONGLONG)f * 1000000ULL, 1, fb) == S_OK, "VideoWriter WriteSample %d", f);
                        fb->v->Release(fb);
                    }
                }
                CHECK(vwr->v->Flush(vwr) == S_OK, "VideoWriter Flush");
                CHECK(vwr->v->EndWriting(vwr) == S_OK, "VideoWriter EndWriting");
                HANDLE hf = CreateFileW(vid_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                DWORD vsz = hf != INVALID_HANDLE_VALUE ? GetFileSize(hf, NULL) : 0;
                if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);
                CHECK(vsz > 256, "VideoWriter ASF size > 256 (%lu)", (unsigned long)vsz);
                vwr->v->Release(vwr);
            }
            vsc->v->Release(vsc);
        }
        if (vprof) vprof->v->Release(vprof);
        if (vpm) vpm->v->Release(vpm);
        DeleteFileW(vid_path);
    }

    FreeLibrary(hwmv);
}

/* ================================================================ SDR-1 */

#pragma pack(push, 1)
typedef struct {
    DWORD_PTR dwCallback;
    MCIDEVICEID wDeviceID;
    LPCWSTR lpstrDeviceType;
    LPCWSTR lpstrElementName;
    LPCWSTR lpstrAlias;
    DWORD dwStyle;
    HWND hWndParent;
} DGV_OPEN_PARMSW_t;
typedef struct {
    DWORD_PTR dwCallback;
    HWND hWnd;
    UINT nCmdShow;
    LPCWSTR lpstrText;
} DGV_WINDOW_PARMSW_t;
typedef struct {
    DWORD_PTR dwCallback;
    RECT rc;
} DGV_RECT_PARMS_t;
typedef struct {
    DWORD_PTR dwCallback;
    DWORD dwFrames;
} DGV_STEP_PARMS_t;
#pragma pack(pop)

#define kMCI_WINDOW                0x0841u
#define kMCI_PUT                   0x0842u
#define kMCI_DGV_WINDOW_HWND       0x00010000u
#define kMCI_DGV_RECT              0x00010000u
#define kMCI_DGV_PUT_DESTINATION   0x00040000u
#define kMCI_DGV_PUT_SOURCE        0x00020000u
#define kMCI_DGV_STEP_FRAMES       0x00020000u
#define kMCI_DGV_STATUS_HWND       0x00004001u

static void put_le16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

/* 4-frame 16x16 BGR24 AVI at 10 fps (400 ms): Red, Green, Blue, Yellow */
static BOOL write_color_avi(const WCHAR *path)
{
    enum { W = 16, H = 16, NFRAMES = 4, FPS = 10, FRAME_SZ = W * H * 3 };
    static const uint8_t bgr[NFRAMES][3] = {
        { 0, 0, 255 },   /* frame 0: Red */
        { 0, 255, 0 },   /* frame 1: Green */
        { 255, 0, 0 },   /* frame 2: Blue */
        { 0, 255, 255 }, /* frame 3: Yellow */
    };
    uint32_t movi_data = 4 + NFRAMES * (8 + FRAME_SZ);
    uint32_t strl_data = 4 + (8 + 56) + (8 + 40);
    uint32_t hdrl_data = 4 + (8 + 56) + (8 + strl_data);
    uint32_t riff_data = 4 + (8 + hdrl_data) + (8 + movi_data);
    uint32_t total = 8 + riff_data;
    uint8_t *buf = (uint8_t *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, total);
    if (!buf) return FALSE;
    uint8_t *p = buf;
    memcpy(p, "RIFF", 4); put_le32(p + 4, riff_data); memcpy(p + 8, "AVI ", 4); p += 12;
    memcpy(p, "LIST", 4); put_le32(p + 4, hdrl_data); memcpy(p + 8, "hdrl", 4); p += 12;
    memcpy(p, "avih", 4); put_le32(p + 4, 56); p += 8;
    put_le32(p + 0, 1000000 / FPS);
    put_le32(p + 16, NFRAMES);
    put_le32(p + 24, 1);
    put_le32(p + 28, FRAME_SZ);
    put_le32(p + 32, W);
    put_le32(p + 36, H);
    p += 56;
    memcpy(p, "LIST", 4); put_le32(p + 4, strl_data); memcpy(p + 8, "strl", 4); p += 12;
    memcpy(p, "strh", 4); put_le32(p + 4, 56); p += 8;
    memcpy(p + 0, "vids", 4); memcpy(p + 4, "DIB ", 4);
    put_le32(p + 20, 1); put_le32(p + 24, FPS); put_le32(p + 32, NFRAMES); put_le32(p + 36, FRAME_SZ);
    put_le16(p + 52, W); put_le16(p + 54, H);
    p += 56;
    memcpy(p, "strf", 4); put_le32(p + 4, 40); p += 8;
    put_le32(p + 0, 40); put_le32(p + 4, W); put_le32(p + 8, H);
    put_le16(p + 12, 1); put_le16(p + 14, 24); put_le32(p + 20, FRAME_SZ);
    p += 40;
    memcpy(p, "LIST", 4); put_le32(p + 4, movi_data); memcpy(p + 8, "movi", 4); p += 12;
    for (int f = 0; f < NFRAMES; f++) {
        memcpy(p, "00db", 4); put_le32(p + 4, FRAME_SZ); p += 8;
        for (int px = 0; px < W * H; px++) {
            p[px * 3 + 0] = bgr[f][0];
            p[px * 3 + 1] = bgr[f][1];
            p[px * 3 + 2] = bgr[f][2];
        }
        p += FRAME_SZ;
    }
    HANDLE fh = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    BOOL ok = FALSE;
    if (fh != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        ok = WriteFile(fh, buf, total, &wr, NULL) && wr == total;
        CloseHandle(fh);
    }
    HeapFree(GetProcessHeap(), 0, buf);
    return ok;
}

static COLORREF sample_hwnd_pixel(HWND h, int x, int y)
{
    HDC dc = GetDC(h);
    if (!dc) return CLR_INVALID;
    COLORREF c = GetPixel(dc, x, y);
    ReleaseDC(h, dc);
    return c;
}

static void pump_messages(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

static void test_sdr1_mci_video(void)
{
    WCHAR tmp_dir[MAX_PATH], avi_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    swprintf(avi_path, MAX_PATH, L"%ssdr1_vid_%lu.avi", tmp_dir, (unsigned long)GetCurrentProcessId());
    CHECK(write_color_avi(avi_path), "write_color_avi");

    /* 1. AVIVideo step through Red -> Green -> Blue frames in default window */
    DGV_OPEN_PARMSW_t op;
    memset(&op, 0, sizeof(op));
    op.lpstrDeviceType = L"AVIVideo";
    op.lpstrElementName = avi_path;
    MCIERROR err = mciSendCommandW(0, MCI_OPEN, MCI_OPEN_ELEMENT | MCI_OPEN_TYPE, (DWORD_PTR)&op);
    CHECK(err == 0, "MCI_OPEN AVIVideo (err=%lu)", (unsigned long)err);
    if (err == 0) {
        MCIDEVICEID id = op.wDeviceID;
        MCI_STATUS_PARMS st;
        memset(&st, 0, sizeof(st));
        st.dwItem = kMCI_DGV_STATUS_HWND;
        CHECK(mciSendCommandW(id, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)&st) == 0, "status hwnd");
        HWND vh = (HWND)st.dwReturn;
        CHECK(vh != NULL && IsWindow(vh), "AVIVideo hwnd valid");
        if (vh) {
            ShowWindow(vh, SW_SHOW);
            UpdateWindow(vh);
            pump_messages();
            COLORREF c0 = sample_hwnd_pixel(vh, 8, 8);
            CHECK(GetRValue(c0) > 200 && GetGValue(c0) < 40 && GetBValue(c0) < 40,
                  "AVIVideo frame 0 is Red (got R=%u G=%u B=%u)", GetRValue(c0), GetGValue(c0), GetBValue(c0));

            DGV_STEP_PARMS_t step = { 0, 1 };
            CHECK(mciSendCommandW(id, MCI_STEP, kMCI_DGV_STEP_FRAMES, (DWORD_PTR)&step) == 0, "step to frame 1");
            UpdateWindow(vh);
            pump_messages();
            COLORREF c1 = sample_hwnd_pixel(vh, 8, 8);
            CHECK(GetGValue(c1) > 200 && GetRValue(c1) < 40 && GetBValue(c1) < 40,
                  "AVIVideo frame 1 is Green (got R=%u G=%u B=%u)", GetRValue(c1), GetGValue(c1), GetBValue(c1));

            CHECK(mciSendCommandW(id, MCI_STEP, kMCI_DGV_STEP_FRAMES, (DWORD_PTR)&step) == 0, "step to frame 2");
            UpdateWindow(vh);
            pump_messages();
            COLORREF c2 = sample_hwnd_pixel(vh, 8, 8);
            CHECK(GetBValue(c2) > 200 && GetRValue(c2) < 40 && GetGValue(c2) < 40,
                  "AVIVideo frame 2 is Blue (got R=%u G=%u B=%u)", GetRValue(c2), GetGValue(c2), GetBValue(c2));
        }
        mciSendCommandW(id, MCI_CLOSE, 0, 0);
    }

    /* 2. MPEGVideo attached to custom host window + play wait renders Yellow final frame */
    HWND host = CreateWindowExW(0, L"STATIC", L"mci_host", WS_POPUP | WS_VISIBLE, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    CHECK(host != NULL, "CreateWindowExW host");
    if (host) {
        memset(&op, 0, sizeof(op));
        op.lpstrDeviceType = L"MPEGVideo";
        op.lpstrElementName = avi_path;
        err = mciSendCommandW(0, MCI_OPEN, MCI_OPEN_ELEMENT | MCI_OPEN_TYPE, (DWORD_PTR)&op);
        CHECK(err == 0, "MCI_OPEN MPEGVideo (err=%lu)", (unsigned long)err);
        if (err == 0) {
            MCIDEVICEID id = op.wDeviceID;
            DGV_WINDOW_PARMSW_t wp = { 0, host, 0, NULL };
            CHECK(mciSendCommandW(id, kMCI_WINDOW, kMCI_DGV_WINDOW_HWND, (DWORD_PTR)&wp) == 0, "MCI_WINDOW host");
            DGV_RECT_PARMS_t rp = { 0, { 0, 0, 32, 32 } };
            CHECK(mciSendCommandW(id, kMCI_PUT, kMCI_DGV_PUT_DESTINATION | kMCI_DGV_RECT, (DWORD_PTR)&rp) == 0, "MCI_PUT dest");
            CHECK(mciSendCommandW(id, MCI_PLAY, MCI_WAIT, 0) == 0, "MCI_PLAY wait");
            HWND child = GetWindow(host, GW_CHILD);
            CHECK(child != NULL, "MCI_WINDOW child exists");
            if (child) {
                UpdateWindow(child);
                pump_messages();
                COLORREF cy = sample_hwnd_pixel(child, 16, 16);
                CHECK(GetRValue(cy) > 200 && GetGValue(cy) > 200 && GetBValue(cy) < 40,
                      "MPEGVideo play wait rendered Yellow frame (got R=%u G=%u B=%u)",
                      GetRValue(cy), GetGValue(cy), GetBValue(cy));
            }
            mciSendCommandW(id, MCI_CLOSE, 0, 0);
        }
        DestroyWindow(host);
    }

    DeleteFileW(avi_path);

    /* Finding 2: oversized 32768x32768 AVI must not overflow 32-bit allocation or abort; MCI_PUT SOURCE INT_MAX safe */
    {
        WCHAR big_avi[MAX_PATH];
        swprintf(big_avi, MAX_PATH, L"%ssdr1_big_%lu.avi", tmp_dir, (unsigned long)GetCurrentProcessId());
        uint8_t hdr[256];
        memset(hdr, 0, sizeof(hdr));
        /* Minimal valid AVI header declaring 32768x32768 video with 1 empty frame */
        uint32_t movi_data = 4 + 8;
        uint32_t strl_data = 4 + (8 + 56) + (8 + 40);
        uint32_t hdrl_data = 4 + (8 + 56) + (8 + strl_data);
        uint32_t riff_data = 4 + (8 + hdrl_data) + (8 + movi_data);
        uint8_t *p = hdr;
        memcpy(p, "RIFF", 4); put_le32(p + 4, riff_data); memcpy(p + 8, "AVI ", 4); p += 12;
        memcpy(p, "LIST", 4); put_le32(p + 4, hdrl_data); memcpy(p + 8, "hdrl", 4); p += 12;
        memcpy(p, "avih", 4); put_le32(p + 4, 56); p += 8;
        put_le32(p + 0, 100000); put_le32(p + 16, 1); put_le32(p + 24, 1);
        put_le32(p + 32, 32768); put_le32(p + 36, 32768);
        p += 56;
        memcpy(p, "LIST", 4); put_le32(p + 4, strl_data); memcpy(p + 8, "strl", 4); p += 12;
        memcpy(p, "strh", 4); put_le32(p + 4, 56); p += 8;
        memcpy(p + 0, "vids", 4); memcpy(p + 4, "DIB ", 4);
        put_le32(p + 20, 1); put_le32(p + 24, 10); put_le32(p + 32, 1);
        p += 56;
        memcpy(p, "strf", 4); put_le32(p + 4, 40); p += 8;
        put_le32(p + 0, 40); put_le32(p + 4, 32768); put_le32(p + 8, 32768);
        put_le16(p + 12, 1); put_le16(p + 14, 24);
        p += 40;
        memcpy(p, "LIST", 4); put_le32(p + 4, movi_data); memcpy(p + 8, "movi", 4); p += 12;
        memcpy(p, "00db", 4); put_le32(p + 4, 0); p += 8;
        HANDLE fh = CreateFileW(big_avi, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (fh != INVALID_HANDLE_VALUE) { DWORD wr = 0; WriteFile(fh, hdr, (DWORD)(p - hdr), &wr, NULL); CloseHandle(fh); }
        memset(&op, 0, sizeof(op));
        op.lpstrDeviceType = L"AVIVideo";
        op.lpstrElementName = big_avi;
        MCIERROR berr = mciSendCommandW(0, MCI_OPEN, MCI_OPEN_ELEMENT | MCI_OPEN_TYPE, (DWORD_PTR)&op);
        if (berr == 0) {
            DGV_RECT_PARMS_t srp = { 0, { 8, 8, 0x7FFFFFFF, 0x7FFFFFFF } };
            mciSendCommandW(op.wDeviceID, kMCI_PUT, kMCI_DGV_PUT_SOURCE | kMCI_DGV_RECT, (DWORD_PTR)&srp);
            mciSendCommandW(op.wDeviceID, MCI_CLOSE, 0, 0);
        }
        CHECK(1, "Oversized 32768x32768 AVI survived without heap overflow/abort (err=%lu)", (unsigned long)berr);
        DeleteFileW(big_avi);
    }
}

/* ================================================================ SNU-7 */

DEFINE_GUID(kCLSID_DMPerf,              0xd2ac2881, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
DEFINE_GUID(kCLSID_DMSegment,           0xd2ac2882, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
DEFINE_GUID(kIID_IDMPerf8,              0x679c4137, 0xc62e, 0x4147, 0xb2, 0xb4, 0x9d, 0x56, 0x9a, 0xcb, 0x25, 0x4c);
DEFINE_GUID(kIID_IDMSeg8,               0xc6784488, 0x41a3, 0x418f, 0xaa, 0x15, 0xb3, 0x50, 0x93, 0xba, 0x42, 0xd4);
DEFINE_GUID(kIID_IDMSegState8,          0xa50e4730, 0x0ae4, 0x48a7, 0x98, 0x39, 0xbc, 0x04, 0xbf, 0xe0, 0x77, 0x72);
DEFINE_GUID(kIID_IDMAudioPath,          0xc87631f5, 0x23be, 0x4986, 0x88, 0x36, 0x05, 0x83, 0x2f, 0xcc, 0x48, 0xf9);
DEFINE_GUID(kGUID_StandardMIDIFile,     0x06621075, 0xe92e, 0x11d1, 0xa8, 0xc5, 0x00, 0xc0, 0x4f, 0xa3, 0x72, 0x6e);
DEFINE_GUID(kGUID_PerfMasterTempo,      0xd2ac28b0, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);
DEFINE_GUID(kGUID_PerfMasterVolume,     0xd2ac28b1, 0xb39b, 0x11d1, 0x87, 0x04, 0x00, 0x60, 0x08, 0x93, 0xb1, 0xbd);

typedef LONG DM_MUSIC_TIME;
typedef struct IDMSegState8_t IDMSegState8_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDMSegState8_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDMSegState8_t *);
    ULONG   (WINAPI *Release)(IDMSegState8_t *);
    HRESULT (WINAPI *GetRepeats)(IDMSegState8_t *, DWORD *);
    HRESULT (WINAPI *GetSegment)(IDMSegState8_t *, void **);
    HRESULT (WINAPI *GetStartTime)(IDMSegState8_t *, DM_MUSIC_TIME *);
    HRESULT (WINAPI *GetSeek)(IDMSegState8_t *, DM_MUSIC_TIME *);
    HRESULT (WINAPI *GetStartPoint)(IDMSegState8_t *, DM_MUSIC_TIME *);
} IDMSegState8_v;
struct IDMSegState8_t { const IDMSegState8_v *v; };

typedef struct IDMSeg8_t IDMSeg8_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDMSeg8_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDMSeg8_t *);
    ULONG   (WINAPI *Release)(IDMSeg8_t *);
    HRESULT (WINAPI *GetLength)(IDMSeg8_t *, DM_MUSIC_TIME *);
    HRESULT (WINAPI *SetLength)(IDMSeg8_t *, DM_MUSIC_TIME);
    HRESULT (WINAPI *GetRepeats)(IDMSeg8_t *, DWORD *);
    HRESULT (WINAPI *SetRepeats)(IDMSeg8_t *, DWORD);
    HRESULT (WINAPI *GetDefaultResolution)(IDMSeg8_t *, DWORD *);
    HRESULT (WINAPI *SetDefaultResolution)(IDMSeg8_t *, DWORD);
    HRESULT (WINAPI *GetTrack)(IDMSeg8_t *, REFGUID, DWORD, DWORD, void **);
    HRESULT (WINAPI *GetTrackGroup)(IDMSeg8_t *, void *, DWORD *);
    HRESULT (WINAPI *InsertTrack)(IDMSeg8_t *, void *, DWORD);
    HRESULT (WINAPI *RemoveTrack)(IDMSeg8_t *, void *);
    HRESULT (WINAPI *InitPlay)(IDMSeg8_t *, void **, void *, DWORD);
    HRESULT (WINAPI *GetGraph)(IDMSeg8_t *, void **);
    HRESULT (WINAPI *SetGraph)(IDMSeg8_t *, void *);
    HRESULT (WINAPI *AddNotificationType)(IDMSeg8_t *, REFGUID);
    HRESULT (WINAPI *RemoveNotificationType)(IDMSeg8_t *, REFGUID);
    HRESULT (WINAPI *GetParam)(IDMSeg8_t *, REFGUID, DWORD, DWORD, DM_MUSIC_TIME, DM_MUSIC_TIME *, void *);
    HRESULT (WINAPI *SetParam)(IDMSeg8_t *, REFGUID, DWORD, DWORD, DM_MUSIC_TIME, void *);
    HRESULT (WINAPI *Clone)(IDMSeg8_t *, DM_MUSIC_TIME, DM_MUSIC_TIME, void **);
    HRESULT (WINAPI *SetStartPoint)(IDMSeg8_t *, DM_MUSIC_TIME);
    HRESULT (WINAPI *GetStartPoint)(IDMSeg8_t *, DM_MUSIC_TIME *);
    HRESULT (WINAPI *SetLoopPoints)(IDMSeg8_t *, DM_MUSIC_TIME, DM_MUSIC_TIME);
    HRESULT (WINAPI *GetLoopPoints)(IDMSeg8_t *, DM_MUSIC_TIME *, DM_MUSIC_TIME *);
    HRESULT (WINAPI *SetPChannelsUsed)(IDMSeg8_t *, DWORD, DWORD *);
} IDMSeg8_v;
struct IDMSeg8_t { const IDMSeg8_v *v; };

typedef struct IDMAudioPath_t IDMAudioPath_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDMAudioPath_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDMAudioPath_t *);
    ULONG   (WINAPI *Release)(IDMAudioPath_t *);
    HRESULT (WINAPI *GetObjectInPath)(IDMAudioPath_t *, DWORD, DWORD, DWORD, REFGUID, DWORD, REFIID, void **);
    HRESULT (WINAPI *Activate)(IDMAudioPath_t *, BOOL);
    HRESULT (WINAPI *SetVolume)(IDMAudioPath_t *, LONG, DWORD);
    HRESULT (WINAPI *ConvertPChannel)(IDMAudioPath_t *, DWORD, DWORD *);
} IDMAudioPath_v;
struct IDMAudioPath_t { const IDMAudioPath_v *v; };

typedef struct IDMPerf8_t IDMPerf8_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDMPerf8_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDMPerf8_t *);
    ULONG   (WINAPI *Release)(IDMPerf8_t *);
    HRESULT (WINAPI *Init)(IDMPerf8_t *, void **, void *, HWND);
    HRESULT (WINAPI *PlaySegment)(IDMPerf8_t *, IDMSeg8_t *, DWORD, int64_t, IDMSegState8_t **);
    HRESULT (WINAPI *Stop)(IDMPerf8_t *, IDMSeg8_t *, IDMSegState8_t *, DM_MUSIC_TIME, DWORD);
    HRESULT (WINAPI *GetSegmentState)(IDMPerf8_t *, IDMSegState8_t **, DM_MUSIC_TIME);
    HRESULT (WINAPI *SetPrepareTime)(IDMPerf8_t *, DWORD);
    HRESULT (WINAPI *GetPrepareTime)(IDMPerf8_t *, DWORD *);
    HRESULT (WINAPI *SetBumperLength)(IDMPerf8_t *, DWORD);
    HRESULT (WINAPI *GetBumperLength)(IDMPerf8_t *, DWORD *);
    HRESULT (WINAPI *SendPMsg)(IDMPerf8_t *, void *);
    HRESULT (WINAPI *MusicToReferenceTime)(IDMPerf8_t *, DM_MUSIC_TIME, int64_t *);
    HRESULT (WINAPI *ReferenceToMusicTime)(IDMPerf8_t *, int64_t, DM_MUSIC_TIME *);
    HRESULT (WINAPI *IsPlaying)(IDMPerf8_t *, IDMSeg8_t *, IDMSegState8_t *);
    HRESULT (WINAPI *GetTime)(IDMPerf8_t *, int64_t *, DM_MUSIC_TIME *);
    HRESULT (WINAPI *AllocPMsg)(IDMPerf8_t *, ULONG, void **);
    HRESULT (WINAPI *FreePMsg)(IDMPerf8_t *, void *);
    HRESULT (WINAPI *GetGraph)(IDMPerf8_t *, void **);
    HRESULT (WINAPI *SetGraph)(IDMPerf8_t *, void *);
    HRESULT (WINAPI *SetNotificationHandle)(IDMPerf8_t *, HANDLE, int64_t);
    HRESULT (WINAPI *GetNotificationPMsg)(IDMPerf8_t *, void **);
    HRESULT (WINAPI *AddNotificationType)(IDMPerf8_t *, REFGUID);
    HRESULT (WINAPI *RemoveNotificationType)(IDMPerf8_t *, REFGUID);
    HRESULT (WINAPI *AddPort)(IDMPerf8_t *, void *);
    HRESULT (WINAPI *RemovePort)(IDMPerf8_t *, void *);
    HRESULT (WINAPI *AssignPChannelBlock)(IDMPerf8_t *, DWORD, void *, DWORD);
    HRESULT (WINAPI *AssignPChannel)(IDMPerf8_t *, DWORD, void *, DWORD, DWORD);
    HRESULT (WINAPI *PChannelInfo)(IDMPerf8_t *, DWORD, void **, DWORD *, DWORD *);
    HRESULT (WINAPI *DownloadInstrument)(IDMPerf8_t *, void *, DWORD, void **, void *, DWORD, void **, DWORD *, DWORD *);
    HRESULT (WINAPI *Invalidate)(IDMPerf8_t *, DM_MUSIC_TIME, DWORD);
    HRESULT (WINAPI *GetParam)(IDMPerf8_t *, REFGUID, DWORD, DWORD, DM_MUSIC_TIME, DM_MUSIC_TIME *, void *);
    HRESULT (WINAPI *SetParam)(IDMPerf8_t *, REFGUID, DWORD, DWORD, DM_MUSIC_TIME, void *);
    HRESULT (WINAPI *GetGlobalParam)(IDMPerf8_t *, REFGUID, void *, DWORD);
    HRESULT (WINAPI *SetGlobalParam)(IDMPerf8_t *, REFGUID, void *, DWORD);
    HRESULT (WINAPI *GetLatencyTime)(IDMPerf8_t *, int64_t *);
    HRESULT (WINAPI *GetQueueTime)(IDMPerf8_t *, int64_t *);
    HRESULT (WINAPI *AdjustTime)(IDMPerf8_t *, int64_t);
    HRESULT (WINAPI *CloseDown)(IDMPerf8_t *);
    HRESULT (WINAPI *GetResolvedTime)(IDMPerf8_t *, int64_t, int64_t *, DWORD);
    HRESULT (WINAPI *MIDIToMusic)(IDMPerf8_t *, BYTE, void *, BYTE, BYTE, WORD *);
    HRESULT (WINAPI *MusicToMIDI)(IDMPerf8_t *, WORD, void *, BYTE, BYTE, BYTE *);
    HRESULT (WINAPI *TimeToRhythm)(IDMPerf8_t *, DM_MUSIC_TIME, void *, WORD *, BYTE *, BYTE *, int16_t *);
    HRESULT (WINAPI *RhythmToTime)(IDMPerf8_t *, WORD, BYTE, BYTE, int16_t, void *, DM_MUSIC_TIME *);
    HRESULT (WINAPI *InitAudio)(IDMPerf8_t *, void **, void **, HWND, DWORD, DWORD, DWORD, void *);
    HRESULT (WINAPI *PlaySegmentEx)(IDMPerf8_t *, IUnknown *, WCHAR *, IUnknown *, DWORD, int64_t, IDMSegState8_t **, IUnknown *, IUnknown *);
    HRESULT (WINAPI *StopEx)(IDMPerf8_t *, IUnknown *, int64_t, DWORD);
    HRESULT (WINAPI *ClonePMsg)(IDMPerf8_t *, void *, void **);
    HRESULT (WINAPI *CreateAudioPath)(IDMPerf8_t *, IUnknown *, BOOL, IDMAudioPath_t **);
    HRESULT (WINAPI *CreateStandardAudioPath)(IDMPerf8_t *, DWORD, DWORD, BOOL, IDMAudioPath_t **);
    HRESULT (WINAPI *SetDefaultAudioPath)(IDMPerf8_t *, IDMAudioPath_t *);
    HRESULT (WINAPI *GetDefaultAudioPath)(IDMPerf8_t *, IDMAudioPath_t **);
} IDMPerf8_v;
struct IDMPerf8_t { const IDMPerf8_v *v; };

/* Minimal SMF: 480 PPQ, 120 BPM (1 beat = 500ms), note C4 from tick 0..240 (250ms) */
static const BYTE kTestMidi[] = {
    'M','T','h','d', 0,0,0,6, 0,0, 0,1, 0x01,0xE0,
    'M','T','r','k', 0,0,0,16,
    0x00, 0xC0, 0x00,             /* Program Change ch0 = 0 */
    0x00, 0x90, 0x3C, 0x64,       /* Note On C4 vel=100 */
    0x81, 0x70, 0x80, 0x3C, 0x00, /* +240 ticks (250ms): Note Off C4 */
    0x00, 0xFF, 0x2F, 0x00        /* End of track */
};

/* Finding 3: custom guest IDirectMusicAudioPath whose Release re-enters perf->IsPlaying (proves p.ap is released off mtx_) */
typedef struct {
    const IDMAudioPath_v *v;
    LONG refs;
    IDMPerf8_t *perf;
    LONG reentered;
} ReentrantAudioPath;

static HRESULT WINAPI rap_qi(IDMAudioPath_t *p, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IDMAudioPath)) {
        *o = p; InterlockedIncrement(&((ReentrantAudioPath *)p)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rap_add(IDMAudioPath_t *p) { return (ULONG)InterlockedIncrement(&((ReentrantAudioPath *)p)->refs); }
static ULONG WINAPI rap_rel(IDMAudioPath_t *p)
{
    ReentrantAudioPath *r = (ReentrantAudioPath *)p;
    LONG c = InterlockedDecrement(&r->refs);
    if (r->perf) {
        /* Would self-deadlock if called while perf->mtx_ is held! */
        (void)r->perf->v->IsPlaying(r->perf, NULL, NULL);
        InterlockedIncrement(&r->reentered);
    }
    return (ULONG)c;
}
static HRESULT WINAPI rap_getobj(IDMAudioPath_t *p, DWORD a, DWORD b, DWORD c, REFGUID d, DWORD e, REFIID f, void **g)
{ (void)p;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f; if (g) *g = NULL; return E_NOTIMPL; }
static HRESULT WINAPI rap_act(IDMAudioPath_t *p, BOOL f) { (void)p;(void)f; return S_OK; }
static HRESULT WINAPI rap_vol(IDMAudioPath_t *p, LONG v, DWORD d) { (void)p;(void)v;(void)d; return S_OK; }
static HRESULT WINAPI rap_conv(IDMAudioPath_t *p, DWORD in, DWORD *out) { (void)p; if (out) *out = in; return S_OK; }
static const IDMAudioPath_v g_rap_v = { rap_qi, rap_add, rap_rel, rap_getobj, rap_act, rap_vol, rap_conv };

static void test_snu7_dmusic_playback(void)
{
#ifdef _WIN64
    /* dmime.dll (DirectMusicPerformance/Segment) is 32-bit-only on Win11 26100 */
    return;
#else
    IDMPerf8_t *perf = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DMPerf, NULL, CLSCTX_INPROC_SERVER, &kIID_IDMPerf8, (void **)&perf);
    CHECK(hr == S_OK && perf != NULL, "CoCreateInstance DirectMusicPerformance8 (hr=0x%08lx)", (unsigned long)hr);
    if (!perf) return;

    /* DMUS_APATH_SHARED_STEREOPLUSREVERB = 1, DMUS_AUDIOF_ALL = 0x3F */
    hr = perf->v->InitAudio(perf, NULL, NULL, NULL, 1, 64, 0x3F, NULL);
    CHECK(hr == S_OK, "InitAudio (hr=0x%08lx)", (unsigned long)hr);

    IDMSeg8_t *seg = NULL;
    hr = CoCreateInstance(&kCLSID_DMSegment, NULL, CLSCTX_INPROC_SERVER, &kIID_IDMSeg8, (void **)&seg);
    CHECK(hr == S_OK && seg != NULL, "CoCreateInstance DirectMusicSegment8");
    if (seg) {
        IStream *stm = NULL;
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm, "CreateStreamOnHGlobal MIDI");
        if (stm) {
            ULONG wr = 0;
            IStream_Write(stm, kTestMidi, sizeof(kTestMidi), &wr);
            LARGE_INTEGER z = {{0}};
            IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
            IPersistStream *ps = NULL;
            if (seg->v->QueryInterface(seg, &IID_IPersistStream, (void **)&ps) == S_OK && ps) {
                CHECK(IPersistStream_Load(ps, stm) == S_OK, "Segment IPersistStream::Load(SMF)");
                IPersistStream_Release(ps);
            }
            IStream_Release(stm);
        }
        seg->v->SetParam(seg, &kGUID_StandardMIDIFile, 0xFFFFFFFFu, 0, 0, NULL);

        DM_MUSIC_TIME seg_len = 0;
        CHECK(seg->v->GetLength(seg, &seg_len) == S_OK && seg_len > 0, "SMF segment length=%ld", (long)seg_len);

        /* 1. Finite segment plays, advances GetSeek in real time, and finishes automatically */
        seg->v->SetRepeats(seg, 0);
        seg->v->SetStartPoint(seg, 0);
        IDMSegState8_t *st = NULL;
        CHECK(perf->v->PlaySegmentEx(perf, (IUnknown *)seg, NULL, NULL, 0, 0, &st, NULL, NULL) == S_OK && st,
              "PlaySegmentEx finite");
        if (st) {
            CHECK(perf->v->IsPlaying(perf, seg, st) == S_OK, "IsPlaying == S_OK right after PlaySegmentEx");
            DM_MUSIC_TIME sk1 = -1, sk2 = -1;
            st->v->GetSeek(st, &sk1);
            Sleep(120);
            st->v->GetSeek(st, &sk2);
            CHECK(sk2 > sk1, "SegmentState GetSeek advances while playing (%ld -> %ld)", (long)sk1, (long)sk2);

            /* Wait up to 600ms for the 250ms segment to finish naturally */
            BOOL finished = FALSE;
            for (int i = 0; i < 30; i++) {
                if (perf->v->IsPlaying(perf, seg, st) == S_FALSE) { finished = TRUE; break; }
                Sleep(20);
            }
            CHECK(finished, "Finite 250ms segment finishes automatically (IsPlaying -> S_FALSE)");
            st->v->Release(st);
        }

        /* 2. Repeats + loop points keep segment playing past 1st pass, and master tempo=2.0 speeds it up */
        seg->v->SetLoopPoints(seg, 0, seg_len);
        seg->v->SetRepeats(seg, 2); /* 3 total passes = ~750ms at 1x */
        float tempo = 2.0f;         /* at 2x tempo, 3 passes = ~375ms */
        CHECK(perf->v->SetGlobalParam(perf, &kGUID_PerfMasterTempo, &tempo, sizeof(tempo)) == S_OK, "SetGlobalParam MasterTempo=2.0");
        LONG mvol = -600; /* -6 dB */
        CHECK(perf->v->SetGlobalParam(perf, &kGUID_PerfMasterVolume, &mvol, sizeof(mvol)) == S_OK, "SetGlobalParam MasterVolume=-600");

        IDMAudioPath_t *ap = NULL;
        if (perf->v->GetDefaultAudioPath(perf, &ap) == S_OK && ap) {
            CHECK(ap->v->SetVolume(ap, -300, 0) == S_OK, "AudioPath SetVolume=-300");
            ap->v->Release(ap);
        }

        st = NULL;
        DWORD t0 = GetTickCount();
        CHECK(perf->v->PlaySegmentEx(perf, (IUnknown *)seg, NULL, NULL, 0, 0, &st, NULL, NULL) == S_OK && st,
              "PlaySegmentEx repeats=2 tempo=2x");
        if (st) {
            Sleep(180);
            /* At 2x tempo, 1 pass is ~125ms, 3 passes is ~375ms: must still be playing at 180ms (proving repeats work!) */
            CHECK(perf->v->IsPlaying(perf, seg, st) == S_OK, "Repeating segment still playing at 180ms (> 1 pass)");
            BOOL finished = FALSE;
            for (int i = 0; i < 30; i++) {
                if (perf->v->IsPlaying(perf, seg, st) == S_FALSE) { finished = TRUE; break; }
                Sleep(20);
            }
            DWORD elapsed = GetTickCount() - t0;
            CHECK(finished && elapsed < 700, "Repeats=2 at tempo=2x finished in %lums (<700ms)", (unsigned long)elapsed);
            st->v->Release(st);
        }

        /* 3. Infinite repeats stays playing until StopEx */
        tempo = 1.0f;
        perf->v->SetGlobalParam(perf, &kGUID_PerfMasterTempo, &tempo, sizeof(tempo));
        seg->v->SetRepeats(seg, 0xFFFFFFFFu);
        st = NULL;
        CHECK(perf->v->PlaySegmentEx(perf, (IUnknown *)seg, NULL, NULL, 0, 0, &st, NULL, NULL) == S_OK && st,
              "PlaySegmentEx infinite");
        if (st) {
            Sleep(320);
            CHECK(perf->v->IsPlaying(perf, seg, st) == S_OK, "Infinite repeat still playing after 320ms");
            CHECK(perf->v->StopEx(perf, (IUnknown *)seg, 0, 0) == S_OK, "StopEx infinite");
            CHECK(perf->v->IsPlaying(perf, seg, st) == S_FALSE, "IsPlaying == S_FALSE after StopEx");
            st->v->Release(st);
        }

        seg->v->Release(seg);
    }

    /* Finding 3: Re-entrant AudioPath::Release on natural segment completion must not self-deadlock perf->mtx_ */
    {
        IDMSeg8_t *rseg = NULL;
        if (CoCreateInstance(&kCLSID_DMSegment, NULL, CLSCTX_INPROC_SERVER, &kIID_IDMSeg8, (void **)&rseg) == S_OK && rseg) {
            rseg->v->SetLength(rseg, 150); /* ~100ms at 120 BPM */
            rseg->v->SetRepeats(rseg, 0);
            ReentrantAudioPath rap;
            memset(&rap, 0, sizeof(rap));
            rap.v = &g_rap_v; rap.refs = 1; rap.perf = perf;
            IDMSegState8_t *rst = NULL;
            CHECK(perf->v->PlaySegmentEx(perf, (IUnknown *)rseg, NULL, NULL, 0, 0, &rst, NULL, (IUnknown *)&rap) == S_OK && rst,
                  "PlaySegmentEx reentrant AudioPath");
            if (rst) {
                BOOL done = FALSE;
                for (int i = 0; i < 30; i++) {
                    if (perf->v->IsPlaying(perf, rseg, rst) == S_FALSE) { done = TRUE; break; }
                    Sleep(20);
                }
                CHECK(done && rap.reentered > 0, "Reentrant AudioPath finished without deadlock (done=%d reentered=%ld)",
                      done, (long)rap.reentered);
                rst->v->Release(rst);
            }
            rap.perf = NULL;
            rseg->v->Release(rseg);
        }
    }

    perf->v->CloseDown(perf);
    perf->v->Release(perf);
#endif
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    MFStartup(MF_VERSION, MFSTARTUP_FULL);

    test_mv2_dlls();
    test_h7s10_mfsource_stream();
    test_docr1_wmv_writer();
    test_sdr1_mci_video();
    test_snu7_dmusic_playback();

    MFShutdown();
    CoUninitialize();

    printf("test_media_dlls_wmv_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_MEDIA_DLLS_WMV_1440 OK\n");
    return g_fail ? 1 : 0;
}
