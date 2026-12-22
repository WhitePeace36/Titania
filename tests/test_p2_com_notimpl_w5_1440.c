/*
 * Phase 2 Wave 2R (1440): Deep COM E_NOTIMPL burn-down regression tests across 5 files:
 *   1. src/mf_ext.cpp
 *   2. src/mf_video_classes.cpp
 *   3. src/winrt_classes_ext.cpp
 *   4. src/p2_launcher_ui_classes.cpp
 *   5. src/p2_web_script_classes.cpp
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <initguid.h>
#include <ole2.h>
#include <oleauto.h>
#include <shlobj.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mftransform.h>
#include <mferror.h>
#include <propsys.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- Custom GUIDs ---- */
DEFINE_GUID(kCLSID_CMSH264EncoderMFT,  0x6ca50344, 0x051a, 0x4ded, 0x97, 0x79, 0xa4, 0x33, 0x05, 0x16, 0x5e, 0x35);
DEFINE_GUID(kIID_IMFOutputTrustAuth,   0xd19f8e94, 0xb126, 0x4446, 0x89, 0x0c, 0x5d, 0xcb, 0x7a, 0xd7, 0x14, 0x53);
DEFINE_GUID(kIID_IMFSignedLibrary,     0x4a724aa9, 0xadda, 0x48b4, 0xa3, 0xc8, 0x91, 0x69, 0x6c, 0xd3, 0xd1, 0x66);
DEFINE_GUID(kIID_IMFSystemId,          0xfff4af3a, 0x1fc1, 0x4ef9, 0xa2, 0x9b, 0xd2, 0x6c, 0x49, 0xe2, 0xf3, 0x1a);
DEFINE_GUID(kIID_IMFSchemeHandler,     0x6d4c7b74, 0x52a0, 0x4bb7, 0xb0, 0xdb, 0x55, 0xf2, 0x9f, 0x47, 0xa6, 0x68);
DEFINE_GUID(kMFTranscodeMP3,           0xe438b912, 0x83f1, 0x4de6, 0x9e, 0x3a, 0x9f, 0xfb, 0xc6, 0xdd, 0x24, 0xd1);
DEFINE_GUID(kTestAttrKey,              0x11223344, 0x5566, 0x7788, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x42);

/* WinRT GUIDs */
DEFINE_GUID(kIID_IActivationFactory,   0x00000035, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEFINE_GUID(kIID_IAsyncInfo,           0x00000036, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEFINE_GUID(kIID_IHolographicSpaceInterop, 0x5c4ee536, 0x6a98, 0x4b86, 0xa1, 0x70, 0x58, 0x70, 0x13, 0xd6, 0xfd, 0x4b);
DEFINE_GUID(kIID_IHolographicSpace,    0x4380dba6, 0x5e78, 0x434f, 0x80, 0x7c, 0x34, 0x33, 0xd1, 0xef, 0xe8, 0xb7);
DEFINE_GUID(kIID_IHolographicFrame,    0xc6988eb6, 0xa8b9, 0x3054, 0xa6, 0xeb, 0xd6, 0x24, 0xb6, 0x53, 0x63, 0x75);
DEFINE_GUID(kIID_IVV_HoloCamera,       0x01d6c0ae, 0xada5, 0x50b0, 0x85, 0x62, 0x41, 0xfb, 0x12, 0x05, 0xbb, 0x4a);
DEFINE_GUID(kIID_IIt_HoloCamera,       0xb2afd154, 0x8db0, 0x5bb2, 0xad, 0x7a, 0x68, 0x4a, 0xfd, 0x47, 0x92, 0x64);
DEFINE_GUID(kIID_IItr_HoloCamera,      0x6acc8576, 0x2fea, 0x561d, 0x84, 0xdd, 0x4a, 0x1a, 0xb0, 0x5f, 0xc7, 0xed);
DEFINE_GUID(kIID_IVV_HoloCameraPose,   0x17c5dfb1, 0x6e87, 0x5a17, 0xa7, 0x91, 0xac, 0x07, 0xf8, 0xee, 0x92, 0x92);
DEFINE_GUID(kIID_IIt_HoloCameraPose,   0x92111aff, 0x8dcc, 0x538e, 0xae, 0x3d, 0x31, 0xfd, 0x25, 0x2a, 0x0a, 0xd5);
DEFINE_GUID(kIID_IItr_HoloCameraPose,  0x93e27fb4, 0x332b, 0x591e, 0xae, 0x6b, 0x61, 0x92, 0xfa, 0x0a, 0x10, 0x09);
DEFINE_GUID(kIID_IWICBitmapSource,     0x00000120, 0xa8f2, 0x4877, 0xba, 0x0a, 0xfd, 0x2b, 0x66, 0x45, 0xfb, 0x94);
DEFINE_GUID(kIID_ICoreApplication,     0x0aacf7a4, 0x5e1d, 0x49df, 0x80, 0x34, 0xfb, 0x6a, 0x68, 0xbc, 0x5e, 0xd1);
DEFINE_GUID(kIID_IFrameworkViewSource, 0xcd770614, 0x65c4, 0x426c, 0x94, 0x94, 0x34, 0xfc, 0x43, 0x55, 0x48, 0x62);
DEFINE_GUID(kIID_IFrameworkView,       0xfaab5cd0, 0x8924, 0x45ac, 0xad, 0x0f, 0xa0, 0x8f, 0xae, 0x5d, 0x03, 0x24);
DEFINE_GUID(kIID_IUriFactory,          0x44a9796f, 0x723e, 0x4fdf, 0xa2, 0x18, 0x03, 0x3e, 0x75, 0xb0, 0xc0, 0x84);
DEFINE_GUID(kIID_IPackageManager,      0x9a7d4b65, 0x5e8f, 0x4fc7, 0xa2, 0xe5, 0x7f, 0x69, 0x25, 0xcb, 0x8b, 0x53);

/* Launcher/UI GUIDs */
DEFINE_GUID(kCLSID_CActiveIMM,         0x4955dd33, 0xb159, 0x11d0, 0x8f, 0xcf, 0x00, 0xaa, 0x00, 0x6b, 0xcc, 0x59);
DEFINE_GUID(kIID_IActiveIMMApp,        0x08c0e040, 0x62d1, 0x11d1, 0x93, 0x26, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e);
DEFINE_GUID(kCLSID_ACListISF,          0x03c036f1, 0xa186, 0x11d0, 0x82, 0x4a, 0x00, 0xaa, 0x00, 0x5b, 0x43, 0x83);
DEFINE_GUID(kCLSID_NewMenu,            0xd969a300, 0xe7ff, 0x11d0, 0xa9, 0x3b, 0x00, 0xa0, 0xc9, 0x0f, 0x27, 0x19);
DEFINE_GUID(kCLSID_SearchAssistantOC,  0xb45ff030, 0x4447, 0x11d2, 0x85, 0xde, 0x00, 0xc0, 0x4f, 0xa3, 0x5c, 0x89);
DEFINE_GUID(kIID_ISearchAssistantOC,   0x72423e8f, 0x8011, 0x11d2, 0xbe, 0x79, 0x00, 0xa0, 0xc9, 0xa8, 0x3d, 0xa1);
DEFINE_GUID(kCLSID_Printers,           0x2227a280, 0x3aea, 0x1069, 0xa2, 0xde, 0x08, 0x00, 0x2b, 0x30, 0x30, 0x9d);
DEFINE_GUID(kCLSID_UIAnimManager2,     0xd25d8842, 0x8884, 0x4a4a, 0xb3, 0x21, 0x09, 0x13, 0x14, 0x37, 0x9b, 0xdd);
DEFINE_GUID(kIID_IUIAnimManager2,      0x6b6efb1c, 0x9c82, 0x489c, 0x90, 0x51, 0x21, 0x58, 0xba, 0x25, 0x24, 0xbe);

/* Web/Script GUIDs */
DEFINE_GUID(kCLSID_FileSystemObject,   0x0d43fe01, 0xf093, 0x11cf, 0x89, 0x40, 0x00, 0xa0, 0xc9, 0x05, 0x42, 0x28);
DEFINE_GUID(kCLSID_WshShell,           0x72c24dd5, 0xd70a, 0x438b, 0x8a, 0x42, 0x98, 0x42, 0x4b, 0x88, 0xaf, 0xb8);
DEFINE_GUID(kCLSID_ScriptControl,      0x0e59f1d5, 0x1fbe, 0x11d0, 0x8f, 0xf2, 0x00, 0xa0, 0xd1, 0x00, 0x38, 0xbc);
DEFINE_GUID(kCLSID_SAXAttributes,      0x4dd441ad, 0x526d, 0x4a77, 0x9f, 0x1b, 0x98, 0x41, 0xed, 0x80, 0x2f, 0xb0);
DEFINE_GUID(kCLSID_MXXMLWriter,        0xfc220ad8, 0xa72a, 0x4ee8, 0x92, 0x6e, 0x0b, 0x7a, 0xd1, 0x52, 0xa0, 0x20);
DEFINE_GUID(kCLSID_MXNamespaceMgr,     0x88d969d5, 0xf192, 0x11d4, 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5);
DEFINE_GUID(kIID_IVBMXNamespaceMgr,    0xc90352f5, 0x643c, 0x4fbc, 0xbb, 0x23, 0xe9, 0x96, 0xeb, 0x2d, 0x51, 0xfd);
DEFINE_GUID(kCLSID_SAXXMLReader,       0x079aa557, 0x4a18, 0x424a, 0x8e, 0xee, 0xe3, 0x9f, 0x0a, 0x8d, 0x41, 0xb9);
DEFINE_GUID(kIID_IMXReaderControl,     0x808f4e35, 0x8d5a, 0x4fbe, 0x84, 0x66, 0x33, 0xa4, 0x12, 0x79, 0xed, 0x30);
DEFINE_GUID(kCLSID_GenScriptletTLib,   0x06290bd5, 0x48aa, 0x11d2, 0x84, 0x32, 0x00, 0x60, 0x08, 0xc3, 0xfb, 0xfc);
DEFINE_GUID(kDIID_DScriptCtrlSource,   0x8b167d60, 0x8605, 0x11d0, 0xab, 0xcb, 0x00, 0xa0, 0xc9, 0x0f, 0xff, 0xc0);
DEFINE_GUID(kIID_IDispatch,            0x00020400, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEFINE_GUID(kIID_ITypeComp,            0x00020403, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

static const GUID kNullGuid = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };

/* ---- Dynamic helper for IDispatch calls ---- */
static HRESULT disp_call(IDispatch *disp, const WCHAR *name, WORD flags, UINT cArgs, VARIANT *args_fwd, VARIANT *res)
{
    WCHAR *wn = (WCHAR *)name;
    DISPID id = -1;
    HRESULT hr = IDispatch_GetIDsOfNames(disp, &kNullGuid, &wn, 1, 0, &id);
    if (FAILED(hr)) return hr;
    VARIANT rev[8];
    DISPID put_id = DISPID_PROPERTYPUT;
    DISPPARAMS dp = { 0 };
    if (cArgs > 0) {
        for (UINT i = 0; i < cArgs; i++) rev[i] = args_fwd[cArgs - 1 - i];
        dp.rgvarg = rev;
        dp.cArgs = cArgs;
        if (flags & DISPATCH_PROPERTYPUT) {
            dp.cNamedArgs = 1;
            dp.rgdispidNamedArgs = &put_id;
        }
    }
    if (res) VariantInit(res);
    return IDispatch_Invoke(disp, id, &kNullGuid, 0, flags, &dp, res, NULL, NULL);
}

/* ---- 1. MF Ext & MF Video Classes ---- */
static int g_split_count = 0;
static HRESULT WINAPI split_cb(IMFSample *s, void *ctx)
{
    int *p = (int *)ctx;
    DWORD bc = 0;
    if (s && SUCCEEDED(IMFSample_GetBufferCount(s, &bc)) && bc == 1) (*p)++;
    g_split_count++;
    return S_OK;
}

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetAction)(void *, DWORD *);
    HRESULT (WINAPI *SetPolicy)(void *, void **, DWORD, BYTE **, DWORD *);
} OTA_Vtbl;
typedef struct { const OTA_Vtbl *vtbl; } OTA_Obj;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetProcedureAddress)(void *, const char *, void **);
} SignedLib_Vtbl;
typedef struct { const SignedLib_Vtbl *vtbl; } SignedLib_Obj;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetData)(void *, UINT32 *, BYTE **);
    HRESULT (WINAPI *GetSize)(void *, UINT32 *);
    HRESULT (WINAPI *Setup)(void *, UINT32, UINT32, const BYTE *, UINT32 *, BYTE **);
} SysId_Vtbl;
typedef struct { const SysId_Vtbl *vtbl; } SysId_Obj;

static void test_mf_ext_and_video(void)
{
    HRESULT hr = MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET);
    CHECK(SUCCEEDED(hr), "MFStartup: %08lx", (unsigned long)hr);

    HMODULE hmfplat = LoadLibraryW(L"mfplat.dll");
    HMODULE hmf = LoadLibraryW(L"mf.dll");
    HMODULE hevr = LoadLibraryW(L"evr.dll");
    CHECK(hmfplat && hmf && hevr, "LoadLibrary MF DLLs");

    /* MFCallStackTracingTakeSnapshot */
    typedef HRESULT (WINAPI *fn_snap_t)(void **);
    typedef HRESULT (WINAPI *fn_snap_op_t)(void *);
    fn_snap_t pTakeSnap = (fn_snap_t)GetProcAddress(hmfplat, "MFCallStackTracingTakeSnapshot");
    fn_snap_op_t pClearSnap = (fn_snap_op_t)GetProcAddress(hmfplat, "MFCallStackTracingClearSnapshot");
    CHECK(pTakeSnap != NULL, "MFCallStackTracingTakeSnapshot export");
    if (pTakeSnap) {
        void *snap = NULL;
        CHECK(pTakeSnap(NULL) == E_POINTER, "TakeSnapshot(NULL)==E_POINTER");
        hr = pTakeSnap(&snap);
        CHECK(hr == S_OK && snap != NULL, "TakeSnapshot ok hr=%08lx", (unsigned long)hr);
        if (snap) {
            if (pClearSnap) CHECK(pClearSnap(snap) == S_OK, "ClearSnapshot ok");
            IUnknown_Release((IUnknown *)snap);
        }
    }

    /* MFCreate2DMediaBufferOn1DMediaBuffer */
    typedef HRESULT (WINAPI *fn_2don1d_t)(IMFMediaBuffer *, DWORD, DWORD, DWORD, DWORD, BOOL, IMFMediaBuffer **);
    fn_2don1d_t p2dOn1d = (fn_2don1d_t)GetProcAddress(hmfplat, "MFCreate2DMediaBufferOn1DMediaBuffer");
    CHECK(p2dOn1d != NULL, "MFCreate2DMediaBufferOn1DMediaBuffer export");
    if (p2dOn1d) {
        IMFMediaBuffer *b1d = NULL, *b2d = NULL;
        CHECK(p2dOn1d(NULL, 0, 4, 4, 21, FALSE, &b2d) == E_POINTER, "2dOn1d(NULL)==E_POINTER");
        CHECK(SUCCEEDED(MFCreateMemoryBuffer(128, &b1d)), "MFCreateMemoryBuffer(128)");
        if (b1d) {
            /* Too small offset */
            CHECK(p2dOn1d(b1d, 100, 4, 4, 21, FALSE, &b2d) == MF_E_BUFFERTOOSMALL, "2dOn1d overflow -> BUFFERTOOSMALL");
            /* Valid 4x4 ARGB32 (64 bytes) at offset 16, bottom-up */
            hr = p2dOn1d(b1d, 16, 4, 4, 21, TRUE, &b2d);
            CHECK(hr == S_OK && b2d != NULL, "2dOn1d valid hr=%08lx", (unsigned long)hr);
            if (b2d) {
                IMF2DBuffer *i2d = NULL;
                hr = IMFMediaBuffer_QueryInterface(b2d, &IID_IMF2DBuffer, (void **)&i2d);
                CHECK(hr == S_OK && i2d != NULL, "2dOn1d QI IMF2DBuffer");
                if (i2d) {
                    DWORD clen = 0;
                    CHECK(IMF2DBuffer_GetContiguousLength(i2d, &clen) == S_OK && clen == 64, "2dOn1d len==64 got %lu", (unsigned long)clen);
                    BYTE *s0 = NULL;
                    LONG pitch = 0;
                    hr = IMF2DBuffer_Lock2D(i2d, &s0, &pitch);
                    CHECK(hr == S_OK && s0 != NULL && pitch == -16, "2dOn1d Lock2D bottom-up pitch=%ld", (long)pitch);
                    if (SUCCEEDED(hr)) {
                        s0[0] = 0xAB;
                        IMF2DBuffer_Unlock2D(i2d);
                    }
                    BYTE dst[64] = { 0 };
                    CHECK(IMF2DBuffer_ContiguousCopyTo(i2d, dst, 64) == S_OK && dst[48] == 0xAB, "2dOn1d ContiguousCopyTo");
                    IMF2DBuffer_Release(i2d);
                }
                IMFMediaBuffer_Release(b2d);
            }
            IMFMediaBuffer_Release(b1d);
        }
    }

    /* MFCreatePropertiesFromMediaType & MFCreateMediaTypeFromProperties */
    typedef HRESULT (WINAPI *fn_props_from_mt_t)(IMFMediaType *, REFIID, void **);
    typedef HRESULT (WINAPI *fn_mt_from_props_t)(IUnknown *, IMFMediaType **);
    fn_props_from_mt_t pPropsFromMt = (fn_props_from_mt_t)GetProcAddress(hmfplat, "MFCreatePropertiesFromMediaType");
    fn_mt_from_props_t pMtFromProps = (fn_mt_from_props_t)GetProcAddress(hmfplat, "MFCreateMediaTypeFromProperties");
    if (pPropsFromMt && pMtFromProps) {
        IMFMediaType *mt = NULL, *mt2 = NULL;
        IPropertyStore *ps = NULL;
        CHECK(pPropsFromMt(NULL, &IID_IPropertyStore, (void **)&ps) == E_POINTER, "PropsFromMt(NULL)==E_POINTER");
        CHECK(SUCCEEDED(MFCreateMediaType(&mt)), "MFCreateMediaType");
        if (mt) {
            IMFMediaType_SetUINT32(mt, &kTestAttrKey, 0x12345678u);
            hr = pPropsFromMt(mt, &IID_IPropertyStore, (void **)&ps);
            CHECK(hr == S_OK && ps != NULL, "PropsFromMt hr=%08lx", (unsigned long)hr);
            if (ps) {
                DWORD cnt = 0;
                CHECK(IPropertyStore_GetCount(ps, &cnt) == S_OK && cnt >= 1, "PropsFromMt count=%lu", (unsigned long)cnt);
                hr = pMtFromProps((IUnknown *)ps, &mt2);
                CHECK(hr == S_OK && mt2 != NULL, "MtFromProps hr=%08lx", (unsigned long)hr);
                if (mt2) {
                    UINT32 val = 0;
                    CHECK(IMFMediaType_GetUINT32(mt2, &kTestAttrKey, &val) == S_OK && val == 0x12345678u, "MT->Props->MT roundtrip");
                    IMFMediaType_Release(mt2);
                }
                IPropertyStore_Release(ps);
            }
            IMFMediaType_Release(mt);
        }
    }

    /* MFCreateFileFromHandle + MFCreateReusableByteStream */
    typedef HRESULT (WINAPI *fn_file_handle_t)(DWORD, DWORD, DWORD, HANDLE, void *, IMFByteStream **);
    typedef HRESULT (WINAPI *fn_reusable_t)(IMFByteStream *, IMFByteStream **);
    fn_file_handle_t pFileFromHandle = (fn_file_handle_t)GetProcAddress(hmfplat, "MFCreateFileFromHandle");
    fn_reusable_t pReusable = (fn_reusable_t)GetProcAddress(hmfplat, "MFCreateReusableByteStream");
    if (pFileFromHandle && pReusable) {
        IMFByteStream *hbs = NULL, *rbs = NULL;
        CHECK(pFileFromHandle(1, 0, 0, INVALID_HANDLE_VALUE, NULL, &hbs) == E_INVALIDARG, "FileFromHandle(INVALID)==E_INVALIDARG");
        CHECK(pReusable(NULL, &rbs) == E_POINTER, "Reusable(NULL)==E_POINTER");
        WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        GetTempFileNameW(tmpdir, L"mfw", 0, tmpfile);
        HANDLE hf = CreateFileW(tmpfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp");
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, "TITANIA_MF", 10, &wr, NULL);
            SetFilePointer(hf, 0, NULL, FILE_BEGIN);
            hr = pFileFromHandle(3 /* READWRITE */, 0, 0, hf, NULL, &hbs);
            CloseHandle(hf);
            CHECK(hr == S_OK && hbs != NULL, "MFCreateFileFromHandle hr=%08lx", (unsigned long)hr);
            if (hbs) {
                QWORD len = 0;
                CHECK(IMFByteStream_GetLength(hbs, &len) == S_OK && len == 10, "HandleBS len==10 got %llu", (unsigned long long)len);
                hr = pReusable(hbs, &rbs);
                CHECK(hr == S_OK && rbs != NULL, "MFCreateReusableByteStream hr=%08lx", (unsigned long)hr);
                if (rbs) {
                    BYTE buf[16] = { 0 };
                    ULONG got = 0;
                    CHECK(IMFByteStream_Read(rbs, buf, 7, &got) == S_OK && got == 7 && memcmp(buf, "TITANIA", 7) == 0, "ReusableBS read 1");
                    CHECK(IMFByteStream_Close(rbs) == S_OK, "ReusableBS Close resets");
                    memset(buf, 0, sizeof(buf));
                    got = 0;
                    CHECK(IMFByteStream_Read(rbs, buf, 10, &got) == S_OK && got == 10 && memcmp(buf, "TITANIA_MF", 10) == 0, "ReusableBS read after Close");
                    IMFByteStream_Release(rbs);
                }
                IMFByteStream_Close(hbs);
                IMFByteStream_Release(hbs);
            }
            DeleteFileW(tmpfile);
        }
    }

    /* MFCombineSamples & MFSplitSample */
    typedef HRESULT (WINAPI *fn_combine_t)(IMFSample *, IMFSample *, DWORD, DWORD *);
    typedef HRESULT (WINAPI *fn_split_t)(IMFSample *, HRESULT (WINAPI *)(IMFSample *, void *), DWORD, void *);
    fn_combine_t pCombine = (fn_combine_t)GetProcAddress(hmfplat, "MFCombineSamples");
    fn_split_t pSplit = (fn_split_t)GetProcAddress(hmfplat, "MFSplitSample");
    if (pCombine && pSplit) {
        IMFSample *s1 = NULL, *s2 = NULL;
        IMFMediaBuffer *b1 = NULL, *b2 = NULL;
        CHECK(pCombine(NULL, NULL, 0, NULL) == E_POINTER, "Combine(NULL)==E_POINTER");
        CHECK(pSplit(NULL, split_cb, 0, NULL) == E_POINTER, "Split(NULL)==E_POINTER");
        if (SUCCEEDED(MFCreateSample(&s1)) && SUCCEEDED(MFCreateSample(&s2)) &&
            SUCCEEDED(MFCreateMemoryBuffer(16, &b1)) && SUCCEEDED(MFCreateMemoryBuffer(16, &b2))) {
            IMFSample_AddBuffer(s1, b1);
            IMFSample_SetSampleDuration(s1, 1000);
            IMFSample_AddBuffer(s2, b2);
            IMFSample_SetSampleDuration(s2, 2500);
            DWORD out_flags = 0;
            CHECK(pCombine(s1, s2, 0, &out_flags) == S_OK && out_flags == 1, "MFCombineSamples ok");
            DWORD bc = 0; LONGLONG dur = 0;
            CHECK(IMFSample_GetBufferCount(s1, &bc) == S_OK && bc == 2, "Combined count==2");
            CHECK(IMFSample_GetSampleDuration(s1, &dur) == S_OK && dur == 3500, "Combined dur==3500");
            int valid_cb = 0;
            g_split_count = 0;
            CHECK(pSplit(s1, split_cb, 0, &valid_cb) == S_OK && valid_cb == 2 && g_split_count == 2, "MFSplitSample 2 callbacks");
        }
        if (b1) IMFMediaBuffer_Release(b1);
        if (b2) IMFMediaBuffer_Release(b2);
        if (s1) IMFSample_Release(s1);
        if (s2) IMFSample_Release(s2);
    }

    /* MFCreateMediaExtensionActivateNoInit, MFCreateByteStreamHandlerInprocActivate, MFCreateTelemetrySession */
    typedef HRESULT (WINAPI *fn_ext_noinit_t)(const WCHAR *, IMFActivate **);
    typedef HRESULT (WINAPI *fn_inproc_act_t)(IMFActivate **);
    fn_ext_noinit_t pExtNoInit = (fn_ext_noinit_t)GetProcAddress(hmfplat, "MFCreateMediaExtensionActivateNoInit");
    fn_inproc_act_t pBshInproc = (fn_inproc_act_t)GetProcAddress(hmfplat, "MFCreateByteStreamHandlerInprocActivate");
    if (pExtNoInit) {
        IMFActivate *act = NULL;
        CHECK(pExtNoInit(L"", &act) == E_INVALIDARG, "ExtNoInit empty -> E_INVALIDARG");
        CHECK(pExtNoInit(L"Windows.Foundation.PropertySet", &act) == S_OK && act != NULL, "ExtNoInit ok");
        if (act) IMFActivate_Release(act);
    }
    if (pBshInproc) {
        IMFActivate *act = NULL;
        CHECK(pBshInproc(NULL) == E_POINTER, "BshInproc(NULL)==E_POINTER");
        CHECK(pBshInproc(&act) == S_OK && act != NULL, "BshInproc ok");
        if (act) IMFActivate_Release(act);
    }

    /* MFGetLocalId, MFGetSystemId, MFLoadSignedLibrary, MFCreateSoundEventSchemePlugin, MFRR_CreateActivate */
    typedef HRESULT (WINAPI *fn_local_id_t)(const BYTE *, DWORD, WCHAR **);
    typedef HRESULT (WINAPI *fn_sys_id_t)(void **);
    typedef HRESULT (WINAPI *fn_signed_lib_t)(const WCHAR *, void **);
    typedef HRESULT (WINAPI *fn_sound_ev_t)(const GUID *, void **);
    typedef HRESULT (WINAPI *fn_rr_act_t)(const WCHAR *, IMFActivate **);
    fn_local_id_t pLocalId = (fn_local_id_t)GetProcAddress(hmf, "MFGetLocalId");
    fn_sys_id_t pSysId = (fn_sys_id_t)GetProcAddress(hmf, "MFGetSystemId");
    fn_signed_lib_t pSignedLib = (fn_signed_lib_t)GetProcAddress(hmf, "MFLoadSignedLibrary");
    fn_sound_ev_t pSoundEv = (fn_sound_ev_t)GetProcAddress(hmf, "MFCreateSoundEventSchemePlugin");
    fn_rr_act_t pRrAct = (fn_rr_act_t)GetProcAddress(hmf, "MFRR_CreateActivate");

    if (pLocalId) {
        WCHAR *id1 = NULL, *id2 = NULL;
        const BYTE ver[4] = { 1, 2, 3, 4 };
        CHECK(pLocalId(ver, 4, NULL) == E_POINTER, "MFGetLocalId(NULL)==E_POINTER");
        CHECK(pLocalId(ver, 4, &id1) == S_OK && id1 && wcslen(id1) == 32, "MFGetLocalId 32 hex chars");
        CHECK(pLocalId(ver, 4, &id2) == S_OK && id2 && wcscmp(id1, id2) == 0, "MFGetLocalId deterministic");
        if (id1) CoTaskMemFree(id1);
        if (id2) CoTaskMemFree(id2);
    }
    if (pSysId) {
        SysId_Obj *sid = NULL;
        CHECK(pSysId(NULL) == E_POINTER, "MFGetSystemId(NULL)==E_POINTER");
        CHECK(pSysId((void **)&sid) == S_OK && sid != NULL, "MFGetSystemId ok");
        if (sid) {
            UINT32 sz = 0; BYTE *data = NULL;
            CHECK(sid->vtbl->GetSize(sid, &sz) == S_OK && sz == 16, "IMFSystemId::GetSize==16");
            CHECK(sid->vtbl->GetData(sid, &sz, &data) == S_OK && sz == 16 && data != NULL, "IMFSystemId::GetData");
            if (data) CoTaskMemFree(data);
            CHECK(sid->vtbl->Setup(sid, 0, 0, NULL, NULL, NULL) == S_OK, "IMFSystemId::Setup");
            sid->vtbl->Release(sid);
        }
    }
    if (pSignedLib) {
        SignedLib_Obj *lib = NULL;
        CHECK(pSignedLib(NULL, (void **)&lib) == E_POINTER, "MFLoadSignedLibrary(NULL)==E_POINTER");
        hr = pSignedLib(L"kernel32.dll", (void **)&lib);
        CHECK(hr == S_OK && lib != NULL, "MFLoadSignedLibrary(kernel32) hr=%08lx", (unsigned long)hr);
        if (lib) {
            void *addr = NULL;
            CHECK(lib->vtbl->GetProcedureAddress(lib, "GetTickCount", &addr) == S_OK && addr != NULL, "GetProcedureAddress(GetTickCount)");
            CHECK(FAILED(lib->vtbl->GetProcedureAddress(lib, "NoSuchProcXYZ_999", &addr)), "GetProcedureAddress bogus fails");
            lib->vtbl->Release(lib);
        }
    }
    if (pSoundEv) {
        void *sh = NULL;
        CHECK(pSoundEv(&kIID_IMFSchemeHandler, &sh) == S_OK && sh != NULL, "MFCreateSoundEventSchemePlugin ok");
        if (sh) IUnknown_Release((IUnknown *)sh);
    }
    if (pRrAct) {
        IMFActivate *act = NULL;
        CHECK(pRrAct(L"file:///C:/test.mp4", &act) == S_OK && act != NULL, "MFRR_CreateActivate ok");
        if (act) IMFActivate_Release(act);
    }

    /* mf_video_classes.cpp: H264EncoderMFT::GetInputStreamAttributes + evr!MFCreateVideoOTA */
    IMFTransform *mft = NULL;
    hr = CoCreateInstance(&kCLSID_CMSH264EncoderMFT, NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
    CHECK(hr == S_OK && mft != NULL, "CoCreate CMSH264EncoderMFT");
    if (mft) {
        IMFAttributes *in_attrs = NULL;
        CHECK(IMFTransform_GetInputStreamAttributes(mft, 0, &in_attrs) == S_OK && in_attrs != NULL, "H264 GetInputStreamAttributes(0) S_OK");
        if (in_attrs) IMFAttributes_Release(in_attrs);
        CHECK(IMFTransform_GetInputStreamAttributes(mft, 1, &in_attrs) == MF_E_INVALIDSTREAMNUMBER, "H264 GetInputStreamAttributes(1) INVALIDSTREAM");
        CHECK(IMFTransform_GetInputStreamAttributes(mft, 0, NULL) == E_POINTER, "H264 GetInputStreamAttributes NULL");
        IMFTransform_Release(mft);
    }
    typedef HRESULT (WINAPI *fn_ota_t)(const GUID *, void **);
    fn_ota_t pVideoOTA = (fn_ota_t)GetProcAddress(hevr, "MFCreateVideoOTA");
    CHECK(pVideoOTA != NULL, "evr!MFCreateVideoOTA export");
    if (pVideoOTA) {
        OTA_Obj *ota = NULL;
        CHECK(pVideoOTA(&kIID_IMFOutputTrustAuth, NULL) == E_POINTER, "MFCreateVideoOTA(NULL)==E_POINTER");
        hr = pVideoOTA(&kIID_IMFOutputTrustAuth, (void **)&ota);
        CHECK(hr == S_OK && ota != NULL, "MFCreateVideoOTA ok hr=%08lx", (unsigned long)hr);
        if (ota) {
            DWORD action = 0;
            CHECK(ota->vtbl->GetAction(ota, &action) == S_OK && action == 1, "VideoOTA GetAction==PEACTION_PLAY");
            CHECK(ota->vtbl->SetPolicy(ota, NULL, 0, NULL, NULL) == S_OK, "VideoOTA SetPolicy S_OK");
            ota->vtbl->Release(ota);
        }
    }

    MFShutdown();
}

/* ---- 2. WinRT (HolographicSpace::CreateNextFrame, PackageManager::AddPackageAsync, Static factory E_POINTER) ---- */
typedef void *HSTRING_;
typedef HRESULT (WINAPI *fn_ro_act_t)(HSTRING_, void **);
typedef HRESULT (WINAPI *fn_ro_gaf_t)(HSTRING_, REFIID, void **);
typedef HRESULT (WINAPI *fn_wcs_t)(const WCHAR *, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *fn_wds_t)(HSTRING_);

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *ActivateInstance)(void *, void **);
} ActFactory_Vtbl;
typedef struct { const ActFactory_Vtbl *vtbl; } ActFactory_Obj;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *CreateForWindow)(void *, HWND, REFIID, void **);
} HoloInterop_Vtbl;
typedef struct { const HoloInterop_Vtbl *vtbl; } HoloInterop_Obj;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_PrimaryAdapterId)(void *, UINT64 *);
    HRESULT (WINAPI *SetDirect3D11Device)(void *, void *);
    HRESULT (WINAPI *add_CameraAdded)(void *, void *, INT64 *);
    HRESULT (WINAPI *remove_CameraAdded)(void *, INT64);
    HRESULT (WINAPI *add_CameraRemoved)(void *, void *, INT64 *);
    HRESULT (WINAPI *remove_CameraRemoved)(void *, INT64);
    HRESULT (WINAPI *CreateNextFrame)(void *, void **);
} HoloSpace_Vtbl;
typedef struct { const HoloSpace_Vtbl *vtbl; } HoloSpace_Obj;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_AddedCameras)(void *, void **);
    HRESULT (WINAPI *get_RemovedCameras)(void *, void **);
    HRESULT (WINAPI *GetRenderingParameters)(void *, void *, void **);
    HRESULT (WINAPI *get_Duration)(void *, INT64 *);
    HRESULT (WINAPI *get_CurrentPrediction)(void *, void **);
    HRESULT (WINAPI *UpdateCurrentPrediction)(void *);
    HRESULT (WINAPI *PresentUsingCurrentPrediction)(void *, INT32 *);
    HRESULT (WINAPI *PresentUsingCurrentPredictionWithBehavior)(void *, INT32, INT32 *);
    HRESULT (WINAPI *WaitForFrameToFinish)(void *);
} HoloFrame_Vtbl;
typedef struct { const HoloFrame_Vtbl *vtbl; } HoloFrame_Obj;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *CreateUri)(void *, HSTRING_, void **);
} UriFactory_Vtbl;
typedef struct { const UriFactory_Vtbl *vtbl; } UriFactory_Obj;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *AddPackageAsync)(void *, void *, void *, UINT32, void **);
} PkgMgr_Vtbl;
typedef struct { const PkgMgr_Vtbl *vtbl; } PkgMgr_Obj;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_Id)(void *, UINT32 *);
    HRESULT (WINAPI *get_Status)(void *, INT32 *);
    HRESULT (WINAPI *get_ErrorCode)(void *, HRESULT *);
} AsyncInfo_Vtbl;
typedef struct { const AsyncInfo_Vtbl *vtbl; } AsyncInfo_Obj;

static void test_winrt_ext(void)
{
    HMODULE hcb = LoadLibraryW(L"combase.dll");
    CHECK(hcb != NULL, "LoadLibrary combase");
    if (!hcb) return;
    fn_ro_gaf_t pGaf = (fn_ro_gaf_t)GetProcAddress(hcb, "RoGetActivationFactory");
    fn_ro_act_t pAct = (fn_ro_act_t)GetProcAddress(hcb, "RoActivateInstance");
    fn_wcs_t pWcs = (fn_wcs_t)GetProcAddress(hcb, "WindowsCreateString");
    fn_wds_t pWds = (fn_wds_t)GetProcAddress(hcb, "WindowsDeleteString");
    CHECK(pGaf && pAct && pWcs && pWds, "combase WinRT exports");
    if (!pGaf || !pAct || !pWcs || !pWds) return;

    /* Uri factory ActivateInstance(NULL)==E_POINTER, ActivateInstance(&out)==E_NOTIMPL */
    HSTRING_ hs = NULL;
    pWcs(L"Windows.Foundation.Uri", 22, &hs);
    ActFactory_Obj *af = NULL;
    HRESULT hr = pGaf(hs, &kIID_IActivationFactory, (void **)&af);
    CHECK(hr == S_OK && af != NULL, "RoGetActivationFactory(Uri)");
    if (af) {
        void *inst = (void *)0x1;
        CHECK(af->vtbl->ActivateInstance(af, NULL) == E_POINTER, "UriFactory::ActivateInstance(NULL)==E_POINTER");
        CHECK(af->vtbl->ActivateInstance(af, &inst) == E_NOTIMPL && inst == NULL, "UriFactory::ActivateInstance==E_NOTIMPL");
        af->vtbl->Release(af);
    }

    /* PackageManager::AddPackageAsync with non-existent file URI -> async error ERROR_FILE_NOT_FOUND (not E_NOTIMPL) */
    UriFactory_Obj *uf = NULL;
    hr = pGaf(hs, &kIID_IUriFactory, (void **)&uf);
    pWds(hs);
    if (SUCCEEDED(hr) && uf) {
        HSTRING_ hs_url = NULL;
        pWcs(L"file:///C:/no_such_pkg_1440/AppxManifest.xml", 42, &hs_url);
        void *uri_obj = NULL;
        if (SUCCEEDED(uf->vtbl->CreateUri(uf, hs_url, &uri_obj)) && uri_obj) {
            HSTRING_ hs_pm = NULL;
            pWcs(L"Windows.Management.Deployment.PackageManager", 44, &hs_pm);
            PkgMgr_Obj *pm = NULL;
            if (SUCCEEDED(pAct(hs_pm, (void **)&pm)) && pm) {
                void **op = NULL;
                hr = pm->vtbl->AddPackageAsync(pm, uri_obj, NULL, 0, (void **)&op);
                CHECK(hr == S_OK && op != NULL, "AddPackageAsync returns op hr=%08lx", (unsigned long)hr);
                if (op) {
                    void **op_vt = (void **)*op;
                    typedef HRESULT (WINAPI *fn_get_res_t)(void *, void ***);
                    typedef HRESULT (WINAPI *fn_get_ext_t)(void *, HRESULT *);
                    void **dr = NULL;
                    hr = ((fn_get_res_t)op_vt[10])(op, &dr);
                    CHECK(hr == S_OK && dr != NULL, "AddPackageAsync GetResults hr=%08lx", (unsigned long)hr);
                    if (dr) {
                        void **dr_vt = (void **)*dr;
                        HRESULT ext_hr = S_OK;
                        CHECK(((fn_get_ext_t)dr_vt[8])(dr, &ext_hr) == S_OK && ext_hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND),
                              "AddPackageAsync ExtendedErrorCode==FILE_NOT_FOUND got %08lx", (unsigned long)ext_hr);
                        IUnknown_Release((IUnknown *)dr);
                    }
                    IUnknown_Release((IUnknown *)op);
                }
                CHECK(pm->vtbl->AddPackageAsync(pm, NULL, NULL, 0, (void **)&op) == E_INVALIDARG, "AddPackageAsync(NULL)==E_INVALIDARG");
                pm->vtbl->Release(pm);
            }
            pWds(hs_pm);
            IUnknown_Release((IUnknown *)uri_obj);
        }
        pWds(hs_url);
        uf->vtbl->Release(uf);
    }

    /* HolographicSpace::CreateNextFrame */
    HSTRING_ hs_holo = NULL;
    pWcs(L"Windows.Graphics.Holographic.HolographicSpace", 45, &hs_holo);
    HoloInterop_Obj *hi = NULL;
    hr = pGaf(hs_holo, &kIID_IHolographicSpaceInterop, (void **)&hi);
    pWds(hs_holo);
    CHECK(hr == S_OK && hi != NULL, "RoGetActivationFactory(HolographicSpaceInterop)");
    if (hi) {
        HWND hwnd = CreateWindowExW(0, L"STATIC", L"holo", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
        CHECK(hwnd != NULL, "CreateWindow hidden for Holo");
        if (hwnd) {
            HoloSpace_Obj *space = NULL;
            hr = hi->vtbl->CreateForWindow(hi, hwnd, &kIID_IHolographicSpace, (void **)&space);
            CHECK(hr == S_OK && space != NULL, "Holo CreateForWindow hr=%08lx", (unsigned long)hr);
            if (space) {
                HoloFrame_Obj *frame = NULL;
                CHECK(space->vtbl->CreateNextFrame(space, NULL) == E_POINTER, "CreateNextFrame(NULL)==E_POINTER");
                hr = space->vtbl->CreateNextFrame(space, (void **)&frame);
                CHECK(hr == S_OK && frame != NULL, "CreateNextFrame ok hr=%08lx", (unsigned long)hr);
                if (frame) {
                    INT64 dur = 0;
                    INT32 pres = -1;
                    void *pred = NULL, *added = NULL;
                    CHECK(frame->vtbl->get_Duration(frame, &dur) == S_OK && dur == 166667, "HoloFrame duration");
                    CHECK(frame->vtbl->get_AddedCameras(frame, &added) == S_OK && added != NULL, "HoloFrame AddedCameras");
                    if (added) {
                        void *vv = NULL, *it = NULL, *itr = NULL, *first_obj = NULL;
                        CHECK(IUnknown_QueryInterface((IUnknown *)added, &kIID_IVV_HoloCamera, &vv) == S_OK && vv != NULL, "AddedCameras QI IVectorView<HoloCamera>");
                        if (vv) IUnknown_Release((IUnknown *)vv);
                        CHECK(IUnknown_QueryInterface((IUnknown *)added, &kIID_IIt_HoloCamera, &it) == S_OK && it != NULL, "AddedCameras QI IIterable<HoloCamera>");
                        if (it) {
                            typedef HRESULT (WINAPI *fn_first_t)(void *, void **);
                            void **it_vt = (void **)*(void **)it;
                            if (SUCCEEDED(((fn_first_t)it_vt[6])(it, &first_obj)) && first_obj) {
                                CHECK(IUnknown_QueryInterface((IUnknown *)first_obj, &kIID_IItr_HoloCamera, &itr) == S_OK && itr != NULL, "AddedCameras First QI IIterator<HoloCamera>");
                                if (itr) IUnknown_Release((IUnknown *)itr);
                                IUnknown_Release((IUnknown *)first_obj);
                            }
                            IUnknown_Release((IUnknown *)it);
                        }
                        IUnknown_Release((IUnknown *)added);
                    }
                    CHECK(frame->vtbl->get_CurrentPrediction(frame, &pred) == S_OK && pred != NULL, "HoloFrame Prediction");
                    if (pred) {
                        typedef HRESULT (WINAPI *fn_poses_t)(void *, void **);
                        void **pr_vt = (void **)*(void **)pred;
                        void *poses = NULL;
                        if (SUCCEEDED(((fn_poses_t)pr_vt[6])(pred, &poses)) && poses) {
                            void *vv = NULL, *it = NULL, *itr = NULL, *first_obj = NULL;
                            CHECK(IUnknown_QueryInterface((IUnknown *)poses, &kIID_IVV_HoloCameraPose, &vv) == S_OK && vv != NULL, "CameraPoses QI IVectorView<HoloCameraPose>");
                            if (vv) IUnknown_Release((IUnknown *)vv);
                            CHECK(IUnknown_QueryInterface((IUnknown *)poses, &kIID_IIt_HoloCameraPose, &it) == S_OK && it != NULL, "CameraPoses QI IIterable<HoloCameraPose>");
                            if (it) {
                                typedef HRESULT (WINAPI *fn_first_t)(void *, void **);
                                void **it_vt = (void **)*(void **)it;
                                if (SUCCEEDED(((fn_first_t)it_vt[6])(it, &first_obj)) && first_obj) {
                                    CHECK(IUnknown_QueryInterface((IUnknown *)first_obj, &kIID_IItr_HoloCameraPose, &itr) == S_OK && itr != NULL, "CameraPoses First QI IIterator<HoloCameraPose>");
                                    if (itr) IUnknown_Release((IUnknown *)itr);
                                    IUnknown_Release((IUnknown *)first_obj);
                                }
                                IUnknown_Release((IUnknown *)it);
                            }
                            IUnknown_Release((IUnknown *)poses);
                        }
                        IUnknown_Release((IUnknown *)pred);
                    }
                    CHECK(frame->vtbl->PresentUsingCurrentPrediction(frame, &pres) == S_OK && pres == 0, "HoloFrame Present==0");
                    CHECK(frame->vtbl->WaitForFrameToFinish(frame) == S_OK, "HoloFrame WaitForFrameToFinish");
                    frame->vtbl->Release(frame);
                }
                space->vtbl->Release(space);
            }
            DestroyWindow(hwnd);
        }
        hi->vtbl->Release(hi);
    }
}

/* ---- 3. Launcher / UI Classes ---- */
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Clone)(void *, void **);
    HRESULT (WINAPI *Next)(void *, ULONG, void *, ULONG *);
    HRESULT (WINAPI *Reset)(void *);
    HRESULT (WINAPI *Skip)(void *, ULONG);
} DimmEnum_Vtbl;
typedef struct { const DimmEnum_Vtbl *vtbl; } DimmEnum_Obj;

typedef struct {
    WCHAR *lpReading;
    WCHAR *lpWord;
} REGWORDW_;

/* Minimal mock IFrameworkView + IFrameworkViewSource for CoreApplication::Run */
static int g_fv_seq = 0;
typedef struct MockFV { void *vtbl; LONG refs; } MockFV;
typedef struct MockFVS { void *vtbl; LONG refs; } MockFVS;

static HRESULT WINAPI mfv_qi(MockFV *s, REFIID r, void **o) {
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IFrameworkView)) { s->refs++; *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mfv_ar(MockFV *s) { return ++s->refs; }
static ULONG WINAPI mfv_rl(MockFV *s) { LONG r = --s->refs; if (!r) HeapFree(GetProcessHeap(), 0, s); return r; }
static HRESULT WINAPI mfv_gi(MockFV *s, ULONG *c, GUID **g) { (void)s; if (c) *c = 0; if (g) *g = NULL; return S_OK; }
static HRESULT WINAPI mfv_gn(MockFV *s, HSTRING_ *n) { (void)s; if (n) *n = NULL; return S_OK; }
static HRESULT WINAPI mfv_gt(MockFV *s, int *t) { (void)s; if (t) *t = 0; return S_OK; }
static HRESULT WINAPI mfv_init(MockFV *s, void *v) { (void)s; if (v) g_fv_seq |= 1; return S_OK; }
static HRESULT WINAPI mfv_win(MockFV *s, void *w) { (void)s; (void)w; g_fv_seq |= 2; return S_OK; }
static HRESULT WINAPI mfv_load(MockFV *s, HSTRING_ e) { (void)s; (void)e; g_fv_seq |= 4; return S_OK; }
static HRESULT WINAPI mfv_run(MockFV *s) { (void)s; g_fv_seq |= 8; return S_OK; }
static HRESULT WINAPI mfv_uninit(MockFV *s) { (void)s; g_fv_seq |= 16; return S_OK; }

static void *g_mfv_vtbl[11] = {
    (void *)mfv_qi, (void *)mfv_ar, (void *)mfv_rl,
    (void *)mfv_gi, (void *)mfv_gn, (void *)mfv_gt,
    (void *)mfv_init, (void *)mfv_win, (void *)mfv_load, (void *)mfv_run, (void *)mfv_uninit
};

static HRESULT WINAPI mfvs_qi(MockFVS *s, REFIID r, void **o) {
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_IFrameworkViewSource)) { s->refs++; *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mfvs_ar(MockFVS *s) { return ++s->refs; }
static ULONG WINAPI mfvs_rl(MockFVS *s) { return --s->refs; }
static HRESULT WINAPI mfvs_create(MockFVS *s, void **out) {
    (void)s;
    MockFV *v = (MockFV *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(MockFV));
    v->vtbl = g_mfv_vtbl;
    v->refs = 1;
    *out = v;
    return S_OK;
}
static void *g_mfvs_vtbl[7] = {
    (void *)mfvs_qi, (void *)mfvs_ar, (void *)mfvs_rl,
    (void *)mfv_gi, (void *)mfv_gn, (void *)mfv_gt,
    (void *)mfvs_create
};

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_Id)(void *, HSTRING_ *);
    HRESULT (WINAPI *add_Suspending)(void *, void *, INT64 *);
    HRESULT (WINAPI *remove_Suspending)(void *, INT64);
    HRESULT (WINAPI *add_Resuming)(void *, void *, INT64 *);
    HRESULT (WINAPI *remove_Resuming)(void *, INT64);
    HRESULT (WINAPI *get_Properties)(void *, void **);
    HRESULT (WINAPI *GetCurrentView)(void *, void **);
    HRESULT (WINAPI *Run)(void *, IUnknown *);
    HRESULT (WINAPI *RunWithActivationFactories)(void *, IUnknown *);
} CoreApp_Vtbl;
typedef struct { const CoreApp_Vtbl *vtbl; } CoreApp_Obj;

static void test_launcher_ui(void)
{
    /* CActiveIMM: RegisterWordW, EnumRegisterWordW, UnregisterWordW, EnumInputContext */
    void **aimm = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CActiveIMM, NULL, CLSCTX_INPROC_SERVER, &kIID_IActiveIMMApp, (void **)&aimm);
    CHECK(hr == S_OK && aimm != NULL, "CoCreate CActiveIMM hr=%08lx", (unsigned long)hr);
    if (aimm) {
        void **vt = (void **)*aimm;
        typedef HRESULT (WINAPI *fn_create_ctx_t)(void *, void **);
        typedef HRESULT (WINAPI *fn_rega_t)(void *, HKL, char *, DWORD, char *);
        typedef HRESULT (WINAPI *fn_regw_t)(void *, HKL, WCHAR *, DWORD, WCHAR *);
        typedef HRESULT (WINAPI *fn_enuma_t)(void *, HKL, char *, DWORD, char *, void *, void **);
        typedef HRESULT (WINAPI *fn_enumw_t)(void *, HKL, WCHAR *, DWORD, WCHAR *, void *, void **);
        typedef HRESULT (WINAPI *fn_enum_imc_t)(void *, DWORD, void **);
        /* IActiveIMMApp vtable slots:
         * 6:CreateContext 8:EnumRegisterWordA 9:EnumRegisterWordW
         * 45:RegisterWordA 46:RegisterWordW 58:UnregisterWordA 59:UnregisterWordW 70:EnumInputContext */
        fn_create_ctx_t pCreateCtx = (fn_create_ctx_t)vt[6];
        fn_enuma_t pEnumA = (fn_enuma_t)vt[8];
        fn_enumw_t pEnumW = (fn_enumw_t)vt[9];
        fn_rega_t pRegA = (fn_rega_t)vt[45];
        fn_regw_t pRegW = (fn_regw_t)vt[46];
        fn_rega_t pUnregA = (fn_rega_t)vt[58];
        fn_regw_t pUnregW = (fn_regw_t)vt[59];
        fn_enum_imc_t pEnumImc = (fn_enum_imc_t)vt[70];

        void *imc = NULL;
        CHECK(pCreateCtx(aimm, &imc) == S_OK && imc != NULL, "ActiveIMM CreateContext");
        DimmEnum_Obj *eimc = NULL;
        CHECK(pEnumImc(aimm, 0, (void **)&eimc) == S_OK && eimc != NULL, "ActiveIMM EnumInputContext");
        if (eimc) {
            void *got_imc = NULL; ULONG f = 0;
            CHECK(eimc->vtbl->Next(eimc, 1, &got_imc, &f) == S_OK && f == 1 && got_imc == imc, "EnumInputContext Next matches");
            eimc->vtbl->Release(eimc);
        }
        CHECK(pRegW(aimm, NULL, (WCHAR *)L"kana", 1, (WCHAR *)L"kanji") == S_OK, "ActiveIMM RegisterWordW");
        DimmEnum_Obj *erw = NULL;
        CHECK(pEnumW(aimm, NULL, (WCHAR *)L"kana", 1, NULL, NULL, (void **)&erw) == S_OK && erw != NULL, "ActiveIMM EnumRegisterWordW");
        if (erw) {
            REGWORDW_ rw = { 0 }; ULONG f = 0;
            CHECK(erw->vtbl->Next(erw, 1, &rw, &f) == S_OK && f == 1 && rw.lpWord && wcscmp(rw.lpWord, L"kanji") == 0, "EnumRegisterWordW Next");
            if (rw.lpReading) CoTaskMemFree(rw.lpReading);
            if (rw.lpWord) CoTaskMemFree(rw.lpWord);
            erw->vtbl->Release(erw);
        }
        CHECK(pUnregW(aimm, NULL, (WCHAR *)L"kana", 1, (WCHAR *)L"kanji") == S_OK, "ActiveIMM UnregisterWordW");
        CHECK(pRegA(aimm, NULL, (char *)"abc", 2, (char *)"xyz") == S_OK, "ActiveIMM RegisterWordA");
        DimmEnum_Obj *era = NULL;
        CHECK(pEnumA(aimm, NULL, (char *)"abc", 2, NULL, NULL, (void **)&era) == S_OK && era != NULL, "ActiveIMM EnumRegisterWordA");
        if (era) {
            struct { char *r; char *w; } ra = { 0 }; ULONG f = 0;
            CHECK(era->vtbl->Next(era, 1, &ra, &f) == S_OK && f == 1 && ra.w && strcmp(ra.w, "xyz") == 0, "EnumRegisterWordA Next");
            if (ra.r) CoTaskMemFree(ra.r);
            if (ra.w) CoTaskMemFree(ra.w);
            era->vtbl->Release(era);
        }
        CHECK(pUnregA(aimm, NULL, (char *)"abc", 2, (char *)"xyz") == S_OK, "ActiveIMM UnregisterWordA");
        IUnknown_Release((IUnknown *)aimm);
    }

    /* ACListISF::IEnumString::Clone */
    IEnumString *es = NULL;
    hr = CoCreateInstance(&kCLSID_ACListISF, NULL, CLSCTX_INPROC_SERVER, &IID_IEnumString, (void **)&es);
    CHECK(hr == S_OK && es != NULL, "CoCreate ACListISF");
    if (es) {
        IEnumString *cl = NULL;
        CHECK(IEnumString_Clone(es, NULL) == E_POINTER, "ACListISF Clone(NULL)==E_POINTER");
        CHECK(IEnumString_Clone(es, &cl) == S_OK && cl != NULL, "ACListISF Clone ok");
        if (cl) IEnumString_Release(cl);
        IEnumString_Release(es);
    }

    /* NewMenu IContextMenu::GetCommandString */
    IContextMenu *cm = NULL;
    hr = CoCreateInstance(&kCLSID_NewMenu, NULL, CLSCTX_INPROC_SERVER, &IID_IContextMenu, (void **)&cm);
    CHECK(hr == S_OK && cm != NULL, "CoCreate NewMenu");
    if (cm) {
        WCHAR verb[64] = { 0 };
        CHECK(IContextMenu_GetCommandString(cm, 0, GCS_VALIDATEW, NULL, NULL, 0) == S_OK, "NewMenu GCS_VALIDATEW(0)");
        CHECK(IContextMenu_GetCommandString(cm, 1, GCS_VERBW, NULL, (char *)verb, 64) == S_OK && wcscmp(verb, L"newfolder") == 0, "NewMenu GCS_VERBW(1)==newfolder");
        CHECK(IContextMenu_GetCommandString(cm, 5, GCS_VERBW, NULL, (char *)verb, 64) == E_INVALIDARG, "NewMenu cmd 5 -> E_INVALIDARG");
        IContextMenu_Release(cm);
    }

    /* SearchAssistantOC::get_Searches */
    void **sa = NULL;
    hr = CoCreateInstance(&kCLSID_SearchAssistantOC, NULL, CLSCTX_INPROC_SERVER, &kIID_ISearchAssistantOC, (void **)&sa);
    CHECK(hr == S_OK && sa != NULL, "CoCreate SearchAssistantOC");
    if (sa) {
        void **vt = (void **)*sa;
        /* ISearchAssistantOC: 0..6 IDispatch, 7:AddNextMenuItem 8:SetDefaultSearchUrl 9:NavigateToDefaultSearch
         * 10:IsRestricted 11:get_ShellFeaturesEnabled 12:get_SearchAssistantDefault 13:get_Searches */
        typedef HRESULT (WINAPI *fn_gs_t)(void *, IDispatch **);
        IDispatch *searches = NULL;
        hr = ((fn_gs_t)vt[13])(sa, &searches);
        CHECK(hr == S_OK && searches != NULL, "SearchAssistantOC::get_Searches ok hr=%08lx", (unsigned long)hr);
        if (searches) IDispatch_Release(searches);
        IUnknown_Release((IUnknown *)sa);
    }

    /* VirtualShellFolder (CLSID_Printers) IShellFolder2 */
    IShellFolder2 *sf2 = NULL;
    hr = CoCreateInstance(&kCLSID_Printers, NULL, CLSCTX_INPROC_SERVER, &IID_IShellFolder2, (void **)&sf2);
    CHECK(hr == S_OK && sf2 != NULL, "CoCreate Printers IShellFolder2");
    if (sf2) {
        ULONG sort_c = 99, disp_c = 99;
        CHECK(IShellFolder2_GetDefaultColumn(sf2, 0, &sort_c, &disp_c) == E_NOTIMPL && sort_c == 99 && disp_c == 99, "Printers GetDefaultColumn E_NOTIMPL");
        GUID sguid = kCLSID_Printers;
        CHECK(IShellFolder2_GetDefaultSearchGUID(sf2, &sguid) == E_NOTIMPL && memcmp(&sguid, &kCLSID_Printers, sizeof(GUID)) == 0, "Printers GetDefaultSearchGUID E_NOTIMPL");
        SHCOLUMNID scid = { 0 };
        CHECK(IShellFolder2_MapColumnToSCID(sf2, 0, &scid) == S_OK && scid.pid == 10, "Printers MapColumnToSCID(0)");
        VARIANT v; VariantInit(&v);
        CHECK(IShellFolder2_GetDetailsEx(sf2, NULL, &scid, &v) == S_OK && v.vt == VT_BSTR && wcscmp(v.bstrVal, L"Printers") == 0, "Printers GetDetailsEx(Name)");
        VariantClear(&v);
        IEnumExtraSearch *ees = NULL;
        CHECK(IShellFolder2_EnumSearches(sf2, &ees) == S_OK && ees != NULL, "Printers EnumSearches");
        if (ees) IEnumExtraSearch_Release(ees);
        STRRET sr = { 0 };
        CHECK(IShellFolder2_GetDisplayNameOf(sf2, NULL, 0, &sr) == S_OK && sr.uType == STRRET_WSTR && wcscmp(sr.pOleStr, L"Printers") == 0, "Printers GetDisplayNameOf");
        if (sr.uType == STRRET_WSTR && sr.pOleStr) CoTaskMemFree(sr.pOleStr);
        /* Win11 parity preserved: column >= 6 returns E_NOTIMPL */
        SHELLDETAILS sd = { 0 };
        CHECK(IShellFolder2_GetDetailsOf(sf2, NULL, 6, &sd) == E_NOTIMPL, "Printers GetDetailsOf(6)==E_NOTIMPL");
        IShellFolder2_Release(sf2);
    }

    /* CoreApplication::Run */
    HMODULE hcb = LoadLibraryW(L"combase.dll");
    if (hcb) {
        fn_ro_gaf_t pGaf = (fn_ro_gaf_t)GetProcAddress(hcb, "RoGetActivationFactory");
        fn_wcs_t pWcs = (fn_wcs_t)GetProcAddress(hcb, "WindowsCreateString");
        fn_wds_t pWds = (fn_wds_t)GetProcAddress(hcb, "WindowsDeleteString");
        if (pGaf && pWcs && pWds) {
            HSTRING_ hs = NULL;
            pWcs(L"Windows.ApplicationModel.Core.CoreApplication", 45, &hs);
            CoreApp_Obj *ca = NULL;
            hr = pGaf(hs, &kIID_ICoreApplication, (void **)&ca);
            pWds(hs);
            CHECK(hr == S_OK && ca != NULL, "RoGetActivationFactory(CoreApplication)");
            if (ca) {
                MockFVS fvs = { g_mfvs_vtbl, 1 };
                g_fv_seq = 0;
                CHECK(ca->vtbl->Run(ca, NULL) == E_INVALIDARG, "CoreApplication::Run(NULL)==E_INVALIDARG");
                hr = ca->vtbl->Run(ca, (IUnknown *)&fvs);
                CHECK(hr == S_OK && g_fv_seq == 31, "CoreApplication::Run lifecycle bits=%d", g_fv_seq);
                ca->vtbl->Release(ca);
            }
        }
    }
}

/* ---- 4. Web & Script Classes (IDispatch::Invoke, ScriptConnPoint, Moniker, TypeInfo) ---- */
static void test_web_script(void)
{
    /* FileSystemObject: FileTextStream::Invoke, DriveCollection::Invoke */
    IDispatch *fso = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FileSystemObject, NULL, CLSCTX_INPROC_SERVER, &kIID_IDispatch, (void **)&fso);
    CHECK(hr == S_OK && fso != NULL, "CoCreate FileSystemObject");
    if (fso) {
        VARIANT vDrives;
        hr = disp_call(fso, L"Drives", DISPATCH_PROPERTYGET, 0, NULL, &vDrives);
        CHECK(hr == S_OK && vDrives.vt == VT_DISPATCH && vDrives.pdispVal != NULL, "FSO.Drives");
        if (hr == S_OK && vDrives.vt == VT_DISPATCH && vDrives.pdispVal) {
            VARIANT vCnt;
            hr = disp_call(vDrives.pdispVal, L"Count", DISPATCH_PROPERTYGET, 0, NULL, &vCnt);
            CHECK(hr == S_OK && vCnt.vt == VT_I4 && vCnt.lVal >= 1, "DriveCollection::Invoke(Count) got %ld", (long)vCnt.lVal);
            VariantClear(&vDrives);
        }
        /* CreateTextFile -> TextStream::Invoke(WriteLine/Close) -> OpenTextFile -> ReadLine */
        WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        GetTempFileNameW(tmpdir, L"fso", 0, tmpfile);
        VARIANT args[2];
        VariantInit(&args[0]); args[0].vt = VT_BSTR; args[0].bstrVal = SysAllocString(tmpfile);
        VariantInit(&args[1]); args[1].vt = VT_BOOL; args[1].boolVal = VARIANT_TRUE;
        VARIANT vTs;
        hr = disp_call(fso, L"CreateTextFile", DISPATCH_METHOD, 2, args, &vTs);
        VariantClear(&args[0]);
        CHECK(hr == S_OK && vTs.vt == VT_DISPATCH && vTs.pdispVal != NULL, "FSO.CreateTextFile");
        if (hr == S_OK && vTs.vt == VT_DISPATCH && vTs.pdispVal) {
            VARIANT wline; VariantInit(&wline); wline.vt = VT_BSTR; wline.bstrVal = SysAllocString(L"hello-invoke");
            CHECK(disp_call(vTs.pdispVal, L"WriteLine", DISPATCH_METHOD, 1, &wline, NULL) == S_OK, "TextStream::Invoke(WriteLine)");
            VariantClear(&wline);
            CHECK(disp_call(vTs.pdispVal, L"Close", DISPATCH_METHOD, 0, NULL, NULL) == S_OK, "TextStream::Invoke(Close)");
            VariantClear(&vTs);

            VariantInit(&args[0]); args[0].vt = VT_BSTR; args[0].bstrVal = SysAllocString(tmpfile);
            VariantInit(&args[1]); args[1].vt = VT_I4; args[1].lVal = 1; /* ForReading */
            hr = disp_call(fso, L"OpenTextFile", DISPATCH_METHOD, 2, args, &vTs);
            VariantClear(&args[0]);
            if (hr == S_OK && vTs.vt == VT_DISPATCH && vTs.pdispVal) {
                VARIANT vLine;
                hr = disp_call(vTs.pdispVal, L"ReadLine", DISPATCH_METHOD, 0, NULL, &vLine);
                CHECK(hr == S_OK && vLine.vt == VT_BSTR && wcscmp(vLine.bstrVal, L"hello-invoke") == 0, "TextStream::Invoke(ReadLine)");
                VariantClear(&vLine);
                disp_call(vTs.pdispVal, L"Close", DISPATCH_METHOD, 0, NULL, NULL);
                VariantClear(&vTs);
            }
        }
        DeleteFileW(tmpfile);
        IDispatch_Release(fso);
    }

    /* WshShell -> WshEnvironment::Invoke & WshShortcut::Invoke + TypeInfo::GetTypeComp */
    IDispatch *wsh = NULL;
    hr = CoCreateInstance(&kCLSID_WshShell, NULL, CLSCTX_INPROC_SERVER, &kIID_IDispatch, (void **)&wsh);
    CHECK(hr == S_OK && wsh != NULL, "CoCreate WshShell");
    if (wsh) {
        VARIANT arg; VariantInit(&arg); arg.vt = VT_BSTR; arg.bstrVal = SysAllocString(L"PROCESS");
        VARIANT vEnv;
        hr = disp_call(wsh, L"Environment", DISPATCH_PROPERTYGET, 1, &arg, &vEnv);
        VariantClear(&arg);
        CHECK(hr == S_OK && vEnv.vt == VT_DISPATCH && vEnv.pdispVal != NULL, "WshShell.Environment");
        if (hr == S_OK && vEnv.vt == VT_DISPATCH && vEnv.pdispVal) {
            VARIANT vCnt;
            CHECK(disp_call(vEnv.pdispVal, L"Count", DISPATCH_PROPERTYGET, 0, NULL, &vCnt) == S_OK && vCnt.vt == VT_I4, "WshEnv::Invoke(Count)");
            ITypeInfo *ti = NULL;
            if (SUCCEEDED(IDispatch_GetTypeInfo(vEnv.pdispVal, 0, 0, &ti)) && ti) {
                ITypeComp *tc = NULL;
                CHECK(ITypeInfo_GetTypeComp(ti, &tc) == S_OK && tc != NULL, "CoclassTypeInfo::GetTypeComp");
                if (tc) ITypeComp_Release(tc);
                BSTR mops = (BSTR)0x1;
                CHECK(ITypeInfo_GetMops(ti, MEMBERID_NIL, &mops) == S_OK && mops == NULL, "CoclassTypeInfo::GetMops(NIL)");
                ITypeInfo_Release(ti);
            }
            VariantClear(&vEnv);
        }
        VariantInit(&arg); arg.vt = VT_BSTR; arg.bstrVal = SysAllocString(L"C:\\test_w5.lnk");
        VARIANT vSc;
        hr = disp_call(wsh, L"CreateShortcut", DISPATCH_METHOD, 1, &arg, &vSc);
        VariantClear(&arg);
        CHECK(hr == S_OK && vSc.vt == VT_DISPATCH && vSc.pdispVal != NULL, "WshShell.CreateShortcut");
        if (hr == S_OK && vSc.vt == VT_DISPATCH && vSc.pdispVal) {
            VARIANT vDesc; VariantInit(&vDesc); vDesc.vt = VT_BSTR; vDesc.bstrVal = SysAllocString(L"TitaniaDesc");
            CHECK(disp_call(vSc.pdispVal, L"Description", DISPATCH_PROPERTYPUT, 1, &vDesc, NULL) == S_OK, "WshShortcut::Invoke(put Description)");
            VariantClear(&vDesc);
            VARIANT vGot;
            CHECK(disp_call(vSc.pdispVal, L"Description", DISPATCH_PROPERTYGET, 0, NULL, &vGot) == S_OK &&
                  vGot.vt == VT_BSTR && wcscmp(vGot.bstrVal, L"TitaniaDesc") == 0, "WshShortcut::Invoke(get Description)");
            VariantClear(&vGot);
            VariantClear(&vSc);
        }
        IDispatch_Release(wsh);
    }

    /* ScriptControl (msscript.ocx is 32-bit only on Win11): Modules::Invoke, Module::Invoke, Moniker, ConnPoint */
    IDispatch *sc = NULL;
    hr = CoCreateInstance(&kCLSID_ScriptControl, NULL, CLSCTX_INPROC_SERVER, &kIID_IDispatch, (void **)&sc);
#ifdef _WIN64
    CHECK(hr == REGDB_E_CLASSNOTREG && sc == NULL, "x64 ScriptControl==REGDB_E_CLASSNOTREG hr=%08lx", (unsigned long)hr);
#else
    CHECK(hr == S_OK && sc != NULL, "CoCreate ScriptControl hr=%08lx", (unsigned long)hr);
#endif
    if (sc) {
        VARIANT vLang; VariantInit(&vLang); vLang.vt = VT_BSTR; vLang.bstrVal = SysAllocString(L"VBScript");
        disp_call(sc, L"Language", DISPATCH_PROPERTYPUT, 1, &vLang, NULL);
        VariantClear(&vLang);
        VARIANT vMods;
        hr = disp_call(sc, L"Modules", DISPATCH_PROPERTYGET, 0, NULL, &vMods);
        CHECK(hr == S_OK && vMods.vt == VT_DISPATCH && vMods.pdispVal != NULL, "ScriptControl.Modules");
        if (hr == S_OK && vMods.vt == VT_DISPATCH && vMods.pdispVal) {
            VARIANT vCnt;
            CHECK(disp_call(vMods.pdispVal, L"Count", DISPATCH_PROPERTYGET, 0, NULL, &vCnt) == S_OK && vCnt.vt == VT_I4 && vCnt.lVal >= 1, "ScriptModuleCollection::Invoke(Count)");
            VARIANT idx; VariantInit(&idx); idx.vt = VT_I4; idx.lVal = 1;
            VARIANT vMod;
            hr = disp_call(vMods.pdispVal, L"Item", DISPATCH_PROPERTYGET, 1, &idx, &vMod);
            CHECK(hr == S_OK && vMod.vt == VT_DISPATCH && vMod.pdispVal != NULL, "ScriptModuleCollection::Invoke(Item)");
            if (hr == S_OK && vMod.vt == VT_DISPATCH && vMod.pdispVal) {
                VARIANT vNm;
                CHECK(disp_call(vMod.pdispVal, L"Name", DISPATCH_PROPERTYGET, 0, NULL, &vNm) == S_OK && vNm.vt == VT_BSTR && wcscmp(vNm.bstrVal, L"Global") == 0, "ScriptModule::Invoke(Name)==Global");
                VariantClear(&vNm);
                VARIANT expr; VariantInit(&expr); expr.vt = VT_BSTR; expr.bstrVal = SysAllocString(L"2 + 3");
                VARIANT vRes;
                hr = disp_call(vMod.pdispVal, L"Eval", DISPATCH_METHOD, 1, &expr, &vRes);
                CHECK(hr == S_OK && ((vRes.vt == VT_I2 && vRes.iVal == 5) || (vRes.vt == VT_I4 && vRes.lVal == 5)),
                      "ScriptModule::Invoke(Eval 2+3)==5 hr=%08lx vt=%u val=%ld", (unsigned long)hr, (unsigned)vRes.vt, (long)vRes.lVal);
                VariantClear(&expr); VariantClear(&vRes);
                VariantClear(&vMod);
            }
            VariantClear(&vMods);
        }
        /* IOleObject SetMoniker/GetMoniker */
        IOleObject *oo = NULL;
        if (SUCCEEDED(IDispatch_QueryInterface(sc, &IID_IOleObject, (void **)&oo)) && oo) {
            IMoniker *mk = NULL, *got_mk = NULL;
            CHECK(IOleObject_GetMoniker(oo, 0, 0, &got_mk) == MK_E_UNAVAILABLE, "SC GetMoniker empty==MK_E_UNAVAILABLE");
            if (SUCCEEDED(CreateItemMoniker(L"!", L"test", &mk)) && mk) {
                CHECK(IOleObject_SetMoniker(oo, 1, mk) == S_OK, "SC SetMoniker ok");
                CHECK(IOleObject_GetMoniker(oo, 1, 1, &got_mk) == S_OK && got_mk == mk, "SC GetMoniker roundtrip");
                if (got_mk) IMoniker_Release(got_mk);
                IOleObject_SetMoniker(oo, 1, NULL);
                IMoniker_Release(mk);
            }
            IOleObject_Release(oo);
        }
        /* IConnectionPoint Advise + EnumConnections + Unadvise */
        IConnectionPointContainer *cpc = NULL;
        if (SUCCEEDED(IDispatch_QueryInterface(sc, &IID_IConnectionPointContainer, (void **)&cpc)) && cpc) {
            IConnectionPoint *cp = NULL;
            if (SUCCEEDED(IConnectionPointContainer_FindConnectionPoint(cpc, &kDIID_DScriptCtrlSource, &cp)) && cp) {
                DWORD cookie = 0;
                CHECK(IConnectionPoint_Advise(cp, (IUnknown *)sc, &cookie) == S_OK && cookie != 0, "SC CP Advise");
                IEnumConnections *ec = NULL;
                CHECK(IConnectionPoint_EnumConnections(cp, &ec) == S_OK && ec != NULL, "SC CP EnumConnections");
                if (ec) {
                    CONNECTDATA cd = { 0 }; ULONG f = 0;
                    CHECK(IEnumConnections_Next(ec, 1, &cd, &f) == S_OK && f == 1 && cd.dwCookie == cookie && cd.pUnk == (IUnknown *)sc, "EnumConnections Next");
                    if (cd.pUnk) IUnknown_Release(cd.pUnk);
                    IEnumConnections_Release(ec);
                }
                CHECK(IConnectionPoint_Unadvise(cp, cookie) == S_OK, "SC CP Unadvise");
                IConnectionPoint_Release(cp);
            }
            IConnectionPointContainer_Release(cpc);
        }
        IDispatch_Release(sc);
    }

    /* SAXAttributes, MXXMLWriter, MXNamespaceManager, SAXXMLReader IMXReaderControl, GenScriptletTLib Invoke */
    IDispatch *sax = NULL;
    hr = CoCreateInstance(&kCLSID_SAXAttributes, NULL, CLSCTX_INPROC_SERVER, &kIID_IDispatch, (void **)&sax);
    CHECK(hr == S_OK && sax != NULL, "CoCreate SAXAttributes hr=%08lx", (unsigned long)hr);
    if (sax) {
        VARIANT a[5];
        for (int i = 0; i < 5; i++) { VariantInit(&a[i]); a[i].vt = VT_BSTR; }
        a[0].bstrVal = SysAllocString(L""); a[1].bstrVal = SysAllocString(L"k");
        a[2].bstrVal = SysAllocString(L"k"); a[3].bstrVal = SysAllocString(L"CDATA"); a[4].bstrVal = SysAllocString(L"v");
        CHECK(disp_call(sax, L"addAttribute", DISPATCH_METHOD, 5, a, NULL) == S_OK, "SAXAttributes::Invoke(addAttribute)");
        for (int i = 0; i < 5; i++) VariantClear(&a[i]);
        CHECK(disp_call(sax, L"clear", DISPATCH_METHOD, 0, NULL, NULL) == S_OK, "SAXAttributes::Invoke(clear)");
        IDispatch_Release(sax);
    }
    IDispatch *wr = NULL;
    hr = CoCreateInstance(&kCLSID_MXXMLWriter, NULL, CLSCTX_INPROC_SERVER, &kIID_IDispatch, (void **)&wr);
    CHECK(hr == S_OK && wr != NULL, "CoCreate MXXMLWriter hr=%08lx", (unsigned long)hr);
    if (wr) {
        VARIANT vb; VariantInit(&vb); vb.vt = VT_BOOL; vb.boolVal = VARIANT_TRUE;
        CHECK(disp_call(wr, L"indent", DISPATCH_PROPERTYPUT, 1, &vb, NULL) == S_OK, "MXWriter::Invoke(put indent)");
        VARIANT vOut;
        CHECK(disp_call(wr, L"indent", DISPATCH_PROPERTYGET, 0, NULL, &vOut) == S_OK && vOut.vt == VT_BOOL && vOut.boolVal == VARIANT_TRUE, "MXWriter::Invoke(get indent)");
        IDispatch_Release(wr);
    }
    IDispatch *nsm = NULL;
    hr = CoCreateInstance(&kCLSID_MXNamespaceMgr, NULL, CLSCTX_INPROC_SERVER, &kIID_IVBMXNamespaceMgr, (void **)&nsm);
    CHECK(hr == S_OK && nsm != NULL, "CoCreate MXNamespaceMgr hr=%08lx", (unsigned long)hr);
    if (nsm) {
        CHECK(disp_call(nsm, L"pushContext", DISPATCH_METHOD, 0, NULL, NULL) == S_OK, "MXNSMgr::Invoke(pushContext)");
        VARIANT a[2];
        VariantInit(&a[0]); a[0].vt = VT_BSTR; a[0].bstrVal = SysAllocString(L"p");
        VariantInit(&a[1]); a[1].vt = VT_BSTR; a[1].bstrVal = SysAllocString(L"urn:test");
        CHECK(disp_call(nsm, L"declarePrefix", DISPATCH_METHOD, 2, a, NULL) == S_OK, "MXNSMgr::Invoke(declarePrefix)");
        VARIANT vUri;
        CHECK(disp_call(nsm, L"getURI", DISPATCH_METHOD, 1, &a[0], &vUri) == S_OK && vUri.vt == VT_BSTR && wcscmp(vUri.bstrVal, L"urn:test") == 0, "MXNSMgr::Invoke(getURI)");
        VariantClear(&vUri);
        /* getURIFromNode with 2nd contextNode arg + Invoke riid/DISPPARAMS validation */
        VARIANT gn_args[2];
        VariantInit(&gn_args[0]); gn_args[0].vt = VT_BSTR; gn_args[0].bstrVal = SysAllocString(L"p");
        VariantInit(&gn_args[1]); gn_args[1].vt = VT_UNKNOWN; gn_args[1].punkVal = (IUnknown *)nsm; IUnknown_AddRef((IUnknown *)nsm);
        hr = disp_call(nsm, L"getURIFromNode", DISPATCH_METHOD, 2, gn_args, &vUri);
        CHECK(hr != E_NOTIMPL, "MXNSMgr::Invoke(getURIFromNode, 2 args) dispatched hr=%08lx", (unsigned long)hr);
        VariantClear(&gn_args[0]); VariantClear(&gn_args[1]); VariantClear(&vUri);
        /* Non-null riid -> DISP_E_UNKNOWNINTERFACE; NULL pDispParams & cNamedArgs > cArgs -> E_INVALIDARG */
        DISPPARAMS dp_empty = { 0 };
        CHECK(IDispatch_Invoke(nsm, 3, &kIID_IDispatch, 0, DISPATCH_METHOD, &dp_empty, NULL, NULL, NULL) == DISP_E_UNKNOWNINTERFACE,
              "IDispatch::Invoke non-null riid==DISP_E_UNKNOWNINTERFACE");
        CHECK(IDispatch_Invoke(nsm, 3, &kNullGuid, 0, DISPATCH_METHOD, NULL, NULL, NULL, NULL) == E_INVALIDARG,
              "IDispatch::Invoke(NULL pDispParams)==E_INVALIDARG");
        DISPPARAMS dp_bad_named = { NULL, NULL, 0, 1 };
        CHECK(IDispatch_Invoke(nsm, 3, &kNullGuid, 0, DISPATCH_METHOD, &dp_bad_named, NULL, NULL, NULL) == E_INVALIDARG,
              "IDispatch::Invoke(cNamedArgs>cArgs)==E_INVALIDARG");
        VariantClear(&a[0]); VariantClear(&a[1]);
        IDispatch_Release(nsm);
    }
    IDispatch *rctl = NULL;
    hr = CoCreateInstance(&kCLSID_SAXXMLReader, NULL, CLSCTX_INPROC_SERVER, &kIID_IMXReaderControl, (void **)&rctl);
    CHECK(hr == S_OK && rctl != NULL, "CoCreate SAXXMLReader IMXReaderControl hr=%08lx", (unsigned long)hr);
    if (rctl) {
        CHECK(disp_call(rctl, L"suspend", DISPATCH_METHOD, 0, NULL, NULL) == S_OK, "IMXReaderControl::Invoke(suspend)");
        CHECK(disp_call(rctl, L"resume", DISPATCH_METHOD, 0, NULL, NULL) == S_OK, "IMXReaderControl::Invoke(resume)");
        CHECK(disp_call(rctl, L"abort", DISPATCH_METHOD, 0, NULL, NULL) == S_OK, "IMXReaderControl::Invoke(abort)");
        IDispatch_Release(rctl);
    }
    IDispatch *tlib = NULL;
    hr = CoCreateInstance(&kCLSID_GenScriptletTLib, NULL, CLSCTX_INPROC_SERVER, &kIID_IDispatch, (void **)&tlib);
    CHECK(hr == S_OK && tlib != NULL, "CoCreate GenScriptletTLib hr=%08lx", (unsigned long)hr);
    if (tlib) {
        VARIANT vn; VariantInit(&vn); vn.vt = VT_BSTR; vn.bstrVal = SysAllocString(L"MyLib");
        CHECK(disp_call(tlib, L"Name", DISPATCH_PROPERTYPUT, 1, &vn, NULL) == S_OK, "ScriptletTLib::Invoke(put Name)");
        VariantClear(&vn);
        VARIANT vGot;
        CHECK(disp_call(tlib, L"Name", DISPATCH_PROPERTYGET, 0, NULL, &vGot) == S_OK && vGot.vt == VT_BSTR && wcscmp(vGot.bstrVal, L"MyLib") == 0, "ScriptletTLib::Invoke(get Name)");
        VariantClear(&vGot);
        IDispatch_Release(tlib);
    }
}

/* ---- 5. Review Hardening Regression Tests (hostile vtables, RO 1D buffer, re-entrancy) ---- */
static HRESULT WINAPI bad_unk_qi(void *s, REFIID r, void **o) { (void)s; (void)r; *o = (void *)(uintptr_t)0x1234; return S_OK; }
static ULONG WINAPI bad_unk_ar(void *s) { (void)s; return 2; }
static ULONG WINAPI bad_unk_rl(void *s) { (void)s; return 1; }
static void *g_bad_wic_vtbl[3] = { (void *)bad_unk_qi, (void *)bad_unk_ar, (void *)bad_unk_rl };

typedef struct {
    void **vtbl;
    LONG refs;
    BYTE *ro_mem;
    DWORD len;
    IUnknown *release_on_lock;
} Mock1DBuf;

static HRESULT WINAPI m1d_qi(Mock1DBuf *s, REFIID r, void **o) { (void)r; s->refs++; *o = s; return S_OK; }
static ULONG WINAPI m1d_ar(Mock1DBuf *s) { return ++s->refs; }
static ULONG WINAPI m1d_rl(Mock1DBuf *s) { return --s->refs; }
static HRESULT WINAPI m1d_lock(Mock1DBuf *s, BYTE **pb, DWORD *maxl, DWORD *curl) {
    if (s->release_on_lock) {
        IUnknown *u = s->release_on_lock;
        s->release_on_lock = NULL;
        IUnknown_Release(u);
    }
    *pb = s->ro_mem;
    if (maxl) *maxl = s->len;
    if (curl) *curl = s->len;
    return S_OK;
}
static HRESULT WINAPI m1d_unlock(Mock1DBuf *s) { (void)s; return S_OK; }
static HRESULT WINAPI m1d_get_cur(Mock1DBuf *s, DWORD *l) { *l = s->len; return S_OK; }
static HRESULT WINAPI m1d_set_cur(Mock1DBuf *s, DWORD l) { s->len = l; return S_OK; }
static HRESULT WINAPI m1d_get_max(Mock1DBuf *s, DWORD *l) { *l = s->len; return S_OK; }
static void *g_m1d_vtbl[8] = {
    (void *)m1d_qi, (void *)m1d_ar, (void *)m1d_rl,
    (void *)m1d_lock, (void *)m1d_unlock, (void *)m1d_get_cur, (void *)m1d_set_cur, (void *)m1d_get_max
};

#ifndef _WIN64
typedef struct {
    void **vtbl;
    IConnectionPoint *cp_to_release;
    int released;
} ReentrantSink;
static HRESULT WINAPI rs_qi(ReentrantSink *s, REFIID r, void **o) { (void)r; *o = s; return S_OK; }
static ULONG WINAPI rs_ar(ReentrantSink *s) {
    if (s->cp_to_release) {
        IConnectionPoint *c = s->cp_to_release;
        s->cp_to_release = NULL;
        s->released = 1;
        IConnectionPoint_Release(c);
    }
    return 2;
}
static ULONG WINAPI rs_rl(ReentrantSink *s) { (void)s; return 1; }
static void *g_rs_vtbl[3] = { (void *)rs_qi, (void *)rs_ar, (void *)rs_rl };
#endif

static void test_review_hardening(void)
{
    HMODULE hmfplat = LoadLibraryW(L"mfplat.dll");
    if (!hmfplat) return;

    /* Short-vtable mock object placed at end of a page followed by PAGE_NOACCESS */
    BYTE *guard = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(guard != NULL, "VirtualAlloc guard page");
    if (guard) {
        DWORD oldp = 0;
        VirtualProtect(guard + 4096, 4096, PAGE_NOACCESS, &oldp);
        void **short_vt = (void **)(guard + 4096 - 3 * sizeof(void *));
        short_vt[0] = (void *)bad_unk_qi;
        short_vt[1] = (void *)bad_unk_ar;
        short_vt[2] = (void *)bad_unk_rl;
        void *short_obj = (void *)short_vt;
        void *out = (void *)0x1;

        typedef HRESULT (WINAPI *fn_props_from_mt_t)(void *, REFIID, void **);
        typedef HRESULT (WINAPI *fn_sh_mt_t)(void *, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, void **);
        typedef HRESULT (WINAPI *fn_comb_t)(void *, void *, DWORD, DWORD *);
        typedef HRESULT (WINAPI *fn_split_t)(void *, void *, DWORD, void *);
        typedef HRESULT (WINAPI *fn_wic_t)(REFIID, void *, void **);
        typedef HRESULT (WINAPI *fn_2don1d_t)(void *, DWORD, DWORD, DWORD, DWORD, BOOL, void **);

        fn_props_from_mt_t pProps = (fn_props_from_mt_t)GetProcAddress(hmfplat, "MFCreatePropertiesFromMediaType");
        fn_sh_mt_t pShMt = (fn_sh_mt_t)GetProcAddress(hmfplat, "MFCreateSharedMemoryMediaBufferFromMediaType");
        fn_comb_t pComb = (fn_comb_t)GetProcAddress(hmfplat, "MFCombineSamples");
        fn_split_t pSplit = (fn_split_t)GetProcAddress(hmfplat, "MFSplitSample");
        fn_wic_t pWic = (fn_wic_t)GetProcAddress(hmfplat, "MFCreateWICBitmapBuffer");
        fn_2don1d_t p2dOn1d = (fn_2don1d_t)GetProcAddress(hmfplat, "MFCreate2DMediaBufferOn1DMediaBuffer");

        if (pProps) CHECK(pProps(&short_obj, &IID_IUnknown, &out) == E_INVALIDARG && out == NULL, "short vtable MFCreatePropertiesFromMediaType==E_INVALIDARG");
        if (pShMt) CHECK(pShMt(&short_obj, 0, 0, 0, 0, 0, 0, &out) == E_INVALIDARG && out == NULL, "short vtable MFCreateSharedMemoryMediaBufferFromMediaType==E_INVALIDARG");
        if (pComb) CHECK(pComb(&short_obj, &short_obj, 0, NULL) == E_INVALIDARG, "short vtable MFCombineSamples==E_INVALIDARG");
        if (pSplit) CHECK(pSplit(&short_obj, (void *)split_cb, 0, NULL) == E_INVALIDARG, "short vtable MFSplitSample==E_INVALIDARG");
        if (pWic) {
            void *bad_wic = (void *)g_bad_wic_vtbl;
            CHECK(pWic(&kIID_IWICBitmapSource, &bad_wic, &out) == E_INVALIDARG && out == NULL, "hostile QI MFCreateWICBitmapBuffer==E_INVALIDARG");
        }
        /* TwoDOnOneDBuffer: read-only backing buffer rejects ContiguousCopyFrom + re-entrant Release in Lock() */
        if (p2dOn1d) {
            BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (ro_page) {
                memset(ro_page, 0x5A, 64);
                VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);
                Mock1DBuf m1 = { g_m1d_vtbl, 1, ro_page, 64, NULL };
                IMFMediaBuffer *b2d = NULL;
                HRESULT hr = p2dOn1d(&m1, 0, 4, 4, 21, FALSE, (void **)&b2d);
                CHECK(hr == S_OK && b2d != NULL, "2dOn1d RO mock create");
                if (b2d) {
                    IMF2DBuffer *i2d = NULL;
                    if (SUCCEEDED(IMFMediaBuffer_QueryInterface(b2d, &IID_IMF2DBuffer, (void **)&i2d)) && i2d) {
                        BYTE src[64] = { 1 };
                        CHECK(IMF2DBuffer_ContiguousCopyFrom(i2d, src, 64) == E_ACCESSDENIED, "2dOn1d RO ContiguousCopyFrom==E_ACCESSDENIED");
                        IMF2DBuffer_Release(i2d);
                    }
                    IMFMediaBuffer_Release(b2d);
                }
                /* Re-entrant Release dropping the ONLY external ref on b2d_re during inner->Lock() must not UAF */
                IMFMediaBuffer *b2d_re = NULL;
                if (SUCCEEDED(p2dOn1d(&m1, 0, 4, 4, 21, FALSE, (void **)&b2d_re)) && b2d_re) {
                    m1.release_on_lock = (IUnknown *)b2d_re;
                    BYTE *p = NULL; DWORD maxl = 0, curl = 0;
                    CHECK(IMFMediaBuffer_Lock(b2d_re, &p, &maxl, &curl) == S_OK && p == ro_page && maxl == 64 && curl == 64,
                          "2dOn1d re-entrant last-ref Lock safe");
                    /* b2d_re was destroyed cleanly on Lock() return once SelfPin released */
                }
                VirtualFree(ro_page, 0, MEM_RELEASE);
            }
        }
        VirtualFree(guard, 0, MEM_RELEASE);
    }

#ifndef _WIN64
    /* ScriptConnPoint re-entrant AddRef releasing caller's last CP ref */
    IDispatch *sc = NULL;
    if (SUCCEEDED(CoCreateInstance(&kCLSID_ScriptControl, NULL, CLSCTX_INPROC_SERVER, &kIID_IDispatch, (void **)&sc)) && sc) {
        IConnectionPointContainer *cpc = NULL;
        if (SUCCEEDED(IDispatch_QueryInterface(sc, &IID_IConnectionPointContainer, (void **)&cpc)) && cpc) {
            IConnectionPoint *cp = NULL;
            if (SUCCEEDED(IConnectionPointContainer_FindConnectionPoint(cpc, &kDIID_DScriptCtrlSource, &cp)) && cp) {
                ReentrantSink rs = { g_rs_vtbl, cp, 0 };
                DWORD ck = 0;
                HRESULT hr = IConnectionPoint_Advise(cp, (IUnknown *)&rs, &ck);
                CHECK(hr == S_OK && ck != 0 && rs.released == 1, "SC CP Advise re-entrant AddRef safe");
                /* cp ref was already released inside rs_ar */
            }
            IConnectionPointContainer_Release(cpc);
        }
        IDispatch_Release(sc);
    }
#endif
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");

    test_mf_ext_and_video();
    test_winrt_ext();
    test_launcher_ui();
    test_web_script();
    test_review_hardening();

    CoUninitialize();
    printf("passed=%d failed=%d\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_P2_COM_NOTIMPL_W5_1440 OK\n");
        return 0;
    }
    return 1;
}
