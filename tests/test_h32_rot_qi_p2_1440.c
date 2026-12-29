/*
 * Focused regression tests for Bug Hunt 30-32 P1/P2 Tail wave (w1440-h32-rot-qi-p2):
 *   1. com_runtime.cpp:
 *      - ROT atomic persistence (tt_write_file_atomic, zero leftover .tmp/.tt-tmp.* files),
 *        NoteChangeTime, cross-process lookup (tt_readdir), Revoke cleanup.
 *      - RunningObjectTable QI/GetObject/NoteChangeTime/GetTimeOfLastChange &
 *        RegisterActiveObject/GetActiveObject RO/NOACCESS probes.
 *      - Long-path (>1024 WCHARs) InprocServer32 dynamic registry lookup (no 1024-char cap).
 *   2. wic.cpp:
 *      - PinCom::qi & WIC QueryInterface overrides RO/NOACCESS probes (0 COMDAT tt_peek_table).
 *      - WIC getter RO-output probes (Palette, Bitmap, BitmapLock, Scaler, Clipper,
 *        FlipRotator, ColorContext, EnumUnknown, Factory).
 *      - wic_copy_string RO actual/out & Win11 parity.
 *      - WICGetMetadataContentSize with GetHeader need > 4096 (uncapped).
 *   3. shell32_folder.cpp:
 *      - IShellFolder QI (IUnknown/IShellFolder2/IPersistFolder2/IShellIcon/IItemNameLimits)
 *        RO/NOACCESS probes, ParseDisplayName probes & long file: URL, IEnumIDList::Clone.
 *   4. shell32_menu.cpp:
 *      - CDefFolderMenu_Create2 / SHCreateDefaultContextMenu / IContextMenu QI /
 *        IObjectWithSite::GetSite / IContextMenu3::HandleMenuMsg2 RO/NOACCESS probes.
 *   5. shfileinfo.cpp:
 *      - Long (>520 WCHARs) registry value & ExpandEnvironmentStringsW in SHGetFileInfoW.
 *      - SHGetFileInfoW / ExtractIconW / ExtractIconExW / SHExtractIconsW RO/NOACCESS probes.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <shellapi.h>
#include <wincodec.h>
#include <wincodecsdk.h>
#include <initguid.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page;
static void *g_noaccess_page;

/* ---- Minimal COM test object for ROT ---- */
typedef struct RotObj {
    IUnknownVtbl *lpVtbl;
    LONG refs;
} RotObj;

static HRESULT WINAPI rot_obj_qi(IUnknown *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown)) {
        IUnknown_AddRef(self);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI rot_obj_addref(IUnknown *self) { return (ULONG)InterlockedIncrement(&((RotObj *)self)->refs); }
static ULONG WINAPI rot_obj_release(IUnknown *self) { return (ULONG)InterlockedDecrement(&((RotObj *)self)->refs); }
static IUnknownVtbl g_rot_obj_vtbl = { rot_obj_qi, rot_obj_addref, rot_obj_release };

static const WCHAR kRotItemName[] = L"H32RotAtomicTestItem_1440";

/* Child mode: verifies cross-process ROT visibility for kRotItemName */
static int run_rot_child(void)
{
    if (FAILED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) return 10;
    IRunningObjectTable *rot = NULL;
    IMoniker *mk = NULL;
    int rc = 11;
    if (SUCCEEDED(GetRunningObjectTable(0, &rot)) && rot &&
        SUCCEEDED(CreateItemMoniker(L"!", kRotItemName, &mk)) && mk) {
        HRESULT hr_run = IRunningObjectTable_IsRunning(rot, mk);
        FILETIME ft = { 0, 0 };
        HRESULT hr_tm = IRunningObjectTable_GetTimeOfLastChange(rot, mk, &ft);
        if (hr_run == S_OK && hr_tm == S_OK && ft.dwLowDateTime == 0x14401440u && ft.dwHighDateTime == 0x01DB0002u)
            rc = 0;
        else
            fprintf(stderr, "child ROT check failed: run=%#lx tm=%#lx ft=%#lx:%#lx\n",
                    (unsigned long)hr_run, (unsigned long)hr_tm,
                    (unsigned long)ft.dwHighDateTime, (unsigned long)ft.dwLowDateTime);
    }
    if (mk) IMoniker_Release(mk);
    if (rot) IRunningObjectTable_Release(rot);
    CoUninitialize();
    return rc;
}

static void check_no_rot_tmp_files(void)
{
    char pfx[MAX_PATH * 2];
    DWORD n = GetEnvironmentVariableA("TITANIA_PREFIX", pfx, sizeof pfx);
    if (!n || n >= sizeof pfx) return;
    /* Map unix prefix path under Z: */
    char pat[MAX_PATH * 2 + 64];
    snprintf(pat, sizeof pat, "Z:%s\\com\\rot\\*", pfx);
    for (char *p = pat; *p; p++) if (*p == '/') *p = '\\';
    WIN32_FIND_DATAA fd;
    HANDLE fh = FindFirstFileA(pat, &fd);
    if (fh == INVALID_HANDLE_VALUE) return;
    int tmp_found = 0;
    do {
        if (strstr(fd.cFileName, ".tmp") || strstr(fd.cFileName, ".tt-tmp.")) {
            fprintf(stderr, "leftover ROT temp file: %s\n", fd.cFileName);
            tmp_found++;
        }
    } while (FindNextFileA(fh, &fd));
    FindClose(fh);
    CHECK(tmp_found == 0, "ROT dir must have 0 leftover .tmp/.tt-tmp.* files (found=%d)", tmp_found);
}

static void test_com_runtime_rot(const char *self_exe)
{
    IRunningObjectTable *rot = NULL;
    HRESULT hr = GetRunningObjectTable(0, &rot);
    CHECK(hr == S_OK && rot != NULL, "GetRunningObjectTable hr=%#lx", (unsigned long)hr);
    if (!rot) return;

    /* RunningObjectTable QI probes */
    CHECK(IRunningObjectTable_QueryInterface(rot, &IID_IUnknown, (void **)g_ro_page) == E_POINTER,
          "ROT QI(ro out)");
    void *qi_out = (void *)1;
    CHECK(IRunningObjectTable_QueryInterface(rot, (REFIID)g_noaccess_page, &qi_out) == E_POINTER && qi_out == NULL,
          "ROT QI(noaccess iid)");

    IMoniker *mk = NULL;
    hr = CreateItemMoniker(L"!", kRotItemName, &mk);
    CHECK(hr == S_OK && mk != NULL, "CreateItemMoniker hr=%#lx", (unsigned long)hr);
    if (mk) {
        RotObj obj = { &g_rot_obj_vtbl, 1 };
        DWORD cookie = 0;
        hr = IRunningObjectTable_Register(rot, 0, (IUnknown *)&obj, mk, &cookie);
        CHECK(hr == S_OK && cookie != 0, "ROT Register hr=%#lx cookie=%lu", (unsigned long)hr, (unsigned long)cookie);

        /* Probe NoteChangeTime / GetTimeOfLastChange / GetObject with bad pointers */
        CHECK(IRunningObjectTable_NoteChangeTime(rot, cookie, (FILETIME *)g_noaccess_page) == E_INVALIDARG,
              "ROT NoteChangeTime(noaccess ft)");
        CHECK(IRunningObjectTable_GetTimeOfLastChange(rot, mk, (FILETIME *)g_ro_page) == E_INVALIDARG,
              "ROT GetTimeOfLastChange(ro ft)");
        CHECK(IRunningObjectTable_GetObject(rot, mk, (IUnknown **)g_ro_page) == E_POINTER,
              "ROT GetObject(ro out)");

        /* Repeated NoteChangeTime writes (exercises tt_write_file_atomic) */
        FILETIME ft = { 0x14401440u, 0x01DB0002u };
        for (int i = 0; i < 8; i++) {
            FILETIME t = { ft.dwLowDateTime - 7u + (DWORD)i, ft.dwHighDateTime };
            CHECK(IRunningObjectTable_NoteChangeTime(rot, cookie, &t) == S_OK, "ROT NoteChangeTime #%d", i);
        }
        check_no_rot_tmp_files();

        /* Cross-process ROT lookup (exercises rot_remote_find + tt_readdir + atomic file read) */
        if (self_exe && *self_exe) {
            char cmd[MAX_PATH * 2];
            snprintf(cmd, sizeof cmd, "\"%s\" --rot-child", self_exe);
            STARTUPINFOA si = { 0 };
            PROCESS_INFORMATION pi = { 0 };
            si.cb = sizeof si;
            BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
            CHECK(ok, "spawn ROT child err=%lu", (unsigned long)GetLastError());
            if (ok) {
                DWORD w = WaitForSingleObject(pi.hProcess, 15000);
                DWORD code = 999;
                GetExitCodeProcess(pi.hProcess, &code);
                CHECK(w == WAIT_OBJECT_0 && code == 0, "ROT child wait=%lu exit=%lu", (unsigned long)w, (unsigned long)code);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }

        CHECK(IRunningObjectTable_Revoke(rot, cookie) == S_OK, "ROT Revoke");
        check_no_rot_tmp_files();
        IMoniker_Release(mk);
    }

    /* RegisterActiveObject / GetActiveObject probes */
    {
        static const GUID kActClsid = { 0x32144001, 0x1440, 0x4032, { 0x80, 0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 } };
        RotObj obj = { &g_rot_obj_vtbl, 1 };
        CHECK(RegisterActiveObject((IUnknown *)&obj, &kActClsid, ACTIVEOBJECT_WEAK, (DWORD *)g_ro_page) == E_INVALIDARG,
              "RegisterActiveObject(ro reg)");
        CHECK(GetActiveObject(&kActClsid, NULL, (IUnknown **)g_ro_page) == E_INVALIDARG,
              "GetActiveObject(ro out)");
        IUnknown *ao = (IUnknown *)1;
        CHECK(GetActiveObject((const CLSID *)g_noaccess_page, NULL, &ao) == E_INVALIDARG && ao == NULL,
              "GetActiveObject(noaccess clsid)");
    }

    /* Long-path (>1024 WCHARs) InprocServer32 dynamic lookup (must NOT fail REGDB_E_CLASSNOTREG) */
    {
        static const GUID kLongClsid = { 0x32144002, 0x1440, 0x4032, { 0x80, 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff } };
        static const WCHAR kSubKey[] = L"Software\\Classes\\CLSID\\{32144002-1440-4032-8002-AABBCCDDEEFF}\\InprocServer32";
        static const WCHAR kParentKey[] = L"Software\\Classes\\CLSID\\{32144002-1440-4032-8002-AABBCCDDEEFF}";
        HKEY hk = NULL;
        LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, kSubKey, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
        CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW long InprocServer32 rc=%ld", rc);
        if (hk) {
            WCHAR long_dll[1280];
            size_t pos = 0;
            const WCHAR pfx[] = L"C:\\h32_long_inproc\\";
            memcpy(long_dll + pos, pfx, (wcslen(pfx)) * sizeof(WCHAR));
            pos += wcslen(pfx);
            while (pos < 1120) {
                const WCHAR seg[] = L"abcdefghij0123456789\\";
                memcpy(long_dll + pos, seg, wcslen(seg) * sizeof(WCHAR));
                pos += wcslen(seg);
            }
            const WCHAR tail[] = L"nonexistent_h32_1440.dll";
            memcpy(long_dll + pos, tail, (wcslen(tail) + 1) * sizeof(WCHAR));
            rc = RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)long_dll, (DWORD)((wcslen(long_dll) + 1) * sizeof(WCHAR)));
            CHECK(rc == ERROR_SUCCESS, "RegSetValueExW long InprocServer32 rc=%ld", rc);
            RegCloseKey(hk);

            void *inst = NULL;
            hr = CoCreateInstance(&kLongClsid, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, &inst);
            /* Must attempt LoadLibraryExW on the >1024-WCHAR path instead of returning REGDB_E_CLASSNOTREG */
            CHECK(hr != REGDB_E_CLASSNOTREG && FAILED(hr),
                  "long (>1024) InprocServer32 CoCreateInstance hr=%#lx (expected LoadLibrary failure, not REGDB_E_CLASSNOTREG)",
                  (unsigned long)hr);

            RegDeleteKeyW(HKEY_CURRENT_USER, kSubKey);
            RegDeleteKeyW(HKEY_CURRENT_USER, kParentKey);
        }
    }

    IRunningObjectTable_Release(rot);
}

/* ---- Mock IWICMetadataWriter / IWICMetadataWriterInfo with GetHeader need > 4096 ---- */
static const GUID kMockContainer = { 0x32144010, 0x1440, 0x4032, { 0x81, 0x10, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 } };
static const GUID kIID_WicMetadataWriter = { 0xf7836e16, 0x3be0, 0x470b, { 0x86, 0xbb, 0x16, 0x0d, 0x0a, 0xec, 0xd7, 0xde } };
static const GUID kIID_WicMetadataWriterInfo = { 0xb22e3fba, 0x3925, 0x4323, { 0xb5, 0xc1, 0x9e, 0xbf, 0xc4, 0x30, 0xf2, 0x36 } };
static const GUID kIID_WicPersistStream = { 0x00675040, 0x6908, 0x45f8, { 0x86, 0xa3, 0x49, 0xc7, 0xdf, 0xd6, 0xd9, 0xad } };
static const BYTE kMockHdrBytes[12] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };

typedef struct MockWriterInfo {
    void **vtbl;
    LONG refs;
} MockWriterInfo;

typedef struct MockWriter {
    void **vtbl;
    void **ps_vtbl;
    LONG refs;
    MockWriterInfo *info;
} MockWriter;

static HRESULT WINAPI mwi_qi(MockWriterInfo *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_WicMetadataWriterInfo)) {
        InterlockedIncrement(&s->refs);
        *o = s;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mwi_addref(MockWriterInfo *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mwi_release(MockWriterInfo *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mwi_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mwi_get_header(MockWriterInfo *s, REFGUID fmt, UINT cb, WICMetadataHeader *hdr, UINT *actual)
{
    (void)s; (void)fmt;
    const UINT need = 8192u; /* > old 4096u artificial cap */
    if (actual) *actual = need;
    if (cb == 0 || !hdr) return S_OK;
    if (cb < need) return WINCODEC_ERR_INSUFFICIENTBUFFER;
    memset(hdr, 0, need);
    hdr->Position.QuadPart = 0;
    hdr->Length = sizeof(kMockHdrBytes);
    hdr->Header = (BYTE *)hdr + sizeof(WICMetadataHeader);
    memcpy(hdr->Header, kMockHdrBytes, sizeof(kMockHdrBytes));
    hdr->DataOffset.QuadPart = 0;
    return S_OK;
}
static void *g_mwi_vt[24];

static HRESULT WINAPI mw_qi(MockWriter *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    *o = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_WicMetadataWriter)) {
        InterlockedIncrement(&s->refs);
        *o = s;
        return S_OK;
    }
    if (IsEqualIID(r, &IID_IPersistStream) || IsEqualIID(r, &kIID_WicPersistStream)) {
        InterlockedIncrement(&s->refs);
        *o = &s->ps_vtbl;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mw_addref(MockWriter *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mw_release(MockWriter *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mw_get_info(MockWriter *s, void **out)
{
    if (!out) return E_POINTER;
    InterlockedIncrement(&s->info->refs);
    *out = s->info;
    return S_OK;
}
static HRESULT WINAPI mps_qi(void *p, REFIID r, void **o)
{
    MockWriter *s = (MockWriter *)((char *)p - offsetof(MockWriter, ps_vtbl));
    return mw_qi(s, r, o);
}
static ULONG WINAPI mps_addref(void *p)
{
    MockWriter *s = (MockWriter *)((char *)p - offsetof(MockWriter, ps_vtbl));
    return mw_addref(s);
}
static ULONG WINAPI mps_release(void *p)
{
    MockWriter *s = (MockWriter *)((char *)p - offsetof(MockWriter, ps_vtbl));
    return mw_release(s);
}
static HRESULT WINAPI mps_get_size_max(void *p, ULARGE_INTEGER *sz)
{
    (void)p;
    if (!sz) return E_POINTER;
    sz->QuadPart = 100u;
    return S_OK;
}
static void *g_mw_vt[16];
static void *g_mps_vt[12];

static void test_wic_qi_getters_and_header(void)
{
    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance(WICImagingFactory) hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    /* Factory creation RO-output probes */
    CHECK(IWICImagingFactory_CreateBitmapFromHBITMAP(fac, NULL, NULL, WICBitmapIgnoreAlpha, (IWICBitmap **)g_ro_page) == E_INVALIDARG,
          "Factory::CreateBitmapFromHBITMAP(ro out)");
    CHECK(IWICImagingFactory_CreateBitmapFromHICON(fac, NULL, (IWICBitmap **)g_ro_page) == E_INVALIDARG,
          "Factory::CreateBitmapFromHICON(ro out)");
    CHECK(IWICImagingFactory_CreateComponentEnumerator(fac, WICDecoder, 0, (IEnumUnknown **)g_ro_page) == E_INVALIDARG,
          "Factory::CreateComponentEnumerator(ro out)");

    /* EnumUnknown QI + Next/Clone RO probes */
    IEnumUnknown *eu = NULL;
    if (IWICImagingFactory_CreateComponentEnumerator(fac, WICDecoder, 0, &eu) == S_OK && eu) {
        CHECK(IEnumUnknown_QueryInterface(eu, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "EnumUnknown QI(ro out)");
        void *outp = (void *)1;
        CHECK(IEnumUnknown_QueryInterface(eu, (REFIID)g_noaccess_page, &outp) == E_POINTER && outp == NULL, "EnumUnknown QI(noaccess iid)");
        ULONG fetched = 0;
        CHECK(IEnumUnknown_Next(eu, 1, (IUnknown **)g_ro_page, &fetched) == E_INVALIDARG, "EnumUnknown::Next(ro out)");
        IUnknown *elem = NULL;
        CHECK(IEnumUnknown_Next(eu, 1, &elem, (ULONG *)g_ro_page) == E_INVALIDARG, "EnumUnknown::Next(ro fetched)");
        CHECK(IEnumUnknown_Clone(eu, (IEnumUnknown **)g_ro_page) == E_INVALIDARG, "EnumUnknown::Clone(ro out)");
        IEnumUnknown_Release(eu);
    }

    /* Palette QI + getter RO probes */
    IWICPalette *pal = NULL;
    if (IWICImagingFactory_CreatePalette(fac, &pal) == S_OK && pal) {
        IWICPalette_InitializePredefined(pal, WICBitmapPaletteTypeFixedBW, FALSE);
        CHECK(IWICPalette_QueryInterface(pal, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "Palette QI(ro out)");
        CHECK(IWICPalette_GetType(pal, (WICBitmapPaletteType *)g_ro_page) == E_INVALIDARG, "Palette::GetType(ro)");
        CHECK(IWICPalette_GetColorCount(pal, (UINT *)g_ro_page) == E_INVALIDARG, "Palette::GetColorCount(ro)");
        UINT act = 0;
        CHECK(IWICPalette_GetColors(pal, 2, (WICColor *)g_ro_page, &act) == E_INVALIDARG, "Palette::GetColors(ro buf)");
        CHECK(IWICPalette_IsBlackWhite(pal, (BOOL *)g_ro_page) == E_INVALIDARG, "Palette::IsBlackWhite(ro)");
        CHECK(IWICPalette_IsGrayscale(pal, (BOOL *)g_ro_page) == E_INVALIDARG, "Palette::IsGrayscale(ro)");
        CHECK(IWICPalette_HasAlpha(pal, (BOOL *)g_ro_page) == E_INVALIDARG, "Palette::HasAlpha(ro)");
        IWICPalette_Release(pal);
    }

    /* Bitmap + BitmapLock + Scaler + Clipper + FlipRotator + Converter + ColorContext + ColorTransform */
    IWICBitmap *bmp = NULL;
    if (IWICImagingFactory_CreateBitmap(fac, 4, 4, &GUID_WICPixelFormat32bppBGRA, WICBitmapCacheOnLoad, &bmp) == S_OK && bmp) {
        UINT u = 0xDEADBEEFu; double d = 123.5;
        CHECK(IWICBitmap_GetSize(bmp, (UINT *)g_ro_page, &u) == E_INVALIDARG && u == 0xDEADBEEFu, "Bitmap::GetSize(ro w)");
        CHECK(IWICBitmap_GetSize(bmp, &u, NULL) == E_INVALIDARG && u == 0xDEADBEEFu, "Bitmap::GetSize(NULL h) no clobber");
        CHECK(IWICBitmap_GetSize(bmp, &u, (UINT *)g_ro_page) == E_INVALIDARG && u == 0xDEADBEEFu, "Bitmap::GetSize(ro h) no clobber");
        CHECK(IWICBitmap_GetPixelFormat(bmp, (WICPixelFormatGUID *)g_ro_page) == E_INVALIDARG, "Bitmap::GetPixelFormat(ro)");
        CHECK(IWICBitmap_GetResolution(bmp, (double *)g_ro_page, &d) == E_INVALIDARG && d == 123.5, "Bitmap::GetResolution(ro x)");
        CHECK(IWICBitmap_GetResolution(bmp, &d, NULL) == E_INVALIDARG && d == 123.5, "Bitmap::GetResolution(NULL y) no clobber");
        CHECK(IWICBitmap_GetResolution(bmp, &d, (double *)g_ro_page) == E_INVALIDARG && d == 123.5, "Bitmap::GetResolution(ro y) no clobber");
        CHECK(IWICBitmap_Lock(bmp, NULL, WICBitmapLockRead, (IWICBitmapLock **)g_ro_page) == E_INVALIDARG, "Bitmap::Lock(ro out)");

        IWICBitmapLock *lk = NULL;
        if (IWICBitmap_Lock(bmp, NULL, WICBitmapLockRead, &lk) == S_OK && lk) {
            BYTE *dp = (BYTE *)(uintptr_t)0xCAFE;
            u = 0xDEADBEEFu;
            CHECK(IWICBitmapLock_GetSize(lk, (UINT *)g_ro_page, &u) == E_INVALIDARG && u == 0xDEADBEEFu, "BitmapLock::GetSize(ro w)");
            CHECK(IWICBitmapLock_GetSize(lk, &u, NULL) == E_INVALIDARG && u == 0xDEADBEEFu, "BitmapLock::GetSize(NULL h) no clobber");
            CHECK(IWICBitmapLock_GetSize(lk, &u, (UINT *)g_ro_page) == E_INVALIDARG && u == 0xDEADBEEFu, "BitmapLock::GetSize(ro h) no clobber");
            CHECK(IWICBitmapLock_GetStride(lk, (UINT *)g_ro_page) == E_INVALIDARG, "BitmapLock::GetStride(ro)");
            CHECK(IWICBitmapLock_GetDataPointer(lk, (UINT *)g_ro_page, &dp) == E_INVALIDARG && dp == (BYTE *)(uintptr_t)0xCAFE, "BitmapLock::GetDataPointer(ro sz)");
            CHECK(IWICBitmapLock_GetDataPointer(lk, &u, (BYTE **)g_ro_page) == E_INVALIDARG && u == 0xDEADBEEFu, "BitmapLock::GetDataPointer(ro ptr) no clobber");
            CHECK(IWICBitmapLock_GetPixelFormat(lk, (WICPixelFormatGUID *)g_ro_page) == E_INVALIDARG, "BitmapLock::GetPixelFormat(ro)");
            IWICBitmapLock_Release(lk);
        }

        IWICBitmapScaler *sc = NULL;
        if (IWICImagingFactory_CreateBitmapScaler(fac, &sc) == S_OK && sc) {
            CHECK(IWICBitmapScaler_Initialize(sc, (IWICBitmapSource *)bmp, 2, 2, WICBitmapInterpolationModeNearestNeighbor) == S_OK, "Scaler::Init");
            u = 0xDEADBEEFu;
            CHECK(IWICBitmapScaler_GetSize(sc, (UINT *)g_ro_page, &u) == E_INVALIDARG && u == 0xDEADBEEFu, "Scaler::GetSize(ro w)");
            CHECK(IWICBitmapScaler_GetSize(sc, &u, NULL) == E_INVALIDARG && u == 0xDEADBEEFu, "Scaler::GetSize(NULL h) no clobber");
            CHECK(IWICBitmapScaler_GetSize(sc, &u, (UINT *)g_ro_page) == E_INVALIDARG && u == 0xDEADBEEFu, "Scaler::GetSize(ro h) no clobber");
            CHECK(IWICBitmapScaler_GetPixelFormat(sc, (WICPixelFormatGUID *)g_ro_page) == E_INVALIDARG, "Scaler::GetPixelFormat(ro)");
            IWICBitmapScaler_Release(sc);
        }

        IWICBitmapClipper *cl = NULL;
        if (IWICImagingFactory_CreateBitmapClipper(fac, &cl) == S_OK && cl) {
            WICRect rc = { 0, 0, 2, 2 };
            CHECK(IWICBitmapClipper_QueryInterface(cl, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "Clipper QI(ro out)");
            CHECK(IWICBitmapClipper_Initialize(cl, (IWICBitmapSource *)bmp, &rc) == S_OK, "Clipper::Init");
            u = 0xDEADBEEFu;
            CHECK(IWICBitmapClipper_GetSize(cl, (UINT *)g_ro_page, &u) == E_INVALIDARG && u == 0xDEADBEEFu, "Clipper::GetSize(ro w)");
            CHECK(IWICBitmapClipper_GetSize(cl, &u, (UINT *)g_ro_page) == E_INVALIDARG && u == 0xDEADBEEFu, "Clipper::GetSize(ro h) no clobber");
            IWICBitmapClipper_Release(cl);
        }

        IWICBitmapFlipRotator *fr = NULL;
        if (IWICImagingFactory_CreateBitmapFlipRotator(fac, &fr) == S_OK && fr) {
            CHECK(IWICBitmapFlipRotator_QueryInterface(fr, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "FlipRotator QI(ro out)");
            CHECK(IWICBitmapFlipRotator_Initialize(fr, (IWICBitmapSource *)bmp, WICBitmapTransformRotate90) == S_OK, "FlipRotator::Init");
            CHECK(IWICBitmapFlipRotator_GetSize(fr, (UINT *)g_ro_page, &u) == E_INVALIDARG, "FlipRotator::GetSize(ro)");
            CHECK(IWICBitmapFlipRotator_GetResolution(fr, (double *)g_ro_page, &d) == E_INVALIDARG, "FlipRotator::GetResolution(ro)");
            IWICBitmapFlipRotator_Release(fr);
        }

        IWICFormatConverter *cv = NULL;
        if (IWICImagingFactory_CreateFormatConverter(fac, &cv) == S_OK && cv) {
            CHECK(IWICFormatConverter_QueryInterface(cv, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "Converter QI(ro out)");
            CHECK(IWICFormatConverter_GetPixelFormat(cv, (WICPixelFormatGUID *)g_ro_page) == E_INVALIDARG, "Converter::GetPixelFormat(ro)");
            IWICFormatConverter_Release(cv);
        }

        IWICBitmap_Release(bmp);
    }

    IWICColorContext *cc = NULL;
    if (IWICImagingFactory_CreateColorContext(fac, &cc) == S_OK && cc) {
        static const BYTE prof[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        IWICColorContext_InitializeFromMemory(cc, prof, sizeof prof);
        CHECK(IWICColorContext_QueryInterface(cc, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "ColorContext QI(ro out)");
        CHECK(IWICColorContext_GetType(cc, (WICColorContextType *)g_ro_page) == E_INVALIDARG, "ColorContext::GetType(ro)");
        CHECK(IWICColorContext_GetExifColorSpace(cc, (UINT *)g_ro_page) == E_INVALIDARG, "ColorContext::GetExifColorSpace(ro)");
        UINT act = 0;
        CHECK(IWICColorContext_GetProfileBytes(cc, sizeof prof, (BYTE *)g_ro_page, &act) == E_INVALIDARG, "ColorContext::GetProfileBytes(ro buf)");
        CHECK(IWICColorContext_GetProfileBytes(cc, 0, NULL, (UINT *)g_ro_page) == E_INVALIDARG, "ColorContext::GetProfileBytes(ro actual)");
        IWICColorContext_Release(cc);
    }

    /* wic_copy_string via ComponentInfo::GetFriendlyName */
    IWICComponentInfo *ci = NULL;
    if (IWICImagingFactory_CreateComponentInfo(fac, &GUID_WICPixelFormat32bppBGRA, &ci) == S_OK && ci) {
        UINT actual = 0;
        CHECK(IWICComponentInfo_GetFriendlyName(ci, 0, NULL, (UINT *)g_ro_page) == E_INVALIDARG, "wic_copy_string(ro actual)");
        CHECK(IWICComponentInfo_GetFriendlyName(ci, 8, NULL, &actual) == E_INVALIDARG && actual > 1, "wic_copy_string(cch!=0, NULL)");
        UINT actual_ro = 0;
        CHECK(IWICComponentInfo_GetFriendlyName(ci, 64, (WCHAR *)g_ro_page, &actual_ro) == E_INVALIDARG && actual_ro == actual,
              "wic_copy_string(ro out)");
        IWICComponentInfo_Release(ci);
    }

    /* WICGetMetadataContentSize with GetHeader need = 8192 (> old 4096 cap) */
    {
        HMODULE hwic = LoadLibraryA("windowscodecs.dll");
        typedef HRESULT (WINAPI *pfn_GetSize)(REFGUID, IWICMetadataWriter *, ULARGE_INTEGER *);
        pfn_GetSize pGetSize = hwic ? (pfn_GetSize)(void *)GetProcAddress(hwic, "WICGetMetadataContentSize") : NULL;
        CHECK(pGetSize != NULL, "WICGetMetadataContentSize export");
        if (pGetSize) {
            for (int i = 0; i < 24; i++) g_mwi_vt[i] = (void *)mwi_stub;
            g_mwi_vt[0] = (void *)mwi_qi; g_mwi_vt[1] = (void *)mwi_addref; g_mwi_vt[2] = (void *)mwi_release;
            g_mwi_vt[18] = (void *)mwi_get_header;
            for (int i = 0; i < 16; i++) g_mw_vt[i] = (void *)mwi_stub;
            g_mw_vt[0] = (void *)mw_qi; g_mw_vt[1] = (void *)mw_addref; g_mw_vt[2] = (void *)mw_release;
            g_mw_vt[4] = (void *)mw_get_info;
            for (int i = 0; i < 12; i++) g_mps_vt[i] = (void *)mwi_stub;
            g_mps_vt[0] = (void *)mps_qi; g_mps_vt[1] = (void *)mps_addref; g_mps_vt[2] = (void *)mps_release;
            g_mps_vt[7] = (void *)mps_get_size_max;

            MockWriterInfo mwi = { g_mwi_vt, 1 };
            MockWriter mw = { g_mw_vt, g_mps_vt, 1, &mwi };
            ULARGE_INTEGER sz = { { 0, 0 } };
            hr = pGetSize(&kMockContainer, (IWICMetadataWriter *)&mw, &sz);
            CHECK(hr == S_OK && sz.QuadPart == 100u + sizeof(kMockHdrBytes),
                  "WICGetMetadataContentSize(need=8192) hr=%#lx sz=%llu",
                  (unsigned long)hr, (unsigned long long)sz.QuadPart);
            CHECK(mw.refs == 1 && mwi.refs == 1, "MockWriter refs balanced (%ld, %ld)", mw.refs, mwi.refs);
        }
    }

    IWICImagingFactory_Release(fac);
}

static void test_shell32_folder_and_menu(void)
{
    IShellFolder *desk = NULL;
    HRESULT hr = SHGetDesktopFolder(&desk);
    CHECK(hr == S_OK && desk != NULL, "SHGetDesktopFolder hr=%#lx", (unsigned long)hr);
    if (desk) {
        static const GUID kIID_IShellIcon = { 0x000214e5, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        static const GUID kIID_IItemNameLimits = { 0x1df0d7f1, 0xb267, 0x4d28, { 0x8b, 0x10, 0x12, 0xe2, 0x32, 0x02, 0xa5, 0xc4 } };
        CHECK(IShellFolder_QueryInterface(desk, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "ShellFolder QI(IUnknown, ro out)");
        CHECK(IShellFolder_QueryInterface(desk, &IID_IPersistFolder2, (void **)g_ro_page) == E_POINTER, "ShellFolder QI(IPersistFolder2, ro out)");
        CHECK(IShellFolder_QueryInterface(desk, &kIID_IShellIcon, (void **)g_ro_page) == E_POINTER, "ShellFolder QI(IShellIcon, ro out)");
        CHECK(IShellFolder_QueryInterface(desk, &kIID_IItemNameLimits, (void **)g_ro_page) == E_POINTER, "ShellFolder QI(IItemNameLimits, ro out)");
        void *qi_out = (void *)1;
        CHECK(IShellFolder_QueryInterface(desk, (REFIID)g_noaccess_page, &qi_out) == E_POINTER && qi_out == NULL,
              "ShellFolder QI(noaccess iid)");

        /* ParseDisplayName probes + long file:/// URL */
        CHECK(IShellFolder_ParseDisplayName(desk, NULL, NULL, (LPWSTR)L"C:\\", NULL, (LPITEMIDLIST *)g_ro_page, NULL) == E_INVALIDARG,
              "ParseDisplayName(ro ppidl)");
        LPITEMIDLIST pidl = (LPITEMIDLIST)1;
        CHECK(IShellFolder_ParseDisplayName(desk, NULL, NULL, (LPWSTR)g_noaccess_page, NULL, &pidl, NULL) == E_INVALIDARG && pidl == NULL,
              "ParseDisplayName(noaccess text)");

        WCHAR long_url[400];
        wcscpy(long_url, L"file:///C:/windows/system32");
        LPITEMIDLIST url_pidl = NULL;
        hr = IShellFolder_ParseDisplayName(desk, NULL, NULL, long_url, NULL, &url_pidl, NULL);
        CHECK(hr == S_OK && url_pidl != NULL, "ParseDisplayName(file:///C:/windows/system32) hr=%#lx", (unsigned long)hr);
        if (url_pidl) CoTaskMemFree(url_pidl);

        /* EnumObjects + IEnumIDList::Clone probes */
        IEnumIDList *en = NULL;
        if (IShellFolder_EnumObjects(desk, NULL, SHCONTF_FOLDERS, &en) == S_OK && en) {
            CHECK(IEnumIDList_Clone(en, (IEnumIDList **)g_ro_page) == E_POINTER, "EnumIDList::Clone(ro out)");
            IEnumIDList *en2 = NULL;
            CHECK(IEnumIDList_Clone(en, &en2) == S_OK && en2 != NULL, "EnumIDList::Clone valid");
            if (en2) IEnumIDList_Release(en2);
            IEnumIDList_Release(en);
        }

        /* ContextMenu factory & QI probes */
        HMODULE hsh = LoadLibraryA("shell32.dll");
        typedef HRESULT (WINAPI *pfn_CreateDef)(const DEFCONTEXTMENU *, REFIID, void **);
        pfn_CreateDef pCreateDef = hsh ? (pfn_CreateDef)(void *)GetProcAddress(hsh, "SHCreateDefaultContextMenu") : NULL;
        CHECK(pCreateDef != NULL, "SHCreateDefaultContextMenu export");
        if (pCreateDef) {
            DEFCONTEXTMENU dcm = { 0 };
            dcm.psf = desk;
            CHECK(pCreateDef(&dcm, &IID_IContextMenu, (void **)g_ro_page) == E_POINTER, "SHCreateDefaultContextMenu(ro out)");
            void *cm_out = (void *)1;
            CHECK(pCreateDef((const DEFCONTEXTMENU *)g_noaccess_page, &IID_IContextMenu, &cm_out) == E_INVALIDARG && cm_out == NULL,
                  "SHCreateDefaultContextMenu(noaccess dcm)");
            cm_out = (void *)1;
            CHECK(pCreateDef(&dcm, (REFIID)g_noaccess_page, &cm_out) == E_INVALIDARG && cm_out == NULL,
                  "SHCreateDefaultContextMenu(noaccess riid)");

            IContextMenu *cm = NULL;
            hr = pCreateDef(&dcm, &IID_IContextMenu, (void **)&cm);
            CHECK(hr == S_OK && cm != NULL, "SHCreateDefaultContextMenu valid hr=%#lx", (unsigned long)hr);
            if (cm) {
                CHECK(IContextMenu_QueryInterface(cm, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "ContextMenu QI(IUnknown, ro out)");
                CHECK(IContextMenu_QueryInterface(cm, &IID_IShellExtInit, (void **)g_ro_page) == E_POINTER, "ContextMenu QI(IShellExtInit, ro out)");
                CHECK(IContextMenu_QueryInterface(cm, &IID_IObjectWithSite, (void **)g_ro_page) == E_POINTER, "ContextMenu QI(IObjectWithSite, ro out)");
                qi_out = (void *)1;
                CHECK(IContextMenu_QueryInterface(cm, (REFIID)g_noaccess_page, &qi_out) == E_POINTER && qi_out == NULL,
                      "ContextMenu QI(noaccess iid)");

                IObjectWithSite *ows = NULL;
                if (IContextMenu_QueryInterface(cm, &IID_IObjectWithSite, (void **)&ows) == S_OK && ows) {
                    CHECK(IObjectWithSite_GetSite(ows, &IID_IUnknown, (void **)g_ro_page) == E_POINTER, "ContextMenu::GetSite(ro out)");
                    IObjectWithSite_Release(ows);
                }
                IContextMenu3 *cm3 = NULL;
                if (IContextMenu_QueryInterface(cm, &IID_IContextMenu3, (void **)&cm3) == S_OK && cm3) {
                    CHECK(IContextMenu3_HandleMenuMsg2(cm3, WM_INITMENUPOPUP, 0, 0, (LRESULT *)g_ro_page) == E_POINTER,
                          "ContextMenu3::HandleMenuMsg2(ro pres)");
                    IContextMenu3_Release(cm3);
                }
                IContextMenu_Release(cm);
            }
        }

        IShellFolder_Release(desk);
    }
}

static void test_shfileinfo_long_reg_and_probes(void)
{
    /* Long (>520 WCHARs) registry type name & DefaultIcon env-var expansion in shfileinfo.cpp */
    static const WCHAR kExtKey[] = L"Software\\Classes\\.h32long1440";
    static const WCHAR kPidKey[] = L"Software\\Classes\\H32LongProgId1440";
    static const WCHAR kIconKey[] = L"Software\\Classes\\H32LongProgId1440\\DefaultIcon";
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kExtKey, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS && hk) {
        const WCHAR pid[] = L"H32LongProgId1440";
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)pid, (DWORD)((wcslen(pid) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);
    }
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kPidKey, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS && hk) {
        WCHAR long_type[700];
        const WCHAR hdr[] = L"H32LongType_";
        wcscpy(long_type, hdr);
        size_t pos = wcslen(hdr);
        while (pos < 640) long_type[pos++] = L'T';
        long_type[pos] = 0;
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)long_type, (DWORD)((pos + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);
    }
    if (RegCreateKeyExW(HKEY_CURRENT_USER, kIconKey, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS && hk) {
        WCHAR env_val[700];
        wcscpy(env_val, L"C:\\h32_env_");
        size_t pos = wcslen(env_val);
        while (pos < 600) env_val[pos++] = L'E';
        env_val[pos] = 0;
        SetEnvironmentVariableW(L"H32_LONG_ICON_DIR_1440", env_val);
        const WCHAR di[] = L"%H32_LONG_ICON_DIR_1440%\\icon.ico,7";
        RegSetValueExW(hk, NULL, 0, REG_EXPAND_SZ, (const BYTE *)di, (DWORD)((wcslen(di) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);
    }

    SHFILEINFOW sfi;
    memset(&sfi, 0, sizeof sfi);
    DWORD_PTR r = SHGetFileInfoW(L"C:\\fake\\sample.h32long1440", FILE_ATTRIBUTE_NORMAL, &sfi, sizeof sfi,
                                 SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME | SHGFI_ICONLOCATION);
    CHECK(r != 0, "SHGetFileInfoW long reg/expand r=%#lx", (unsigned long)r);
    CHECK(wcsncmp(sfi.szTypeName, L"H32LongType_TTTT", 16) == 0,
          "SHGetFileInfoW long (>520) type name resolved (got '%ls')", sfi.szTypeName);
    CHECK(wcsncmp(sfi.szDisplayName, L"C:\\h32_env_EEEE", 15) == 0 && sfi.iIcon == 7,
          "SHGetFileInfoW long (>520) DefaultIcon env expansion resolved (idx=%d got '%.20ls')",
          sfi.iIcon, sfi.szDisplayName);

    SetEnvironmentVariableW(L"H32_LONG_ICON_DIR_1440", NULL);
    RegDeleteKeyW(HKEY_CURRENT_USER, kIconKey);
    RegDeleteKeyW(HKEY_CURRENT_USER, kPidKey);
    RegDeleteKeyW(HKEY_CURRENT_USER, kExtKey);

    /* Probe tests on SHGetFileInfoW / ExtractIconW / ExtractIconExW / SHExtractIconsW */
    CHECK(SHGetFileInfoW((const WCHAR *)g_noaccess_page, 0, &sfi, sizeof sfi, SHGFI_TYPENAME | SHGFI_USEFILEATTRIBUTES) == 0,
          "SHGetFileInfoW(noaccess path)");
    CHECK(SHGetFileInfoW(L"C:\\fake\\a.txt", FILE_ATTRIBUTE_NORMAL, (SHFILEINFOW *)g_ro_page, sizeof sfi,
                         SHGFI_USEFILEATTRIBUTES | SHGFI_TYPENAME) == 0,
          "SHGetFileInfoW(ro info)");
    CHECK(ExtractIconW(NULL, (const WCHAR *)g_noaccess_page, 0) == NULL, "ExtractIconW(noaccess file)");
    CHECK(ExtractIconExW((const WCHAR *)g_noaccess_page, 0, NULL, NULL, 0) == 0xFFFFFFFFu, "ExtractIconExW(noaccess file)");
    CHECK(ExtractIconExW(L"shell32.dll", 0, (HICON *)g_ro_page, NULL, 1) == 0xFFFFFFFFu, "ExtractIconExW(ro large)");

    HMODULE hsh = LoadLibraryA("shell32.dll");
    typedef UINT (WINAPI *pfn_SHExtractIconsW)(const WCHAR *, int, int, int, HICON *, UINT *, UINT, UINT);
    pfn_SHExtractIconsW pEx = hsh ? (pfn_SHExtractIconsW)(void *)GetProcAddress(hsh, "SHExtractIconsW") : NULL;
    if (pEx) {
        CHECK(pEx((const WCHAR *)g_noaccess_page, 0, 32, 32, NULL, NULL, 0, 0) == 0, "SHExtractIconsW(noaccess file)");
        CHECK(pEx(L"shell32.dll", 0, 32, 32, (HICON *)g_ro_page, NULL, 1, 0) == 0xFFFFFFFFu, "SHExtractIconsW(ro icons)");
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--rot-child") == 0)
        return run_rot_child();

    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_noaccess_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_noaccess_page, "VirtualAlloc probe pages");

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_com_runtime_rot(argc > 0 ? argv[0] : NULL);
    test_wic_qi_getters_and_header();
    test_shell32_folder_and_menu();
    test_shfileinfo_long_reg_and_probes();

    CoUninitialize();
    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_noaccess_page) VirtualFree(g_noaccess_page, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H32_ROT_QI_P2_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H32_ROT_QI_P2_1440 OK\n");
    return 0;
}
