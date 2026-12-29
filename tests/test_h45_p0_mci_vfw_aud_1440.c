/* Regression test for Bug Hunt 45 P0 media/audio fixes:
 *   - H45-MA-03 (src/winmm_mci.cpp): unprobed guest pointer SIGSEGVs across
 *     mciSendCommand/mciSendString/mciGetErrorString/mciGetDeviceID/mciGetYieldProc/put_str,
 *     artificial 256-char cap in mciGetDeviceIDFromElementID*, and non-LAA i386
 *     > 2 GiB host glibc vectors passed to MultiByteToWideChar/WideCharToMultiByte.
 *   - H45-MA-04 (src/msvfw32.cpp): DrawDibDraw / DDF_UPDATE / DrawDibGetBuffer
 *     non-LAA i386 < 2 GiB tt_heap_alloc frame_buf & BITMAPINFO backing.
 *   - H45-MA-05 (src/audio.cpp): EndpointTopology/Connector/Part/MMDevice/DeviceCollection
 *     unprobed COM out-pointers (RO/NOACCESS -> E_POINTER) and StackGuid for
 *     ConnectTo / GetSignalPath QueryInterface AppCalls (< 2 GiB on non-LAA i386).
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <mmsystem.h>
#include <mmdeviceapi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0, g_checks = 0;
#define CHECK(c, ...) do { g_checks++; if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

/* ------------------------------------------------------------------ SEH AV & PAGE_GUARD trap */
static jmp_buf g_jb;
static volatile LONG g_armed = 0;
static volatile LONG g_guard_armed = 0;
static volatile LONG g_guard_hits = 0;
static DWORD g_main_tid = 0;
static DWORD g_last_exc = 0;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (GetCurrentThreadId() != g_main_tid) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (g_guard_armed && code == STATUS_GUARD_PAGE_VIOLATION) {
        g_guard_hits++;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (!g_armed || code != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    g_last_exc = code;
    g_armed = 0;
    longjmp(g_jb, 1);
}

#define EXPECT_AV(call, ...) do { \
    int av_ = 0; g_last_exc = 0; \
    if (!setjmp(g_jb)) { g_armed = 1; (void)(call); } else { av_ = 1; } \
    g_armed = 0; \
    CHECK(av_ && g_last_exc == EXCEPTION_ACCESS_VIOLATION, __VA_ARGS__); \
} while (0)

/* ------------------------------------------------------------------ H45-MA-03: winmm_mci */
static void test_mci(BYTE *ro, BYTE *noacc)
{
    HMODULE winmm = LoadLibraryA("winmm.dll");
    CHECK(winmm != NULL, "LoadLibraryA(winmm.dll)");
    if (!winmm) return;

    typedef MCIERROR (WINAPI *fn_ssA)(LPCSTR, LPSTR, UINT, HWND);
    typedef MCIERROR (WINAPI *fn_ssW)(LPCWSTR, LPWSTR, UINT, HWND);
    typedef MCIERROR (WINAPI *fn_scA)(MCIDEVICEID, UINT, DWORD_PTR, DWORD_PTR);
    typedef MCIERROR (WINAPI *fn_scW)(MCIDEVICEID, UINT, DWORD_PTR, DWORD_PTR);
    typedef BOOL     (WINAPI *fn_esA)(MCIERROR, LPSTR, UINT);
    typedef BOOL     (WINAPI *fn_esW)(MCIERROR, LPWSTR, UINT);
    typedef MCIDEVICEID (WINAPI *fn_gdA)(LPCSTR);
    typedef MCIDEVICEID (WINAPI *fn_gdW)(LPCWSTR);
    typedef MCIDEVICEID (WINAPI *fn_geA)(DWORD, LPCSTR);
    typedef MCIDEVICEID (WINAPI *fn_geW)(DWORD, LPCWSTR);
    typedef void *   (WINAPI *fn_gy)(MCIDEVICEID, DWORD *);

    fn_ssA pSendStrA = (fn_ssA)GetProcAddress(winmm, "mciSendStringA");
    fn_ssW pSendStrW = (fn_ssW)GetProcAddress(winmm, "mciSendStringW");
    fn_scA pSendCmdA = (fn_scA)GetProcAddress(winmm, "mciSendCommandA");
    fn_scW pSendCmdW = (fn_scW)GetProcAddress(winmm, "mciSendCommandW");
    fn_esA pGetErrA  = (fn_esA)GetProcAddress(winmm, "mciGetErrorStringA");
    fn_esW pGetErrW  = (fn_esW)GetProcAddress(winmm, "mciGetErrorStringW");
    fn_gdA pGetDevA  = (fn_gdA)GetProcAddress(winmm, "mciGetDeviceIDA");
    fn_gdW pGetDevW  = (fn_gdW)GetProcAddress(winmm, "mciGetDeviceIDW");
    fn_geA pGetElA   = (fn_geA)GetProcAddress(winmm, "mciGetDeviceIDFromElementIDA");
    fn_geW pGetElW   = (fn_geW)GetProcAddress(winmm, "mciGetDeviceIDFromElementIDW");
    fn_gy  pGetYield = (fn_gy)GetProcAddress(winmm, "mciGetYieldProc");

    CHECK(pSendStrA && pSendStrW && pSendCmdA && pSendCmdW && pGetErrA && pGetErrW &&
          pGetDevA && pGetDevW && pGetElA && pGetElW && pGetYield, "winmm exports");

    /* 1. mciSendStringA/W: RO & NOACCESS ret buffers must return MCIERR_PARAM_OVERFLOW without SIGSEGV */
    CHECK(pSendStrA("sysinfo all quantity open", (LPSTR)ro, 64, NULL) == MCIERR_PARAM_OVERFLOW,
          "mciSendStringA(ro ret)");
    CHECK(pSendStrA("sysinfo all quantity open", (LPSTR)noacc, 64, NULL) == MCIERR_PARAM_OVERFLOW,
          "mciSendStringA(noacc ret)");
    CHECK(pSendStrW(L"sysinfo all quantity open", (LPWSTR)ro, 64, NULL) == MCIERR_PARAM_OVERFLOW,
          "mciSendStringW(ro ret)");
    CHECK(pSendStrW(L"sysinfo all quantity open", (LPWSTR)noacc, 64, NULL) == MCIERR_PARAM_OVERFLOW,
          "mciSendStringW(noacc ret)");

    /* Valid ANSI/Wide mciSendString (verifies internal ACP/UTF-16 put_str/from_a on non-LAA i386) */
    char abuf[64] = "";
    WCHAR wbuf[64] = L"";
    CHECK(pSendStrA("sysinfo all quantity open", abuf, sizeof abuf, NULL) == 0 && strcmp(abuf, "0") == 0,
          "mciSendStringA valid: '%s'", abuf);
    CHECK(pSendStrW(L"sysinfo all quantity open", wbuf, 64, NULL) == 0 && wcscmp(wbuf, L"0") == 0,
          "mciSendStringW valid");

    /* Unreadable cmd raises SEH AV cleanly (no fatal host SIGSEGV) */
    EXPECT_AV(pSendStrA((LPCSTR)noacc, abuf, sizeof abuf, NULL), "mciSendStringA(noacc cmd) AV");
    EXPECT_AV(pSendStrW((LPCWSTR)noacc, wbuf, 64, NULL), "mciSendStringW(noacc cmd) AV");

    /* 2. mciGetErrorStringA/W: RO & NOACCESS buf must return FALSE without SIGSEGV */
    CHECK(!pGetErrA(MCIERR_INVALID_DEVICE_ID, (LPSTR)ro, 64), "mciGetErrorStringA(ro)");
    CHECK(!pGetErrA(MCIERR_INVALID_DEVICE_ID, (LPSTR)noacc, 64), "mciGetErrorStringA(noacc)");
    CHECK(!pGetErrA(0x7FFFu, (LPSTR)ro, 64), "mciGetErrorStringA(unk, ro)");
    CHECK(!pGetErrA(MCIERR_INVALID_DEVICE_ID, (LPSTR)ro, 1), "mciGetErrorStringA(ro, 1)");
    CHECK(!pGetErrW(MCIERR_INVALID_DEVICE_ID, (LPWSTR)ro, 64), "mciGetErrorStringW(ro)");
    CHECK(!pGetErrW(MCIERR_INVALID_DEVICE_ID, (LPWSTR)noacc, 64), "mciGetErrorStringW(noacc)");
    CHECK(!pGetErrW(0x7FFFu, (LPWSTR)ro, 64), "mciGetErrorStringW(unk, ro)");
    CHECK(!pGetErrW(MCIERR_INVALID_DEVICE_ID, (LPWSTR)ro, 1), "mciGetErrorStringW(ro, 1)");

    abuf[0] = 0; wbuf[0] = 0;
    CHECK(pGetErrA(MCIERR_INVALID_DEVICE_ID, abuf, sizeof abuf) && abuf[0] != 0, "mciGetErrorStringA valid");
    CHECK(pGetErrW(MCIERR_INVALID_DEVICE_ID, wbuf, 64) && wbuf[0] != 0, "mciGetErrorStringW valid");

    /* 3. mciGetDeviceIDA/W: open device via ANSI + query via ANSI/Wide + bad pointer raises SEH AV */
    CHECK(pSendStrA("open new type waveaudio alias h45_mci_dev", NULL, 0, NULL) == 0, "open waveaudio");
    MCIDEVICEID id = pGetDevA("h45_mci_dev");
    CHECK(id != 0 && pGetDevW(L"h45_mci_dev") == id, "mciGetDeviceIDA/W id=%u", (unsigned)id);
    EXPECT_AV(pGetDevA((LPCSTR)noacc), "mciGetDeviceIDA(noacc) AV");
    EXPECT_AV(pGetDevW((LPCWSTR)noacc), "mciGetDeviceIDW(noacc) AV");

    /* 4. mciGetDeviceIDFromElementIDA/W: >256-char type string + bad pointer (no 256-char cap crash) */
    char long_a[400];
    WCHAR long_w[400];
    memset(long_a, 'w', 399); long_a[399] = 0;
    for (int i = 0; i < 399; i++) long_w[i] = L'w';
    long_w[399] = 0;
    CHECK(pGetElA(1, long_a) == 0, "mciGetDeviceIDFromElementIDA(>256)");
    CHECK(pGetElW(1, long_w) == 0, "mciGetDeviceIDFromElementIDW(>256)");
    CHECK(pGetElA(1, (LPCSTR)noacc) == 0, "mciGetDeviceIDFromElementIDA(noacc)");
    CHECK(pGetElW(1, (LPCWSTR)noacc) == 0, "mciGetDeviceIDFromElementIDW(noacc)");

    /* 5. mciGetYieldProc: RO & NOACCESS data out-pointer */
    CHECK(pGetYield(id, (DWORD *)ro) == NULL, "mciGetYieldProc(ro)");
    CHECK(pGetYield(id, (DWORD *)noacc) == NULL, "mciGetYieldProc(noacc)");

    /* 6. mciSendCommandA/W: bad OPEN_PARMS / STATUS_PARMS raise SEH AV cleanly & release cmd_lock */
    EXPECT_AV(pSendCmdA(0, MCI_OPEN, MCI_OPEN_TYPE, (DWORD_PTR)noacc), "MCI_OPEN noacc AV");
    MCI_OPEN_PARMSA bad_op = { 0 };
    bad_op.lpstrDeviceType = (LPCSTR)noacc;
    EXPECT_AV(pSendCmdA(0, MCI_OPEN, MCI_OPEN_TYPE, (DWORD_PTR)&bad_op), "MCI_OPEN noacc devtype AV");
    EXPECT_AV(pSendCmdW(id, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)noacc), "MCI_STATUS noacc AV");
    EXPECT_AV(pSendCmdW(id, MCI_STATUS, MCI_STATUS_ITEM, (DWORD_PTR)ro), "MCI_STATUS ro AV");

    /* 7. PAGE_GUARD + VEH EXCEPTION_CONTINUE_EXECUTION on MCI_SYSINFO & MCI_INFO */
    BYTE *gp = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(gp != NULL, "VirtualAlloc(gp)");
    if (gp) {
        DWORD oldp = 0;
        memset(gp, 0, 128);
        VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
        MCI_SYSINFO_PARMSA sys = { 0 };
        sys.lpstrReturn = (LPSTR)gp;
        sys.dwRetSize = 64;
        sys.dwNumber = 1;
        g_guard_hits = 0;
        g_guard_armed = 1;
        MCIERROR se = pSendCmdA(MCI_ALL_DEVICE_ID, MCI_SYSINFO, MCI_SYSINFO_NAME, (DWORD_PTR)&sys);
        g_guard_armed = 0;
        CHECK(se == 0 && g_guard_hits >= 1 && ((char *)gp)[0] != 0,
              "MCI_SYSINFO PAGE_GUARD continue: err=%lu hits=%ld str='%s'", (unsigned long)se, g_guard_hits, (char *)gp);

        memset(gp, 0, 128);
        VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
        MCI_INFO_PARMSA inf = { 0 };
        inf.lpstrReturn = (LPSTR)gp;
        inf.dwRetSize = 64;
        g_guard_hits = 0;
        g_guard_armed = 1;
        MCIERROR ie = pSendCmdA(id, MCI_INFO, MCI_INFO_PRODUCT, (DWORD_PTR)&inf);
        g_guard_armed = 0;
        CHECK(ie == 0 && g_guard_hits >= 1 && strcmp((char *)gp, "WAVE Audio") == 0,
              "MCI_INFO PAGE_GUARD continue: err=%lu hits=%ld str='%s'", (unsigned long)ie, g_guard_hits, (char *)gp);

        /* Short buffer on PAGE_GUARD must still truncate cleanly after continue */
        memset(gp, 0, 128);
        VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp);
        inf.dwRetSize = 5;
        g_guard_hits = 0;
        g_guard_armed = 1;
        ie = pSendCmdA(id, MCI_INFO, MCI_INFO_PRODUCT, (DWORD_PTR)&inf);
        g_guard_armed = 0;
        CHECK(ie == 0 && g_guard_hits >= 1 && strcmp((char *)gp, "WAVE") == 0,
              "MCI_INFO short PAGE_GUARD continue: err=%lu hits=%ld str='%s'", (unsigned long)ie, g_guard_hits, (char *)gp);

        VirtualFree(gp, 0, MEM_RELEASE);
    }

    /* Verify cmd_lock is clean after all AVs */
    CHECK(pSendStrA("close h45_mci_dev", NULL, 0, NULL) == 0, "close waveaudio after AVs");
}

/* ------------------------------------------------------------------ H45-MA-04: msvfw32 DrawDib */
#ifndef DDF_UPDATE
#define DDF_UPDATE 0x0002
#endif

static void test_drawdib(void)
{
    HMODULE vfw = LoadLibraryA("msvfw32.dll");
    CHECK(vfw != NULL, "LoadLibraryA(msvfw32.dll)");
    if (!vfw) return;

    typedef HANDLE (WINAPI *fn_dd_open)(void);
    typedef BOOL   (WINAPI *fn_dd_close)(HANDLE);
    typedef BOOL   (WINAPI *fn_dd_end)(HANDLE);
    typedef BOOL   (WINAPI *fn_dd_draw)(HANDLE, HDC, int, int, int, int, BITMAPINFOHEADER *, void *, int, int, int, int, UINT);
    typedef void * (WINAPI *fn_dd_getbuf)(HANDLE, BITMAPINFOHEADER *, DWORD, DWORD);

    fn_dd_open   pOpen   = (fn_dd_open)GetProcAddress(vfw, "DrawDibOpen");
    fn_dd_close  pClose  = (fn_dd_close)GetProcAddress(vfw, "DrawDibClose");
    fn_dd_end    pEnd    = (fn_dd_end)GetProcAddress(vfw, "DrawDibEnd");
    fn_dd_draw   pDraw   = (fn_dd_draw)GetProcAddress(vfw, "DrawDibDraw");
    fn_dd_getbuf pGetBuf = (fn_dd_getbuf)GetProcAddress(vfw, "DrawDibGetBuffer");
    CHECK(pOpen && pClose && pEnd && pDraw && pGetBuf, "msvfw32 DrawDib exports");
    if (!pOpen || !pClose || !pEnd || !pDraw || !pGetBuf) return;

    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL, "CreateCompatibleDC");
    BITMAPINFO dst_bi;
    memset(&dst_bi, 0, sizeof dst_bi);
    dst_bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    dst_bi.bmiHeader.biWidth = 16;
    dst_bi.bmiHeader.biHeight = 16;
    dst_bi.bmiHeader.biPlanes = 1;
    dst_bi.bmiHeader.biBitCount = 32;
    dst_bi.bmiHeader.biCompression = BI_RGB;
    DWORD *dst_bits = NULL;
    HBITMAP hbmp = CreateDIBSection(hdc, &dst_bi, DIB_RGB_COLORS, (void **)&dst_bits, NULL, 0);
    CHECK(hbmp != NULL && dst_bits != NULL, "CreateDIBSection");
    HGDIOBJ old_bmp = SelectObject(hdc, hbmp);

    BITMAPINFOHEADER src_bi;
    memset(&src_bi, 0, sizeof src_bi);
    src_bi.biSize = sizeof(BITMAPINFOHEADER);
    src_bi.biWidth = 16;
    src_bi.biHeight = 16;
    src_bi.biPlanes = 1;
    src_bi.biBitCount = 32;
    src_bi.biCompression = BI_RGB;
    src_bi.biSizeImage = 16 * 16 * 4;
    DWORD src_bits[16 * 16];
    for (int i = 0; i < 16 * 16; i++) src_bits[i] = 0x00112233u;

    HANDLE hdd = pOpen();
    CHECK(hdd != NULL, "DrawDibOpen");
    if (hdd) {
        /* Normal draw: must succeed on non-LAA i386 (no dib_fetch STATUS_ACCESS_VIOLATION!) */
        BOOL ok = pDraw(hdd, hdc, 0, 0, 16, 16, &src_bi, src_bits, 0, 0, 16, 16, 0);
        CHECK(ok, "DrawDibDraw normal");
        CHECK((dst_bits[0] & 0x00FFFFFFu) == 0x00112233u, "DrawDibDraw pixel=0x%08lx", (unsigned long)dst_bits[0]);

        /* DrawDibGetBuffer must return < 2 GiB guest-accessible memory on non-LAA i386 */
        BITMAPINFOHEADER got_bi;
        memset(&got_bi, 0, sizeof got_bi);
        void *fbuf = pGetBuf(hdd, &got_bi, sizeof got_bi, 0);
        CHECK(fbuf != NULL && got_bi.biWidth == 16 && got_bi.biHeight == 16, "DrawDibGetBuffer");
#if defined(_M_IX86) || defined(__i386__)
        CHECK((uintptr_t)fbuf < 0x80000000u, "DrawDibGetBuffer i386 ptr=0x%lx >= 2 GiB", (unsigned long)(uintptr_t)fbuf);
#endif

        /* DDF_UPDATE redraw from cached frame_buf/bi_out_buf: must also succeed on non-LAA i386 */
        memset(dst_bits, 0, 16 * 16 * 4);
        BOOL ok_upd = pDraw(hdd, hdc, 0, 0, 16, 16, NULL, NULL, 0, 0, 16, 16, DDF_UPDATE);
        CHECK(ok_upd, "DrawDibDraw DDF_UPDATE");
        CHECK((dst_bits[0] & 0x00FFFFFFu) == 0x00112233u, "DrawDibDraw DDF_UPDATE pixel=0x%08lx", (unsigned long)dst_bits[0]);

        CHECK(pEnd(hdd), "DrawDibEnd");
        CHECK(pClose(hdd), "DrawDibClose");
    }

    SelectObject(hdc, old_bmp);
    DeleteObject(hbmp);
    DeleteDC(hdc);
}

/* ------------------------------------------------------------------ H45-MA-05: audio.cpp COM & StackGuid */
DEFINE_GUID(IID_IDeviceTopology_, 0x2A07407E, 0x6497, 0x4A18, 0x97, 0x87, 0x32, 0xF7, 0x9B, 0xD0, 0xD9, 0x8F);
DEFINE_GUID(IID_IConnector_,      0x9C2C4058, 0x23F5, 0x41DE, 0x87, 0x7A, 0xDF, 0x3A, 0xF2, 0x36, 0xA0, 0x9E);
DEFINE_GUID(IID_IPart_,           0xAE2DE0E4, 0x5BCA, 0x4F2D, 0xAA, 0x46, 0x5D, 0x13, 0xF8, 0xFD, 0xB3, 0xA9);

typedef struct MyConn MyConn;
typedef struct MyPart MyPart;
typedef struct MyTopo MyTopo;

struct MyConnVtbl {
    HRESULT (WINAPI *QueryInterface)(MyConn *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MyConn *);
    ULONG   (WINAPI *Release)(MyConn *);
    HRESULT (WINAPI *GetType)(MyConn *, int *);
    HRESULT (WINAPI *GetDataFlow)(MyConn *, int *);
    HRESULT (WINAPI *ConnectTo)(MyConn *, MyConn *);
    HRESULT (WINAPI *Disconnect)(MyConn *);
    HRESULT (WINAPI *IsConnected)(MyConn *, BOOL *);
    HRESULT (WINAPI *GetConnectedTo)(MyConn *, MyConn **);
    HRESULT (WINAPI *GetConnectorIdConnectedTo)(MyConn *, LPWSTR *);
    HRESULT (WINAPI *GetDeviceIdConnectedTo)(MyConn *, LPWSTR *);
};
struct MyConn { const struct MyConnVtbl *lpVtbl; };

struct MyPartVtbl {
    HRESULT (WINAPI *QueryInterface)(MyPart *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MyPart *);
    ULONG   (WINAPI *Release)(MyPart *);
    HRESULT (WINAPI *GetName)(MyPart *, LPWSTR *);
    HRESULT (WINAPI *GetLocalId)(MyPart *, UINT *);
    HRESULT (WINAPI *GetGlobalId)(MyPart *, LPWSTR *);
    HRESULT (WINAPI *GetPartType)(MyPart *, int *);
    HRESULT (WINAPI *GetSubType)(MyPart *, GUID *);
    HRESULT (WINAPI *GetControlInterfaceCount)(MyPart *, UINT *);
    HRESULT (WINAPI *GetControlInterface)(MyPart *, UINT, IUnknown **);
    HRESULT (WINAPI *EnumPartsIncoming)(MyPart *, IUnknown **);
    HRESULT (WINAPI *EnumPartsOutgoing)(MyPart *, IUnknown **);
    HRESULT (WINAPI *GetTopologyObject)(MyPart *, MyTopo **);
    HRESULT (WINAPI *Activate)(MyPart *, DWORD, REFIID, void **);
    HRESULT (WINAPI *RegisterControlChangeCallback)(MyPart *, REFIID, IUnknown *);
    HRESULT (WINAPI *UnregisterControlChangeCallback)(MyPart *, IUnknown *);
};
struct MyPart { const struct MyPartVtbl *lpVtbl; };

struct MyTopoVtbl {
    HRESULT (WINAPI *QueryInterface)(MyTopo *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MyTopo *);
    ULONG   (WINAPI *Release)(MyTopo *);
    HRESULT (WINAPI *GetConnectorCount)(MyTopo *, UINT *);
    HRESULT (WINAPI *GetConnector)(MyTopo *, UINT, MyConn **);
    HRESULT (WINAPI *GetSubunitCount)(MyTopo *, UINT *);
    HRESULT (WINAPI *GetSubunit)(MyTopo *, UINT, IUnknown **);
    HRESULT (WINAPI *GetPartById)(MyTopo *, UINT, MyPart **);
    HRESULT (WINAPI *GetDeviceId)(MyTopo *, LPWSTR *);
    HRESULT (WINAPI *GetSignalPath)(MyTopo *, MyPart *, MyPart *, BOOL, IUnknown **);
};
struct MyTopo { const struct MyTopoVtbl *lpVtbl; };

/* Fake guest IConnector / IPart to capture riid address passed by ConnectTo & GetSignalPath */
static uintptr_t g_con_qi_addr = 0;
static int g_con_qi_matched = 0;
static uintptr_t g_part_qi_addr = 0;
static int g_part_qi_matched = 0;

static HRESULT WINAPI fake_con_QI(MyConn *self, REFIID riid, void **out)
{
    g_con_qi_addr = (uintptr_t)riid;
    if (IsEqualGUID(riid, &IID_IConnector_)) {
        g_con_qi_matched = 1;
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fake_con_Ref(MyConn *self) { (void)self; return 2; }
static HRESULT WINAPI fake_con_GetType(MyConn *s, int *t) { (void)s; *t = 0; return S_OK; }
static HRESULT WINAPI fake_con_GetDataFlow(MyConn *s, int *f) { (void)s; *f = 1; return S_OK; }
static const struct MyConnVtbl g_fake_con_vtbl = {
    fake_con_QI, fake_con_Ref, fake_con_Ref, fake_con_GetType, fake_con_GetDataFlow,
    NULL, NULL, NULL, NULL, NULL, NULL
};
static MyConn g_fake_con = { &g_fake_con_vtbl };

static HRESULT WINAPI fake_part_QI(MyPart *self, REFIID riid, void **out)
{
    g_part_qi_addr = (uintptr_t)riid;
    if (IsEqualGUID(riid, &IID_IPart_)) {
        g_part_qi_matched = 1;
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fake_part_Ref(MyPart *self) { (void)self; return 2; }
static const struct MyPartVtbl g_fake_part_vtbl = {
    fake_part_QI, fake_part_Ref, fake_part_Ref,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};
static MyPart g_fake_part = { &g_fake_part_vtbl };

static void test_audio_com(BYTE *ro, BYTE *noacc)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    IMMDeviceEnumerator *en = NULL;
    hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "CoCreateInstance(MMDeviceEnumerator) hr=0x%lx", (unsigned long)hr);
    if (!en) { CoUninitialize(); return; }

    IMMDeviceCollection *coll = NULL;
    hr = IMMDeviceEnumerator_EnumAudioEndpoints(en, eRender, DEVICE_STATE_ACTIVE, &coll);
    CHECK(hr == S_OK && coll != NULL, "EnumAudioEndpoints hr=0x%lx", (unsigned long)hr);
    if (coll) {
        CHECK(IMMDeviceCollection_GetCount(coll, (UINT *)ro) == E_POINTER, "Collection::GetCount(ro)");
        CHECK(IMMDeviceCollection_GetCount(coll, (UINT *)noacc) == E_POINTER, "Collection::GetCount(noacc)");
        UINT cnt = 0;
        CHECK(IMMDeviceCollection_GetCount(coll, &cnt) == S_OK && cnt >= 1, "Collection::GetCount valid cnt=%u", cnt);
        CHECK(IMMDeviceCollection_Item(coll, 0, (IMMDevice **)ro) == E_POINTER, "Collection::Item(0, ro)");
        CHECK(IMMDeviceCollection_Item(coll, 0, (IMMDevice **)noacc) == E_POINTER, "Collection::Item(0, noacc)");
        CHECK(IMMDeviceCollection_Item(coll, 9999, (IMMDevice **)ro) == E_POINTER, "Collection::Item(oob, ro)");

        IMMDevice *dev = NULL;
        hr = IMMDeviceCollection_Item(coll, 0, &dev);
        CHECK(hr == S_OK && dev != NULL, "Collection::Item(0) hr=0x%lx", (unsigned long)hr);
        if (dev) {
            CHECK(IMMDevice_OpenPropertyStore(dev, STGM_READ, (IPropertyStore **)ro) == E_POINTER, "MMDevice::OpenPropertyStore(ro)");
            CHECK(IMMDevice_OpenPropertyStore(dev, STGM_READ, (IPropertyStore **)noacc) == E_POINTER, "MMDevice::OpenPropertyStore(noacc)");
            CHECK(IMMDevice_OpenPropertyStore(dev, 99, (IPropertyStore **)ro) == E_INVALIDARG, "MMDevice::OpenPropertyStore(bad access)");
            CHECK(IMMDevice_GetId(dev, (LPWSTR *)ro) == E_POINTER, "MMDevice::GetId(ro)");
            CHECK(IMMDevice_GetId(dev, (LPWSTR *)noacc) == E_POINTER, "MMDevice::GetId(noacc)");
            CHECK(IMMDevice_GetState(dev, (DWORD *)ro) == E_POINTER, "MMDevice::GetState(ro)");
            CHECK(IMMDevice_GetState(dev, (DWORD *)noacc) == E_POINTER, "MMDevice::GetState(noacc)");

            IMMEndpoint *ep = NULL;
            CHECK(IMMDevice_QueryInterface(dev, &IID_IMMEndpoint, (void **)ro) == E_POINTER, "MMDevice::QI(IMMEndpoint, ro)");
            CHECK(IMMDevice_QueryInterface(dev, &IID_IMMEndpoint, (void **)&ep) == S_OK && ep, "MMDevice::QI(IMMEndpoint)");
            if (ep) {
                CHECK(IMMEndpoint_GetDataFlow(ep, (EDataFlow *)ro) == E_POINTER, "Endpoint::GetDataFlow(ro)");
                CHECK(IMMEndpoint_GetDataFlow(ep, (EDataFlow *)noacc) == E_POINTER, "Endpoint::GetDataFlow(noacc)");
                IMMEndpoint_Release(ep);
            }

            CHECK(IMMDevice_Activate(dev, &IID_IDeviceTopology_, CLSCTX_ALL, NULL, (void **)ro) == E_POINTER, "MMDevice::Activate(ro)");
            MyTopo *topo = NULL;
            hr = IMMDevice_Activate(dev, &IID_IDeviceTopology_, CLSCTX_ALL, NULL, (void **)&topo);
            CHECK(hr == S_OK && topo != NULL, "MMDevice::Activate(IDeviceTopology) hr=0x%lx", (unsigned long)hr);
            if (topo) {
                CHECK(topo->lpVtbl->GetConnectorCount(topo, (UINT *)ro) == E_POINTER, "Topo::GetConnectorCount(ro)");
                CHECK(topo->lpVtbl->GetConnector(topo, 0, (MyConn **)ro) == E_POINTER, "Topo::GetConnector(ro)");
                CHECK(topo->lpVtbl->GetSubunitCount(topo, (UINT *)ro) == E_POINTER, "Topo::GetSubunitCount(ro)");
                CHECK(topo->lpVtbl->GetSubunit(topo, 0, (IUnknown **)ro) == E_POINTER, "Topo::GetSubunit(ro)");
                CHECK(topo->lpVtbl->GetPartById(topo, 0x00010000u, (MyPart **)ro) == E_POINTER, "Topo::GetPartById(ro)");
                CHECK(topo->lpVtbl->GetDeviceId(topo, (LPWSTR *)ro) == E_POINTER, "Topo::GetDeviceId(ro)");
                CHECK(topo->lpVtbl->GetSignalPath(topo, &g_fake_part, &g_fake_part, FALSE, (IUnknown **)ro) == E_POINTER, "Topo::GetSignalPath(ro)");

                /* StackGuid check for GetSignalPath -> guest IPart::QueryInterface */
                IUnknown *plist = NULL;
                g_part_qi_addr = 0; g_part_qi_matched = 0;
                hr = topo->lpVtbl->GetSignalPath(topo, &g_fake_part, &g_fake_part, FALSE, &plist);
                CHECK(hr == HRESULT_FROM_WIN32(ERROR_NOT_FOUND) && g_part_qi_matched == 1,
                      "Topo::GetSignalPath hr=0x%lx matched=%d", (unsigned long)hr, g_part_qi_matched);
#if defined(_M_IX86) || defined(__i386__)
                CHECK(g_part_qi_addr != 0 && g_part_qi_addr < 0x80000000u,
                      "GetSignalPath i386 riid=0x%lx >= 2 GiB (.rodata fold!)", (unsigned long)g_part_qi_addr);
#endif

                MyConn *con = NULL;
                CHECK(topo->lpVtbl->GetConnector(topo, 0, &con) == S_OK && con, "Topo::GetConnector(0)");
                if (con) {
                    CHECK(con->lpVtbl->GetType(con, (int *)ro) == E_POINTER, "Conn::GetType(ro)");
                    CHECK(con->lpVtbl->GetDataFlow(con, (int *)ro) == E_POINTER, "Conn::GetDataFlow(ro)");
                    CHECK(con->lpVtbl->IsConnected(con, (BOOL *)ro) == E_POINTER, "Conn::IsConnected(ro)");
                    CHECK(con->lpVtbl->GetConnectedTo(con, (MyConn **)ro) == E_POINTER, "Conn::GetConnectedTo(ro)");
                    CHECK(con->lpVtbl->GetConnectorIdConnectedTo(con, (LPWSTR *)ro) == E_POINTER, "Conn::GetConnectorIdConnectedTo(ro)");
                    CHECK(con->lpVtbl->GetDeviceIdConnectedTo(con, (LPWSTR *)ro) == E_POINTER, "Conn::GetDeviceIdConnectedTo(ro)");

                    /* StackGuid check for ConnectTo -> guest IConnector::QueryInterface */
                    g_con_qi_addr = 0; g_con_qi_matched = 0;
                    hr = con->lpVtbl->ConnectTo(con, &g_fake_con);
                    CHECK(g_con_qi_matched == 1 && hr == (HRESULT)0x80070224u,
                          "Conn::ConnectTo hr=0x%lx matched=%d", (unsigned long)hr, g_con_qi_matched);
#if defined(_M_IX86) || defined(__i386__)
                    CHECK(g_con_qi_addr != 0 && g_con_qi_addr < 0x80000000u,
                          "ConnectTo i386 riid=0x%lx >= 2 GiB (.rodata fold!)", (unsigned long)g_con_qi_addr);
#endif

                    CHECK(con->lpVtbl->QueryInterface(con, &IID_IPart_, (void **)ro) == E_POINTER, "Conn::QI(IPart, ro)");
                    MyPart *part = NULL;
                    CHECK(con->lpVtbl->QueryInterface(con, &IID_IPart_, (void **)&part) == S_OK && part, "Conn::QI(IPart)");
                    if (part) {
                        CHECK(part->lpVtbl->GetName(part, (LPWSTR *)ro) == E_POINTER, "Part::GetName(ro)");
                        CHECK(part->lpVtbl->GetLocalId(part, (UINT *)ro) == E_POINTER, "Part::GetLocalId(ro)");
                        CHECK(part->lpVtbl->GetGlobalId(part, (LPWSTR *)ro) == E_POINTER, "Part::GetGlobalId(ro)");
                        CHECK(part->lpVtbl->GetPartType(part, (int *)ro) == E_POINTER, "Part::GetPartType(ro)");
                        CHECK(part->lpVtbl->GetSubType(part, (GUID *)ro) == E_POINTER, "Part::GetSubType(ro)");
                        CHECK(part->lpVtbl->GetControlInterfaceCount(part, (UINT *)ro) == E_POINTER, "Part::GetControlInterfaceCount(ro)");
                        CHECK(part->lpVtbl->GetControlInterface(part, 0, (IUnknown **)ro) == E_POINTER, "Part::GetControlInterface(ro)");
                        CHECK(part->lpVtbl->EnumPartsIncoming(part, (IUnknown **)ro) == E_POINTER, "Part::EnumPartsIncoming(ro)");
                        CHECK(part->lpVtbl->EnumPartsOutgoing(part, (IUnknown **)ro) == E_POINTER, "Part::EnumPartsOutgoing(ro)");
                        CHECK(part->lpVtbl->GetTopologyObject(part, (MyTopo **)ro) == E_POINTER, "Part::GetTopologyObject(ro)");
                        CHECK(part->lpVtbl->Activate(part, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)ro) == E_POINTER, "Part::Activate(ro)");
                        part->lpVtbl->Release(part);
                    }
                    con->lpVtbl->Release(con);
                }
                topo->lpVtbl->Release(topo);
            }
            IMMDevice_Release(dev);
        }
        IMMDeviceCollection_Release(coll);
    }
    IMMDeviceEnumerator_Release(en);
    CoUninitialize();
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);

    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro != NULL && noacc != NULL, "VirtualAlloc");
    if (ro && noacc) {
        ((MCI_STATUS_PARMS *)ro)->dwItem = MCI_STATUS_MODE;
        DWORD oldp = 0;
        VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
        test_mci(ro, noacc);
        test_drawdib();
        test_audio_com(ro, noacc);
    }

    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails) {
        printf("TEST_H45_P0_MCI_VFW_AUD_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H45_P0_MCI_VFW_AUD_1440 OK (%d checks)\n", g_checks);
    return 0;
}
