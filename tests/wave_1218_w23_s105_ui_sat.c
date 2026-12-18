/*
 * wave_1218_w23_s105_ui_sat.c - Wave #23 sweep105 Win11 26100 parity regression test:
 *   - gdi32: DPtoLP inverse translation rounds half away from zero (Win32k lCvtWithRound)
 *   - shell32 / windows.storage: PathCleanupSpec removes illegal chars on LFN drives (PCS_REMOVEDCHAR)
 *   - rtutils: TraceDeregisterA/W, TraceDeregisterExA/W, TracePutsExA/W, RouterGetErrorStringA/W
 *   - msdrm: DRMGetClientVersion (DRM_CLIENT_VERSION_INFO 1556B layout + validation)
 *   - urlmon: FindMimeFromData faults with STATUS_ACCESS_VIOLATION on read-only pBuffer (size > 0)
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s — ", __LINE__, #c); fprintf(stderr, __VA_ARGS__); fputc('\n', stderr); g_fails++; } } while (0)

static volatile LONG g_veh_armed;
static volatile DWORD g_veh_code;
static DWORD g_main_tid;
static jmp_buf g_veh_jb;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_veh_armed || c != EXCEPTION_ACCESS_VIOLATION || GetCurrentThreadId() != g_main_tid)
        return EXCEPTION_CONTINUE_SEARCH;
    g_veh_armed = 0;
    g_veh_code = c;
    longjmp(g_veh_jb, 1);
}

static void test_gdi_dptolp(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "load gdi32");
    if (!gdi) return;

    HDC (WINAPI *pCreateCompatDC)(HDC) = (void *)GetProcAddress(gdi, "CreateCompatibleDC");
    BOOL (WINAPI *pDeleteDC)(HDC) = (void *)GetProcAddress(gdi, "DeleteDC");
    int (WINAPI *pSetGM)(HDC, int) = (void *)GetProcAddress(gdi, "SetGraphicsMode");
    int (WINAPI *pSetMM)(HDC, int) = (void *)GetProcAddress(gdi, "SetMapMode");
    BOOL (WINAPI *pSetWExt)(HDC, int, int, LPSIZE) = (void *)GetProcAddress(gdi, "SetWindowExtEx");
    BOOL (WINAPI *pSetVExt)(HDC, int, int, LPSIZE) = (void *)GetProcAddress(gdi, "SetViewportExtEx");
    BOOL (WINAPI *pSetWT)(HDC, const XFORM *) = (void *)GetProcAddress(gdi, "SetWorldTransform");
    BOOL (WINAPI *pModWT)(HDC, const XFORM *, DWORD) = (void *)GetProcAddress(gdi, "ModifyWorldTransform");
    BOOL (WINAPI *pLPtoDP)(HDC, LPPOINT, int) = (void *)GetProcAddress(gdi, "LPtoDP");
    BOOL (WINAPI *pDPtoLP)(HDC, LPPOINT, int) = (void *)GetProcAddress(gdi, "DPtoLP");
    CHECK(pCreateCompatDC && pDeleteDC && pSetGM && pSetMM && pSetWExt && pSetVExt &&
          pSetWT && pModWT && pLPtoDP && pDPtoLP, "gdi32 exports");
    if (!pCreateCompatDC || !pDeleteDC || !pSetGM || !pSetMM || !pSetWT || !pModWT || !pLPtoDP || !pDPtoLP) return;

    /* sweep105 D5 case 6: all 4 combinations (MM_TEXT/MM_ANISOTROPIC x LEFT/RIGHTMULTIPLY) */
    for (int aniso = 0; aniso < 2; aniso++) {
        for (int left = 0; left < 2; left++) {
            HDC dc = pCreateCompatDC(NULL);
            CHECK(dc != NULL, "dc");
            if (!dc) continue;
            pSetGM(dc, GM_ADVANCED);
            pSetMM(dc, aniso ? MM_ANISOTROPIC : MM_TEXT);
            if (aniso) {
                pSetWExt(dc, 100, 100, NULL);
                pSetVExt(dc, 200, 200, NULL);
            }
            XFORM x1 = { 2.0f, 0.0f, 0.0f, 3.0f, 5.0f, 7.0f };
            XFORM x2 = { 1.0f, 0.0f, 0.0f, 1.0f, 10.0f, 20.0f };
            CHECK(pSetWT(dc, &x1), "SetWorldTransform");
            CHECK(pModWT(dc, &x2, left ? MWT_LEFTMULTIPLY : MWT_RIGHTMULTIPLY), "ModifyWorldTransform");
            POINT pt = { 10, 20 };
            CHECK(pLPtoDP(dc, &pt, 1), "LPtoDP");
            CHECK(pDPtoLP(dc, &pt, 1), "DPtoLP");
            CHECK(pt.x == 10 && pt.y == 20, "aniso=%d left=%d got (%ld,%ld)", aniso, left, pt.x, pt.y);
            pDeleteDC(dc);
        }
    }

    /* Preserve wave_1002 fractional-translation rounding: tx0=-0.25 -> 0, (7,7)->(4,2), (-9,4)->(-4,1) */
    HDC dc = pCreateCompatDC(NULL);
    if (dc) {
        XFORM xf = { 2.0f, 0.0f, 0.0f, 3.0f, 0.5f, 0.25f };
        pSetGM(dc, GM_ADVANCED);
        pSetWT(dc, &xf);
        POINT pts[2] = { { 7, 7 }, { -9, 4 } };
        CHECK(pDPtoLP(dc, pts, 2) && pts[0].x == 4 && pts[0].y == 2 && pts[1].x == -4 && pts[1].y == 1,
              "fractional tx0: (%ld,%ld) (%ld,%ld)", pts[0].x, pts[0].y, pts[1].x, pts[1].y);
        pDeleteDC(dc);
    }
}

static void test_shell32_path_cleanup(void)
{
    HMODULE sh = LoadLibraryA("shell32.dll");
    CHECK(sh != NULL, "load shell32");
    if (!sh) return;
    int (WINAPI *pPCS)(LPCWSTR, LPWSTR) = (void *)GetProcAddress(sh, "PathCleanupSpec");
    CHECK(pPCS != NULL, "PathCleanupSpec export");
    if (!pPCS) return;

    /* sweep105 D5 case 8: LFN drive removes illegal chars and returns PCS_REMOVEDCHAR (0x2) */
    WCHAR spec[32] = L"a<b>c:d|e?.txt";
    int rc = pPCS(L"C:\\Windows", spec);
    CHECK(rc == 2 && wcscmp(spec, L"abcde.txt") == 0, "pcs=%d spec=%ls", rc, spec);

    /* Clean spec returns 0 and stays unchanged */
    WCHAR clean[32] = L"clean_file.txt";
    rc = pPCS(L"C:\\Windows", clean);
    CHECK(rc == 0 && wcscmp(clean, L"clean_file.txt") == 0, "clean pcs=%d spec=%ls", rc, clean);

    /* NULL spec returns PCS_FATAL (0x80000000) */
    rc = pPCS(L"C:\\Windows", NULL);
    CHECK((unsigned)rc == 0x80000000u, "null pcs=%08x", (unsigned)rc);

    /* Removed illegal chars do not trigger premature PCS_PATHTOOLONG */
    WCHAR dir[256];
    for (int i = 0; i < 250; i++) dir[i] = L'a';
    dir[250] = 0;
    WCHAR fit[32] = L"***12345678***";
    rc = pPCS(dir, fit);
    CHECK(rc == 2 && wcscmp(fit, L"12345678") == 0, "removed fit pcs=%08x spec=%ls", (unsigned)rc, fit);

    /* Exceeding 259 chars sets PCS_FATAL | PCS_PATHTOOLONG */
    WCHAR over[32] = L"123456789012345";
    rc = pPCS(dir, over);
    CHECK(((unsigned)rc & 0x80000008u) == 0x80000008u, "over pcs=%08x", (unsigned)rc);

    /* windows.storage forwarder matches */
    HMODULE ws = LoadLibraryA("windows.storage.dll");
    if (ws) {
        int (WINAPI *pWsPCS)(LPCWSTR, LPWSTR) = (void *)GetProcAddress(ws, "PathCleanupSpec");
        if (pWsPCS) {
            WCHAR s2[32] = L"x:y?z.dat";
            int r2 = pWsPCS(L"C:\\Windows", s2);
            CHECK(r2 == 2 && wcscmp(s2, L"xyz.dat") == 0, "ws pcs=%d spec=%ls", r2, s2);
        }
    }
}

static void test_rtutils(void)
{
    HMODULE rtu = LoadLibraryA("rtutils.dll");
    CHECK(rtu != NULL, "load rtutils");
    if (!rtu) return;

    DWORD (WINAPI *pRegW)(LPCWSTR, DWORD) = (void *)GetProcAddress(rtu, "TraceRegisterExW");
    DWORD (WINAPI *pRegA)(LPCSTR, DWORD) = (void *)GetProcAddress(rtu, "TraceRegisterExA");
    DWORD (WINAPI *pPutsW)(DWORD, DWORD, LPCWSTR) = (void *)GetProcAddress(rtu, "TracePutsExW");
    DWORD (WINAPI *pPutsA)(DWORD, DWORD, LPCSTR) = (void *)GetProcAddress(rtu, "TracePutsExA");
    DWORD (WINAPI *pDeregW)(DWORD) = (void *)GetProcAddress(rtu, "TraceDeregisterW");
    DWORD (WINAPI *pDeregA)(DWORD) = (void *)GetProcAddress(rtu, "TraceDeregisterA");
    DWORD (WINAPI *pDeregExW)(DWORD, DWORD) = (void *)GetProcAddress(rtu, "TraceDeregisterExW");
    DWORD (WINAPI *pDeregExA)(DWORD, DWORD) = (void *)GetProcAddress(rtu, "TraceDeregisterExA");
    DWORD (WINAPI *pErrW)(DWORD, LPWSTR *) = (void *)GetProcAddress(rtu, "RouterGetErrorStringW");
    DWORD (WINAPI *pErrA)(DWORD, LPSTR *) = (void *)GetProcAddress(rtu, "RouterGetErrorStringA");
    CHECK(pRegW && pRegA && pPutsW && pPutsA && pDeregW && pDeregA && pDeregExW && pDeregExA && pErrW && pErrA,
          "rtutils exports");
    if (!pRegW || !pRegA || !pPutsW || !pPutsA || !pDeregW || !pDeregExA || !pErrW || !pErrA) return;

    DWORD tid = pRegW(L"Wave1218", 0);
    CHECK(tid != 0xFFFFFFFFu, "TraceRegisterExW");
    CHECK(pPutsW(tid, 0, L"probe") == NO_ERROR, "TracePutsExW");
    CHECK(pDeregW(tid) == NO_ERROR, "TraceDeregisterW");
    CHECK(pDeregW(tid) == ERROR_INVALID_PARAMETER, "TraceDeregisterW twice");
    CHECK(pPutsW(tid, 0, L"after") == ERROR_INVALID_PARAMETER, "TracePutsExW after dereg");

    DWORD tidA = pRegA("Wave1218A", 0);
    CHECK(tidA != 0xFFFFFFFFu, "TraceRegisterExA");
    CHECK(pPutsA(tidA, 0, "probeA") == NO_ERROR, "TracePutsExA");
    CHECK(pDeregExA(tidA, 0) == NO_ERROR, "TraceDeregisterExA");

    LPWSTR errW = (LPWSTR)(uintptr_t)0xdead;
    DWORD r = pErrW(600u, &errW);
    CHECK(r == NO_ERROR && errW != NULL && errW[0] != 0, "RouterGetErrorStringW(600) r=%lu", (unsigned long)r);
    if (r == NO_ERROR && errW) CHECK(LocalFree(errW) == NULL, "LocalFree(errW)");

    errW = (LPWSTR)(uintptr_t)0xdead;
    r = pErrW(99999u, &errW);
    CHECK(r == 317u /* ERROR_MR_MID_NOT_FOUND */ && errW == NULL, "RouterGetErrorStringW(99999) r=%lu", (unsigned long)r);
    CHECK(pErrW(600u, NULL) == ERROR_INVALID_PARAMETER, "RouterGetErrorStringW(NULL)");

    LPSTR errA = (LPSTR)(uintptr_t)0xdead;
    r = pErrA(600u, &errA);
    CHECK(r == NO_ERROR && errA != NULL && errA[0] != 0, "RouterGetErrorStringA(600) r=%lu", (unsigned long)r);
    if (r == NO_ERROR && errA) CHECK(LocalFree(errA) == NULL, "LocalFree(errA)");

    errA = (LPSTR)(uintptr_t)0xdead;
    r = pErrA(99999u, &errA);
    CHECK(r == 317u && errA == NULL, "RouterGetErrorStringA(99999) r=%lu", (unsigned long)r);
}

static void test_msdrm(void)
{
    HMODULE drm = LoadLibraryA("msdrm.dll");
    CHECK(drm != NULL, "load msdrm");
    if (!drm) return;
    HRESULT (WINAPI *pGetVer)(void *) = (void *)GetProcAddress(drm, "DRMGetClientVersion");
    CHECK(pGetVer != NULL, "DRMGetClientVersion export");
    if (!pGetVer) return;

    BYTE dver[1556];
    memset(dver, 0, sizeof(dver));
    *(UINT *)dver = 1;
    HRESULT hr = pGetVer(dver);
    const DWORD *ver = (const DWORD *)(dver + 4);
    const WCHAR *hier = (const WCHAR *)(dver + 20);
    CHECK(hr == S_OK && ver[0] >= 6 && hier[0] != 0, "DRMGetClientVersion hr=%08lx v=%lu", (unsigned long)hr, (unsigned long)ver[0]);

    CHECK(pGetVer(NULL) == E_INVALIDARG, "DRMGetClientVersion(NULL)");
    memset(dver, 0, sizeof(dver));
    *(UINT *)dver = 0;
    CHECK(pGetVer(dver) == E_INVALIDARG, "DRMGetClientVersion(ver=0)");
    *(UINT *)dver = 2;
    CHECK(pGetVer(dver) == E_INVALIDARG, "DRMGetClientVersion(ver=2)");
}

static void test_urlmon_findmime_readonly(void)
{
    HMODULE urlm = LoadLibraryA("urlmon.dll");
    HMODULE ole32 = LoadLibraryA("ole32.dll");
    CHECK(urlm != NULL && ole32 != NULL, "load urlmon/ole32");
    if (!urlm || !ole32) return;
    HRESULT (WINAPI *pFMD)(void *, LPCWSTR, LPVOID, DWORD, LPCWSTR, DWORD, LPWSTR *, DWORD) =
        (void *)GetProcAddress(urlm, "FindMimeFromData");
    void (WINAPI *pFree)(LPVOID) = (void *)GetProcAddress(ole32, "CoTaskMemFree");
    CHECK(pFMD != NULL && pFree != NULL, "FindMimeFromData/CoTaskMemFree exports");
    if (!pFMD || !pFree) return;

    /* Read-only page with size > 0 raises STATUS_ACCESS_VIOLATION (Win11 26100 sweep105 D1 case 0) */
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(ro != NULL, "VirtualAlloc ro");
    if (ro) {
        memcpy(ro, "<html><body>hi</body></html>", 28);
        DWORD oldp = 0;
        CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp), "VirtualProtect PAGE_READONLY");

        LPWSTR mime = NULL;
        g_veh_code = 0;
        if (setjmp(g_veh_jb) == 0) {
            g_veh_armed = 1;
            pFMD(NULL, NULL, ro, 28, NULL, 0, &mime, 0);
            g_veh_armed = 0;
        }
        CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION, "ro html expected AV, got %08lx", (unsigned long)g_veh_code);

        /* size == 0 with read-only pointer does NOT fault */
        mime = NULL;
        HRESULT hr0 = pFMD(NULL, NULL, ro, 0, NULL, 0, &mime, 0);
        CHECK(hr0 == E_FAIL && mime == NULL, "ro size=0 hr=%08lx", (unsigned long)hr0);

        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* Writable buffer succeeds cleanly */
    BYTE rw[32] = "<html><body>hi</body></html>";
    LPWSTR mime = NULL;
    HRESULT hr = pFMD(NULL, NULL, rw, 28, NULL, 0, &mime, 0);
    CHECK(hr == S_OK && mime && wcscmp(mime, L"text/html") == 0, "rw html hr=%08lx", (unsigned long)hr);
    if (mime) pFree(mime);
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    test_gdi_dptolp();
    test_shell32_path_cleanup();
    test_rtutils();
    test_msdrm();
    test_urlmon_findmime_readonly();
    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_fails) {
        fprintf(stderr, "WAVE_1218 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1218 OK\n");
    return 0;
}
